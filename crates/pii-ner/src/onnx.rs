//! Optional local ONNX Runtime (`ort`) + HuggingFace `tokenizers` multilingual
//! token-classification NER recognizer (enabled via `--features onnx`).
//!
//! Compatible with any ONNX-exported transformer token-classification model
//! (e.g., `Babelscape/wikineural-multilingual-ner`, `Davlan/xlm-roberta-base-ner-hrl`,
//! `cahya/bert-base-indonesian-NER`, `iiiorg/piiranha-v1-detect-personal-information`).

use crate::bio::{argmax_softmax, decode_bio_tags, TokenPrediction};
use crate::NerError;
use ort::session::Session;
use ort::value::Tensor;
use pii_core::{EntityRecognizer, NerSpan};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use tokenizers::Tokenizer;

static ORT_ENV: OnceLock<Result<ort::environment::Environment, String>> = OnceLock::new();

fn shared_ort_env() -> Result<&'static ort::environment::Environment, NerError> {
    ORT_ENV
        .get_or_init(|| {
            ort::init()
                .with_name("pii-ner")
                .build()
                .map_err(|e| format!("ort environment init failed: {e}"))
        })
        .as_ref()
        .map_err(|e| NerError::Inference(e.clone()))
}

/// Configuration for [`OnnxNerRecognizer`].
#[derive(Debug, Clone)]
pub struct OnnxNerConfig {
    /// Path to the exported `.onnx` token-classification model file.
    pub model_path: PathBuf,
    /// Path to HuggingFace `tokenizer.json`.
    pub tokenizer_path: PathBuf,
    /// Mapping from output logit index to BIO/BIOES label string (e.g. `0 -> "O"`, `1 -> "B-PER"`).
    /// Can be loaded from HuggingFace `config.json`'s `id2label` object.
    pub id2label: HashMap<usize, String>,
    /// Maximum token sequence length per forward pass (default `512`).
    /// Inputs longer than `max_seq_len` tokens are automatically processed with
    /// word-aligned overlapping sliding-window chunks rather than truncated.
    ///
    /// Note: Sentence-trained BERT NER models (e.g. `cahya/bert-base-indonesian-NER`)
    /// can lose recall on single windows longer than ~150 tokens; setting
    /// `max_seq_len = 128` preserves recall on multi-KB inputs via sliding windows.
    pub max_seq_len: usize,
    /// Minimum confidence score (`0.0..=1.0`).
    pub min_confidence: f32,
    /// Optional ONNX Runtime intra-op thread count (`None` uses ORT default).
    pub intra_threads: Option<usize>,
    /// Optional ONNX Runtime inter-op thread count (`None` uses ORT default).
    pub inter_threads: Option<usize>,
}

impl OnnxNerConfig {
    /// Creates a config with sensible defaults (`max_seq_len = 512`,
    /// `min_confidence = 0.5`, `intra_threads = Some(2)`, `inter_threads = Some(1)`).
    pub fn new(
        model_path: impl Into<PathBuf>,
        tokenizer_path: impl Into<PathBuf>,
        id2label: HashMap<usize, String>,
    ) -> Self {
        Self {
            model_path: model_path.into(),
            tokenizer_path: tokenizer_path.into(),
            id2label,
            max_seq_len: 512,
            min_confidence: 0.5,
            intra_threads: Some(2),
            inter_threads: Some(1),
        }
    }

    /// Loads `id2label` from a HuggingFace `config.json` file.
    pub fn load_id2label_from_hf_config(
        path: &std::path::Path,
    ) -> Result<HashMap<usize, String>, NerError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            NerError::InvalidConfig(format!("failed to read {}: {e}", path.display()))
        })?;
        let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
            NerError::InvalidConfig(format!("invalid JSON in {}: {e}", path.display()))
        })?;
        let obj = val
            .get("id2label")
            .and_then(|v| v.as_object())
            .ok_or_else(|| NerError::InvalidConfig("config.json missing 'id2label' map".into()))?;
        let mut map = HashMap::with_capacity(obj.len());
        for (k, v) in obj {
            let idx = k
                .parse::<usize>()
                .map_err(|_| NerError::InvalidConfig(format!("non-integer id2label key '{k}'")))?;
            let label = v.as_str().ok_or_else(|| {
                NerError::InvalidConfig(format!("non-string id2label value for '{k}'"))
            })?;
            map.insert(idx, label.to_string());
        }
        Ok(map)
    }
}

/// In-process local ONNX Runtime multilingual NER recognizer.
pub struct OnnxNerRecognizer {
    session: Mutex<Session>,
    tokenizer: Tokenizer,
    id2label: HashMap<usize, String>,
    max_seq_len: usize,
    fixed_seq_len: Option<usize>,
    min_confidence: f32,
    needs_token_type_ids: bool,
}

impl OnnxNerRecognizer {
    pub fn new(config: OnnxNerConfig) -> Result<Self, NerError> {
        let env = shared_ort_env()?;

        let mut builder = Session::builder(env)
            .map_err(|e| NerError::Inference(format!("ort session builder failed: {e}")))?;
        if let Some(threads) = config.intra_threads {
            builder = builder
                .with_intra_threads(threads.max(1))
                .map_err(|e| NerError::Inference(format!("ort intra_threads failed: {e}")))?;
        }
        if let Some(threads) = config.inter_threads {
            builder = builder
                .with_inter_threads(threads.max(1))
                .map_err(|e| NerError::Inference(format!("ort inter_threads failed: {e}")))?;
        }

        let session = builder
            .commit_from_file(&config.model_path)
            .map_err(|e| NerError::Inference(format!("failed to load ONNX model: {e}")))?;

        let needs_token_type_ids = session
            .inputs()
            .iter()
            .any(|input| input.name() == "token_type_ids");

        let fixed_seq_len = session
            .inputs()
            .iter()
            .find(|input| input.name() == "input_ids")
            .and_then(|input| input.dtype().tensor_shape())
            .and_then(|shape| shape.get(1).copied())
            .filter(|&dim| dim > 0)
            .map(|dim| dim as usize);

        let max_seq_len = match fixed_seq_len {
            Some(fixed) => config.max_seq_len.max(16).min(fixed),
            None => config.max_seq_len.max(16),
        };

        let mut tokenizer = Tokenizer::from_file(&config.tokenizer_path)
            .map_err(|e| NerError::InvalidConfig(format!("failed to load tokenizer: {e}")))?;
        // Disable built-in tokenizer truncation so `try_recognize` observes the
        // full sequence length and runs sliding-window chunking past `max_seq_len`.
        let _ = tokenizer.with_truncation(None);

        Ok(Self {
            session: Mutex::new(session),
            tokenizer,
            id2label: config.id2label,
            max_seq_len,
            fixed_seq_len,
            min_confidence: config.min_confidence,
            needs_token_type_ids,
        })
    }

    pub fn try_recognize(&self, text: &str) -> Result<Vec<NerSpan>, NerError> {
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }

        let encoding = self
            .tokenizer
            .encode(text, true)
            .map_err(|e| NerError::Inference(format!("tokenization failed: {e}")))?;

        if encoding.get_ids().is_empty() {
            return Ok(Vec::new());
        }

        // Fast path: entire input fits inside a single model window.
        if encoding.get_ids().len() <= self.max_seq_len {
            return self.run_encoded(text, 0, &encoding);
        }

        // Long input path: sliding-window chunking over UTF-8 byte boundaries
        // so entities past `max_seq_len` tokens are never silently dropped.
        const OVERLAP_BYTES: usize = 128;
        let mut all_spans = Vec::new();
        let mut chunk_start = 0usize;

        while chunk_start < text.len() {
            let slice = &text[chunk_start..];
            let chunk_enc = self
                .tokenizer
                .encode(slice, true)
                .map_err(|e| NerError::Inference(format!("tokenization failed: {e}")))?;

            if chunk_enc.get_ids().len() <= self.max_seq_len {
                let mut spans = self.run_encoded(slice, chunk_start, &chunk_enc)?;
                all_spans.append(&mut spans);
                break;
            }

            // Find the furthest byte offset covered by the first `max_seq_len - 1`
            // tokens (leaving room for the closing special token).
            let offsets = chunk_enc.get_offsets();
            let limit = self.max_seq_len.saturating_sub(1).min(offsets.len());
            let mut rel_end = 0usize;
            for &(s, e) in &offsets[..limit] {
                if e > rel_end && e <= slice.len() && s < e {
                    rel_end = e;
                }
            }
            if rel_end == 0 {
                // Fallback: advance by a safe UTF-8 boundary to guarantee progress.
                rel_end = slice
                    .char_indices()
                    .take(self.max_seq_len)
                    .last()
                    .map(|(i, c)| i + c.len_utf8())
                    .unwrap_or(slice.len());
            }

            // Snap backward to a whitespace boundary when reasonable to avoid splitting words.
            let chunk_end_rel = snap_to_word_boundary(slice, rel_end);
            let sub_slice = &slice[..chunk_end_rel];
            let sub_enc = self
                .tokenizer
                .encode(sub_slice, true)
                .map_err(|e| NerError::Inference(format!("tokenization failed: {e}")))?;
            let mut spans = self.run_encoded(sub_slice, chunk_start, &sub_enc)?;
            all_spans.append(&mut spans);

            let abs_end = chunk_start + chunk_end_rel;
            if abs_end >= text.len() {
                break;
            }

            // Advance with overlap so entities straddling a chunk boundary are captured,
            // snapping forward to a word boundary so the next chunk never starts mid-word.
            let next_start_raw = abs_end.saturating_sub(OVERLAP_BYTES);
            let mut next_start = snap_forward_to_word_boundary(text, next_start_raw, abs_end);
            if next_start <= chunk_start {
                next_start = abs_end;
            }
            chunk_start = next_start;
        }

        // Deduplicate overlapping spans produced across adjacent chunk windows.
        all_spans.sort_by(|a, b| {
            b.confidence
                .total_cmp(&a.confidence)
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
                .then_with(|| a.start.cmp(&b.start))
        });
        let mut deduped: Vec<NerSpan> = Vec::with_capacity(all_spans.len());
        for span in all_spans {
            if !deduped
                .iter()
                .any(|e| span.start < e.end && e.start < span.end)
            {
                deduped.push(span);
            }
        }
        deduped.sort_by_key(|s| (s.start, s.end));
        Ok(deduped)
    }

    fn run_encoded(
        &self,
        slice: &str,
        base_offset: usize,
        encoding: &tokenizers::Encoding,
    ) -> Result<Vec<NerSpan>, NerError> {
        let seq_len = encoding.get_ids().len().min(self.max_seq_len);
        if seq_len == 0 {
            return Ok(Vec::new());
        }
        let tensor_len = self.fixed_seq_len.unwrap_or(seq_len);

        let mut input_ids: Vec<i64> = Vec::with_capacity(tensor_len);
        input_ids.extend(encoding.get_ids()[..seq_len].iter().map(|&id| id as i64));
        input_ids.resize(tensor_len, 0);

        let mut attention_mask: Vec<i64> = Vec::with_capacity(tensor_len);
        attention_mask.extend(
            encoding.get_attention_mask()[..seq_len]
                .iter()
                .map(|&m| m as i64),
        );
        attention_mask.resize(tensor_len, 0);

        let ids_tensor = Tensor::from_array(([1usize, tensor_len], input_ids))
            .map_err(|e| NerError::Inference(format!("input_ids tensor error: {e}")))?;
        let mask_tensor = Tensor::from_array(([1usize, tensor_len], attention_mask))
            .map_err(|e| NerError::Inference(format!("attention_mask tensor error: {e}")))?;

        let mut session = self
            .session
            .lock()
            .map_err(|_| NerError::Inference("ONNX session mutex poisoned".into()))?;

        let outputs = if self.needs_token_type_ids {
            let mut type_ids: Vec<i64> = Vec::with_capacity(tensor_len);
            type_ids.extend(encoding.get_type_ids()[..seq_len].iter().map(|&t| t as i64));
            type_ids.resize(tensor_len, 0);
            let type_ids_tensor = Tensor::from_array(([1usize, tensor_len], type_ids))
                .map_err(|e| NerError::Inference(format!("token_type_ids tensor error: {e}")))?;
            session
                .run(ort::inputs![
                    "input_ids" => ids_tensor,
                    "attention_mask" => mask_tensor,
                    "token_type_ids" => type_ids_tensor,
                ])
                .map_err(|e| NerError::Inference(format!("ONNX inference failed: {e}")))?
        } else {
            session
                .run(ort::inputs![
                    "input_ids" => ids_tensor,
                    "attention_mask" => mask_tensor,
                ])
                .map_err(|e| NerError::Inference(format!("ONNX inference failed: {e}")))?
        };

        let (shape, logits) = outputs[0]
            .try_extract_tensor::<f32>()
            .map_err(|e| NerError::Inference(format!("failed to extract logits tensor: {e}")))?;

        if shape.len() != 3 || shape[0] != 1 {
            return Err(NerError::Inference(format!(
                "unexpected logits shape {:?}; expected [1, seq_len, num_labels]",
                shape
            )));
        }

        let num_tokens = (shape[1] as usize).min(seq_len);
        let num_labels = shape[2] as usize;
        let offsets = encoding.get_offsets();

        let mut preds = Vec::with_capacity(num_tokens);
        for t in 0..num_tokens {
            let (start, end) = offsets[t];
            let token_logits = &logits[t * num_labels..(t + 1) * num_labels];
            if let Some((label_idx, prob)) = argmax_softmax(token_logits) {
                let label = self
                    .id2label
                    .get(&label_idx)
                    .cloned()
                    .unwrap_or_else(|| "O".to_string());
                preds.push(TokenPrediction {
                    start,
                    end,
                    label,
                    score: prob,
                });
            }
        }

        let spans = decode_bio_tags(slice, &preds, self.name())
            .into_iter()
            .filter(|s| s.confidence >= self.min_confidence)
            .map(|mut s| {
                s.start += base_offset;
                s.end += base_offset;
                s
            })
            .collect();

        Ok(spans)
    }
}

fn snap_to_word_boundary(slice: &str, rel_end: usize) -> usize {
    let clamped = rel_end.min(slice.len());
    if clamped == slice.len() {
        return clamped;
    }
    // Look back up to 64 bytes for whitespace so we avoid cutting a word in half.
    let search_start = ceil_char_boundary(slice, clamped.saturating_sub(64));
    if let Some(ws_pos) = slice[search_start..clamped].rfind(char::is_whitespace) {
        let candidate = search_start + ws_pos;
        if candidate > 0 {
            return candidate;
        }
    }
    clamped
}

fn snap_forward_to_word_boundary(text: &str, raw_start: usize, limit: usize) -> usize {
    let start = ceil_char_boundary(text, raw_start);
    let end = limit.min(text.len());
    if start >= end {
        return end;
    }
    if start == 0 || text[..start].ends_with(char::is_whitespace) {
        return start;
    }
    if let Some(ws_off) = text[start..end].find(char::is_whitespace) {
        let after_ws = start + ws_off;
        let trimmed = text[after_ws..end].trim_start();
        let next = end - trimmed.len();
        if next < end {
            return next;
        }
    }
    start
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

impl EntityRecognizer for OnnxNerRecognizer {
    fn name(&self) -> &str {
        "onnx-ner"
    }

    fn recognize(&self, text: &str, _key_context: Option<&str>) -> Vec<NerSpan> {
        match self.try_recognize(text) {
            Ok(spans) => spans,
            Err(err) => {
                eprintln!("[pii-ner] ONNX inference failed (fail-open): {err}");
                Vec::new()
            }
        }
    }
}

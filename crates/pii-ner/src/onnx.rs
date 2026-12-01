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
use std::sync::Mutex;
use tokenizers::Tokenizer;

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
    /// Maximum token sequence length (default `512`).
    pub max_seq_len: usize,
    /// Minimum confidence score (`0.0..=1.0`).
    pub min_confidence: f32,
}

impl OnnxNerConfig {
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
    min_confidence: f32,
}

impl OnnxNerRecognizer {
    pub fn new(config: OnnxNerConfig) -> Result<Self, NerError> {
        let session = Session::builder()
            .map_err(|e| NerError::Inference(format!("ort session builder failed: {e}")))?
            .commit_from_file(&config.model_path)
            .map_err(|e| NerError::Inference(format!("failed to load ONNX model: {e}")))?;

        let tokenizer = Tokenizer::from_file(&config.tokenizer_path)
            .map_err(|e| NerError::InvalidConfig(format!("failed to load tokenizer: {e}")))?;

        Ok(Self {
            session: Mutex::new(session),
            tokenizer,
            id2label: config.id2label,
            max_seq_len: config.max_seq_len.max(16),
            min_confidence: config.min_confidence,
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

        let seq_len = encoding.get_ids().len().min(self.max_seq_len);
        if seq_len == 0 {
            return Ok(Vec::new());
        }

        let input_ids: Vec<i64> = encoding.get_ids()[..seq_len]
            .iter()
            .map(|&id| id as i64)
            .collect();
        let attention_mask: Vec<i64> = encoding.get_attention_mask()[..seq_len]
            .iter()
            .map(|&m| m as i64)
            .collect();

        let ids_tensor = Tensor::from_array(([1usize, seq_len], input_ids))
            .map_err(|e| NerError::Inference(format!("input_ids tensor error: {e}")))?;
        let mask_tensor = Tensor::from_array(([1usize, seq_len], attention_mask))
            .map_err(|e| NerError::Inference(format!("attention_mask tensor error: {e}")))?;

        let mut session = self
            .session
            .lock()
            .map_err(|_| NerError::Inference("ONNX session mutex poisoned".into()))?;
        let outputs = session
            .run(ort::inputs![
                "input_ids" => ids_tensor,
                "attention_mask" => mask_tensor,
            ])
            .map_err(|e| NerError::Inference(format!("ONNX inference failed: {e}")))?;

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

        let spans = decode_bio_tags(text, &preds, self.name())
            .into_iter()
            .filter(|s| s.confidence >= self.min_confidence)
            .collect();

        Ok(spans)
    }
}

impl EntityRecognizer for OnnxNerRecognizer {
    fn name(&self) -> &str {
        "onnx-ner"
    }

    fn recognize(&self, text: &str, _key_context: Option<&str>) -> Vec<NerSpan> {
        self.try_recognize(text).unwrap_or_default()
    }
}

//! Optional Named Entity Recognition (NER) backends for `pii-shield`.
//!
//! - [`bio`]: UTF-8-safe BIO/BIOES token-classification decoder & softmax helper.
//! - [`http`] (default feature): External HTTP NER sidecar client supporting
//!   GLiNER / generic JSON and Microsoft Presidio Analyzer endpoints.
//! - `onnx` (opt-in `--features onnx`): Local ONNX Runtime + HuggingFace
//!   tokenizers inference for multilingual NER models (XLM-RoBERTa, mDeBERTa,
//!   IndoBERT NER, Piiranha, etc.).

pub mod bio;

#[cfg(feature = "http")]
pub mod http;

#[cfg(feature = "onnx")]
pub mod onnx;

#[cfg(feature = "http")]
pub use http::{HttpNerConfig, HttpNerFormat, HttpNerRecognizer};

#[cfg(feature = "onnx")]
pub use onnx::{OnnxNerConfig, OnnxNerRecognizer};

/// Error returned by external or local ML NER backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NerError {
    InvalidConfig(String),
    Transport(String),
    Protocol(String),
    Inference(String),
}

impl std::fmt::Display for NerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NerError::InvalidConfig(m) => write!(f, "NER config error: {m}"),
            NerError::Transport(m) => write!(f, "NER transport error: {m}"),
            NerError::Protocol(m) => write!(f, "NER protocol error: {m}"),
            NerError::Inference(m) => write!(f, "NER inference error: {m}"),
        }
    }
}

impl std::error::Error for NerError {}

/// Unit of `start`/`end` offsets returned by an external NER service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffsetUnit {
    /// Unicode scalar value (`char`) indices — used by Python services
    /// (GLiNER, Presidio, spaCy, HuggingFace).
    CharOffsets,
    /// UTF-8 byte offsets — used by Rust/Go services.
    ByteOffsets,
}

/// Converts a `[char_start, char_end)` Unicode character span into a valid
/// UTF-8 byte span `(byte_start, byte_end)` in `text`.
pub fn char_span_to_byte_span(
    text: &str,
    char_start: usize,
    char_end: usize,
) -> Option<(usize, usize)> {
    if char_start >= char_end {
        return None;
    }
    let mut byte_start = None;
    let mut byte_end = None;

    for (char_idx, (byte_idx, _)) in text.char_indices().enumerate() {
        if char_idx == char_start {
            byte_start = Some(byte_idx);
        }
        if char_idx == char_end {
            byte_end = Some(byte_idx);
            break;
        }
    }

    if byte_end.is_none() && text.chars().count() == char_end {
        byte_end = Some(text.len());
    }

    match (byte_start, byte_end) {
        (Some(s), Some(e)) if s < e => Some((s, e)),
        _ => None,
    }
}

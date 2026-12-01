//! BIO / BIOES token-classification decoder for transformer NER models
//! (XLM-RoBERTa, mDeBERTa, IndoBERT, DistilBERT, etc.).

use pii_core::{normalize_ner_label, EntityType, NerSpan};

/// A single token prediction produced by a token-classification NER model.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenPrediction {
    /// Inclusive UTF-8 byte start in the original text.
    pub start: usize,
    /// Exclusive UTF-8 byte end in the original text.
    pub end: usize,
    /// Raw BIO/BIOES label (e.g. `"B-PER"`, `"I-PER"`, `"B-LOC"`, `"O"`).
    pub label: String,
    /// Softmax probability in `0.0..=1.0`.
    pub score: f32,
}

/// Computes softmax over a slice of raw logits and returns `(argmax_index, max_prob)`.
pub fn argmax_softmax(logits: &[f32]) -> Option<(usize, f32)> {
    if logits.is_empty() {
        return None;
    }
    let max_logit = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut sum = 0.0f32;
    let mut best_idx = 0usize;
    let mut best_val = f32::NEG_INFINITY;

    for (idx, &val) in logits.iter().enumerate() {
        if val > best_val {
            best_val = val;
            best_idx = idx;
        }
        sum += (val - max_logit).exp();
    }

    if sum <= 0.0 || !sum.is_finite() {
        return None;
    }
    let prob = (best_val - max_logit).exp() / sum;
    Some((best_idx, prob))
}

/// Decodes a sequence of BIO/BIOES [`TokenPrediction`]s into contiguous
/// [`NerSpan`]s with mean token confidence.
pub fn decode_bio_tags(text: &str, predictions: &[TokenPrediction], source: &str) -> Vec<NerSpan> {
    struct ActiveSpan {
        entity_type: EntityType,
        start: usize,
        end: usize,
        score_sum: f32,
        token_count: usize,
    }

    let mut out = Vec::new();
    let mut active: Option<ActiveSpan> = None;

    let flush = |active: &mut Option<ActiveSpan>, out: &mut Vec<NerSpan>| {
        if let Some(span) = active.take() {
            if span.start < span.end
                && span.end <= text.len()
                && text.is_char_boundary(span.start)
                && text.is_char_boundary(span.end)
            {
                let mean_score = span.score_sum / (span.token_count.max(1) as f32);
                out.push(NerSpan::new(
                    span.entity_type,
                    span.start,
                    span.end,
                    mean_score,
                    source,
                ));
            }
        }
    };

    for pred in predictions {
        // Ignore special tokens (`[CLS]`, `[SEP]`, padding) that map to empty offsets.
        if pred.start >= pred.end || pred.end > text.len() {
            flush(&mut active, &mut out);
            continue;
        }

        let upper = pred.label.trim().to_ascii_uppercase();
        if upper.is_empty() || upper == "O" {
            flush(&mut active, &mut out);
            continue;
        }

        let Some(entity_type) = normalize_ner_label(&upper) else {
            flush(&mut active, &mut out);
            continue;
        };

        let is_begin =
            upper.starts_with("B-") || upper.starts_with("S-") || upper.starts_with("U-");
        let is_single = upper.starts_with("S-") || upper.starts_with("U-");
        let is_end = upper.starts_with("E-") || upper.starts_with("L-");

        if is_begin {
            flush(&mut active, &mut out);
            active = Some(ActiveSpan {
                entity_type,
                start: pred.start,
                end: pred.end,
                score_sum: pred.score,
                token_count: 1,
            });
            if is_single {
                flush(&mut active, &mut out);
            }
        } else {
            // `I-`, `E-`, `L-`, or bare label continuation
            match active.as_mut() {
                Some(cur) if cur.entity_type == entity_type && pred.start >= cur.start => {
                    cur.end = cur.end.max(pred.end);
                    cur.score_sum += pred.score;
                    cur.token_count += 1;
                }
                _ => {
                    flush(&mut active, &mut out);
                    active = Some(ActiveSpan {
                        entity_type,
                        start: pred.start,
                        end: pred.end,
                        score_sum: pred.score,
                        token_count: 1,
                    });
                }
            }
            if is_end {
                flush(&mut active, &mut out);
            }
        }
    }

    flush(&mut active, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_bio_person_and_location_spans() {
        let text = "Halo Budi Santoso di Jakarta Selatan!";
        let preds = vec![
            TokenPrediction {
                start: 0,
                end: 4,
                label: "O".into(),
                score: 0.99,
            },
            TokenPrediction {
                start: 5,
                end: 9,
                label: "B-PER".into(),
                score: 0.96,
            },
            TokenPrediction {
                start: 10,
                end: 17,
                label: "I-PER".into(),
                score: 0.92,
            },
            TokenPrediction {
                start: 18,
                end: 20,
                label: "O".into(),
                score: 0.98,
            },
            TokenPrediction {
                start: 21,
                end: 28,
                label: "B-LOC".into(),
                score: 0.90,
            },
            TokenPrediction {
                start: 29,
                end: 36,
                label: "I-LOC".into(),
                score: 0.88,
            },
        ];

        let spans = decode_bio_tags(text, &preds, "onnx-ner");
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].entity_type, EntityType::Person);
        assert_eq!(&text[spans[0].start..spans[0].end], "Budi Santoso");
        assert!((spans[0].confidence - 0.94).abs() < 1e-4);

        assert_eq!(spans[1].entity_type, EntityType::Location);
        assert_eq!(&text[spans[1].start..spans[1].end], "Jakarta Selatan");
    }

    #[test]
    fn softmax_returns_expected_argmax_and_probability() {
        let (idx, prob) = argmax_softmax(&[0.1, 3.0, 0.2]).unwrap();
        assert_eq!(idx, 1);
        assert!(prob > 0.85 && prob < 1.0);
    }
}

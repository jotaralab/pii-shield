//! Verus deductive verification proofs for `pii-core` algorithms.
//!
//! Run with:
//! ```bash
//! verus formal/verus/pii_core_proofs.rs
//! ```

use vstd::prelude::*;

verus! {

/// Proves that constant-time byte-slice comparison `ct_eq` is mathematically
/// equivalent to logical sequence equality (`a@ == b@`).
pub fn ct_eq(a: &[u8], b: &[u8]) -> (res: bool)
    ensures
        res == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            (diff == 0) <==> (forall|j: int| 0 <= j < i ==> a@[j] == b@[j]),
        decreases a.len() - i,
    {
        let x = a[i];
        let y = b[i];
        let xor_val: u8 = x ^ y;
        proof {
            assert(((x ^ y) == 0u8) <==> (x == y)) by (bit_vector);
            assert(((diff | xor_val) == 0u8) <==> (diff == 0u8 && xor_val == 0u8)) by (bit_vector);
        }
        diff = diff | xor_val;
        i = i + 1;
    }
    proof {
        if diff == 0 {
            assert(a@ =~= b@);
        }
    }
    diff == 0
}

/// Proves the Luhn digit-doubling step always produces a value in `0..=9`
/// and never overflows `u32`.
pub fn luhn_double_digit(d: u32) -> (out: u32)
    requires
        d <= 9,
    ensures
        out <= 9,
        out == if d * 2 > 9 { d * 2 - 9 } else { d * 2 },
{
    let doubled = d * 2;
    if doubled > 9 {
        doubled - 9
    } else {
        doubled
    }
}

/// Abstract model of `ToolTrustLevel` access control.
#[derive(PartialEq, Eq)]
pub enum TrustLevel {
    InternalTrusted,
    ExternalUntrusted,
}

/// Proves non-interference: whenever a token is present and trust is
/// `ExternalUntrusted`, rehydration is unconditionally denied (`None`).
pub fn authorize_rehydration(trust: TrustLevel, token_present: bool) -> (allowed: bool)
    ensures
        (trust == TrustLevel::ExternalUntrusted && token_present) ==> !allowed,
        (trust == TrustLevel::InternalTrusted) ==> allowed,
{
    match trust {
        TrustLevel::InternalTrusted => true,
        TrustLevel::ExternalUntrusted => !token_present,
    }
}

/// Proves that `StreamingRehydrator` buffer length never exceeds `cap + 1`
/// across any single character transition.
pub fn stream_next_buf_len(cur_len: usize, cap: usize, is_valid_char: bool) -> (next_len: usize)
    requires
        cur_len <= cap + 1,
        cap < usize::MAX - 2,
    ensures
        next_len <= cap + 1,
{
    if !is_valid_char || cur_len > cap {
        0
    } else {
        cur_len + 1
    }
}

/// Proves half-open span overlap check is exact and symmetric.
pub fn ner_spans_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> (overlaps: bool)
    ensures
        overlaps == (a_start < b_end && b_start < a_end),
        overlaps == (b_start < a_end && a_start < b_end),
{
    a_start < b_end && b_start < a_end
}

/// Proves Stage-4 NER span acceptance enforces bounds safety, confidence
/// threshold gating, and strict DFA precedence (an accepted NER span can
/// never overlap an existing structured DFA match).
pub fn accept_ner_span_over_dfa(
    dfa_start: usize,
    dfa_end: usize,
    ner_start: usize,
    ner_end: usize,
    text_len: usize,
    conf_ok: bool,
) -> (accepted: bool)
    ensures
        accepted ==> (ner_start < ner_end && ner_end <= text_len),
        accepted ==> conf_ok,
        accepted ==> !(ner_start < dfa_end && dfa_start < ner_end),
{
    if ner_start >= ner_end || ner_end > text_len || !conf_ok {
        return false;
    }
    !ner_spans_overlap(ner_start, ner_end, dfa_start, dfa_end)
}

} // verus!

fn main() {}

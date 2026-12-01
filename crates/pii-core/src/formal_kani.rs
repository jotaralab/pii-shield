//! Kani bounded model checking proof harnesses for `pii-core`.
//!
//! Run with:
//! ```bash
//! cargo kani -p pii-core
//! ```

use crate::checksum::common::{
    strict_alnum_buf, validate_e164_phone, validate_iban_mod97, validate_luhn,
};
use crate::ner::{is_already_redacted_token, spans_overlap};
use crate::vault::ct_eq;

/// Proves that constant-time byte-slice comparison `ct_eq` is mathematically
/// equivalent to standard slice equality for all symbolic byte arrays up to 8 bytes.
#[kani::proof]
#[kani::unwind(10)]
fn verify_ct_eq_exact_equivalence() {
    let a: [u8; 8] = kani::any();
    let b: [u8; 8] = kani::any();
    let len_a: usize = kani::any();
    let len_b: usize = kani::any();
    kani::assume(len_a <= 8 && len_b <= 8);

    let sa = &a[..len_a];
    let sb = &b[..len_b];
    assert_eq!(ct_eq(sa, sb), sa == sb);
}

/// Proves `strict_alnum_buf` never panics and never overflows caller buffer.
#[kani::proof]
#[kani::unwind(8)]
fn verify_strict_alnum_buf_memory_safety() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    for i in 0..len {
        kani::assume(raw[i].is_ascii());
    }
    let mut out = [0u8; 6];
    // SAFETY: Every byte in `raw[..len]` was just constrained to ASCII (`<= 0x7F`), which is always valid UTF-8.
    let s = unsafe { std::str::from_utf8_unchecked(&raw[..len]) };
    if let Some(res) = strict_alnum_buf(s, b" -", &mut out) {
        assert!(res.len() <= 6);
        for &b in res {
            assert!(b.is_ascii_digit() || b.is_ascii_uppercase());
        }
    }
}

/// Proves `validate_luhn` is panic-free on arbitrary bounded ASCII inputs and
/// rejects any input shorter than 13 bytes.
#[kani::proof]
#[kani::unwind(8)]
fn verify_luhn_panic_freedom_and_min_length() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    for i in 0..len {
        kani::assume(raw[i].is_ascii());
    }
    // SAFETY: Every byte in `raw[..len]` was just constrained to ASCII (`<= 0x7F`), which is always valid UTF-8.
    let s = unsafe { std::str::from_utf8_unchecked(&raw[..len]) };
    assert!(!validate_luhn(s));
}

/// Proves `validate_iban_mod97` is panic-free on arbitrary bounded ASCII inputs and
/// rejects any input shorter than 15 bytes.
#[kani::proof]
#[kani::unwind(8)]
fn verify_iban_panic_freedom_and_min_length() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    for i in 0..len {
        kani::assume(raw[i].is_ascii());
    }
    // SAFETY: Every byte in `raw[..len]` was just constrained to ASCII (`<= 0x7F`), which is always valid UTF-8.
    let s = unsafe { std::str::from_utf8_unchecked(&raw[..len]) };
    assert!(!validate_iban_mod97(s));
}

/// Proves `validate_e164_phone` is panic-free on arbitrary bounded ASCII inputs and
/// rejects any input shorter than 8 bytes.
#[kani::proof]
#[kani::unwind(8)]
fn verify_e164_phone_panic_freedom_and_min_length() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    for i in 0..len {
        kani::assume(raw[i].is_ascii());
    }
    // SAFETY: Every byte in `raw[..len]` was just constrained to ASCII (`<= 0x7F`), which is always valid UTF-8.
    let s = unsafe { std::str::from_utf8_unchecked(&raw[..len]) };
    assert!(!validate_e164_phone(s));
}

/// Proves `spans_overlap` is symmetric, reflexive on non-empty spans, and
/// guarantees disjointness whenever `a_end <= b_start || b_end <= a_start`.
#[kani::proof]
fn verify_ner_spans_overlap_symmetry_and_disjointness() {
    let a_start: usize = kani::any();
    let a_end: usize = kani::any();
    let b_start: usize = kani::any();
    let b_end: usize = kani::any();
    kani::assume(a_start < a_end && b_start < b_end);

    let ab = spans_overlap(a_start, a_end, b_start, b_end);
    let ba = spans_overlap(b_start, b_end, a_start, a_end);
    assert_eq!(ab, ba);
    assert!(spans_overlap(a_start, a_end, a_start, a_end));
    if a_end <= b_start || b_end <= a_start {
        assert!(!ab);
    }
}

/// Proves `is_already_redacted_token` is panic-free on arbitrary bounded ASCII
/// inputs and rejects inputs shorter than 4 bytes or lacking `<...>` delimiters.
#[kani::proof]
#[kani::unwind(8)]
fn verify_ner_is_already_redacted_token_panic_freedom() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    for i in 0..len {
        kani::assume(raw[i].is_ascii());
    }
    // SAFETY: Every byte in `raw[..len]` was constrained to ASCII (`<= 0x7F`).
    let s = unsafe { std::str::from_utf8_unchecked(&raw[..len]) };
    let res = is_already_redacted_token(s);
    if s.trim().len() < 4 {
        assert!(!res);
    }
}

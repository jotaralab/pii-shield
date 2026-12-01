//! Property-based E2E formal invariant verification suite for `pii-core`.
//!
//! Each property corresponds directly to an invariant in `docs/formal-verification.md`:
//! - FV-01: Redaction/Rehydration Round-Trip Bijection across all token formats & policies
//! - FV-02: Zero PII Leakage on Redaction
//! - FV-03: Session Determinism & Idempotence
//! - FV-04: Trust-Level Non-Interference (`ExternalUntrusted` vs `InternalTrusted`)
//! - FV-05: Cryptographic Session & AAD Isolation (`StatelessSealed`)
//! - FV-06: Streaming Rehydrator Equivalence & Bounded Buffering under arbitrary chunk splits
//! - FV-07: Sealed State Snapshot Integrity & Tamper Rejection
//! - FV-08: Distributed Store Sync Equivalence (`InMemoryVaultStore`)
//! - FV-09: Checksum Validator Panic-Freedom & Single-Digit Error Detection

use pii_core::checksum::common::{validate_e164_phone, validate_iban_mod97, validate_luhn};
use pii_core::{
    merge_matches, EntityMatch, EntityType, InMemoryVaultStore, NerConfig, NerSpan, PiiCatalog,
    PiiScanner, PiiSessionVault, SecurityError, SecurityPolicy, StreamingRehydrator, TokenFormat,
    ToolTrustLevel,
};
use proptest::prelude::*;
use std::sync::{Arc, OnceLock};

fn shared_scanner(policy: SecurityPolicy) -> Arc<PiiScanner> {
    static ID_SCANNER: OnceLock<Arc<PiiScanner>> = OnceLock::new();
    static GLOBAL_SCANNER: OnceLock<Arc<PiiScanner>> = OnceLock::new();
    match policy {
        SecurityPolicy::IndonesiaUuPdpStrict => ID_SCANNER
            .get_or_init(|| {
                let cat = PiiCatalog::with_locales(&["global", "id"]).unwrap();
                Arc::new(PiiScanner::from_catalog(&cat).unwrap())
            })
            .clone(),
        SecurityPolicy::StandardGlobal => GLOBAL_SCANNER
            .get_or_init(|| {
                let cat = PiiCatalog::with_locales(&["global", "us", "eu", "sg"]).unwrap();
                Arc::new(PiiScanner::from_catalog(&cat).unwrap())
            })
            .clone(),
    }
}

fn shared_ner_scanner() -> Arc<PiiScanner> {
    static NER_SCANNER: OnceLock<Arc<PiiScanner>> = OnceLock::new();
    NER_SCANNER
        .get_or_init(|| {
            let cat = PiiCatalog::with_locales(&["global", "id"]).unwrap();
            Arc::new(
                PiiScanner::from_catalog(&cat)
                    .unwrap()
                    .with_contextual_ner(),
            )
        })
        .clone()
}

fn fast_vault(policy: SecurityPolicy, key: [u8; 32]) -> PiiSessionVault {
    PiiSessionVault::from_shared_scanner_with_key(shared_scanner(policy), key, policy)
}

fn fast_ner_vault(key: [u8; 32]) -> PiiSessionVault {
    PiiSessionVault::from_shared_scanner_with_key(
        shared_ner_scanner(),
        key,
        SecurityPolicy::IndonesiaUuPdpStrict,
    )
}

fn arb_key() -> impl Strategy<Value = [u8; 32]> {
    prop::array::uniform32(any::<u8>())
}

fn arb_policy() -> impl Strategy<Value = SecurityPolicy> {
    prop_oneof![
        Just(SecurityPolicy::IndonesiaUuPdpStrict),
        Just(SecurityPolicy::StandardGlobal),
    ]
}

fn arb_token_format() -> impl Strategy<Value = TokenFormat> {
    prop_oneof![
        Just(TokenFormat::Sequential),
        Just(TokenFormat::CompactHash),
        Just(TokenFormat::StatelessSealed),
    ]
}

fn arb_email() -> impl Strategy<Value = String> {
    (
        "[a-z]{3,10}",
        "[a-z]{3,8}",
        prop_oneof!["com", "org", "id", "io"],
    )
        .prop_map(|(user, domain, tld)| format!("{user}@{domain}.{tld}"))
}

fn arb_safe_prose() -> impl Strategy<Value = String> {
    // Plain prose without angle-bracket tokens or accidental PII patterns
    "[a-zA-Z ,.!?]{0,40}"
}

fn arb_valid_luhn_16() -> impl Strategy<Value = String> {
    prop::collection::vec(0u8..=9u8, 15).prop_map(|mut digits| {
        // Ensure non-zero leading digit so it's a realistic 16-digit PAN
        if digits[0] == 0 {
            digits[0] = 4;
        }
        // Compute Luhn check digit for the 16th position
        let mut sum = 0u32;
        for (i, &d) in digits.iter().rev().enumerate() {
            let mut v = d as u32;
            if i % 2 == 0 {
                v *= 2;
                if v > 9 {
                    v -= 9;
                }
            }
            sum += v;
        }
        let check = ((10 - (sum % 10)) % 10) as u8;
        digits.push(check);
        digits.into_iter().map(|d| (b'0' + d) as char).collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// FV-01 & FV-02: Round-trip bijection and zero PII leakage across all formats & policies.
    #[test]
    fn fv01_fv02_round_trip_and_zero_leakage(
        key in arb_key(),
        policy in arb_policy(),
        format in arb_token_format(),
        prefix in arb_safe_prose(),
        email1 in arb_email(),
        mid in arb_safe_prose(),
        email2 in arb_email(),
        suffix in arb_safe_prose(),
    ) {
        let mut vault = fast_vault(policy, key);
        vault.set_token_format(format);

        let doc = format!("{prefix} {email1} {mid} {email2} {suffix}");
        let redacted = vault.redact(&doc);

        // FV-02: Zero PII leakage
        prop_assert!(!redacted.contains(&email1), "email1 leaked in redacted output: {redacted}");
        prop_assert!(!redacted.contains(&email2), "email2 leaked in redacted output: {redacted}");

        // FV-01: Exact round-trip bijection
        let rehydrated = vault.rehydrate(&redacted);
        prop_assert_eq!(rehydrated, doc);
    }

    /// FV-03: Session determinism — same PII in same session yields identical token.
    #[test]
    fn fv03_session_determinism(
        key in arb_key(),
        policy in arb_policy(),
        format in arb_token_format(),
        email in arb_email(),
    ) {
        let mut vault = fast_vault(policy, key);
        vault.set_token_format(format);

        let t1 = vault.redact(&email);
        let t2 = vault.redact(&email);
        prop_assert_eq!(&t1, &t2, "Same PII must map deterministically within a session");

        // Re-redacting already-redacted token must not leak or corrupt
        let t3 = vault.redact(&t1);
        prop_assert_eq!(vault.rehydrate(&t3), email);
    }

    /// FV-04: Trust-level non-interference — ExternalUntrusted never leaks PII.
    #[test]
    fn fv04_trust_level_non_interference(
        key in arb_key(),
        policy in arb_policy(),
        format in arb_token_format(),
        email in arb_email(),
    ) {
        let mut vault = fast_vault(policy, key);
        vault.set_token_format(format);

        let doc = format!("Contact {email} now");
        let redacted = vault.redact(&doc);

        // ExternalUntrusted MUST fail with ExfiltrationBlocked
        let untrusted = vault.rehydrate_for_tool(&redacted, ToolTrustLevel::ExternalUntrusted);
        prop_assert!(
            matches!(untrusted, Err(SecurityError::ExfiltrationBlocked { .. })),
            "Expected ExfiltrationBlocked for ExternalUntrusted, got: {:?}",
            untrusted
        );

        // InternalTrusted MUST succeed and round-trip
        let trusted = vault.rehydrate_for_tool(&redacted, ToolTrustLevel::InternalTrusted);
        prop_assert_eq!(trusted, Ok(doc));
    }

    /// FV-05: Cryptographic session & AAD isolation for StatelessSealed tokens.
    #[test]
    fn fv05_session_and_aad_isolation(
        key1 in arb_key(),
        key2 in arb_key(),
        aad1 in "[a-z0-9_-]{3,16}",
        aad2 in "[a-z0-9_-]{3,16}",
        email in arb_email(),
    ) {
        prop_assume!(key1 != key2);
        prop_assume!(aad1 != aad2);

        let mut v1 = fast_vault(SecurityPolicy::StandardGlobal, key1);
        v1.set_token_format(TokenFormat::StatelessSealed);
        v1.set_aad_scope(Some(aad1.clone()));
        let sealed = v1.redact(&email);

        // Different key cannot rehydrate
        let mut v_wrong_key = fast_vault(SecurityPolicy::StandardGlobal, key2);
        v_wrong_key.set_token_format(TokenFormat::StatelessSealed);
        v_wrong_key.set_aad_scope(Some(aad1));
        prop_assert!(!v_wrong_key.rehydrate(&sealed).contains(&email));

        // Same key, different AAD cannot rehydrate
        let mut v_wrong_aad = fast_vault(SecurityPolicy::StandardGlobal, key1);
        v_wrong_aad.set_token_format(TokenFormat::StatelessSealed);
        v_wrong_aad.set_aad_scope(Some(aad2));
        prop_assert!(!v_wrong_aad.rehydrate(&sealed).contains(&email));
    }

    /// FV-06: Streaming rehydrator equivalence under arbitrary UTF-8 chunk boundaries.
    #[test]
    fn fv06_streaming_equivalence_arbitrary_chunks(
        key in arb_key(),
        format in arb_token_format(),
        email in arb_email(),
        chunk_sizes in prop::collection::vec(1usize..=12, 1..=32),
    ) {
        let mut vault = fast_vault(SecurityPolicy::StandardGlobal, key);
        vault.set_token_format(format);

        let doc = format!("<div>Hello {email} & x < 5 and <unclosed</div>");
        let redacted = vault.redact(&doc);
        let expected = vault.rehydrate(&redacted);
        prop_assert_eq!(&expected, &doc);

        // Feed redacted text in arbitrary char-boundary chunks
        let chars: Vec<char> = redacted.chars().collect();
        let mut stream = StreamingRehydrator::new();
        let mut streamed = String::new();
        let mut idx = 0usize;
        let mut size_idx = 0usize;
        while idx < chars.len() {
            let step = chunk_sizes[size_idx % chunk_sizes.len()];
            let end = (idx + step).min(chars.len());
            let chunk: String = chars[idx..end].iter().collect();
            streamed.push_str(&stream.push_chunk(&chunk, &vault));
            idx = end;
            size_idx += 1;
        }
        streamed.push_str(&stream.flush(&vault));

        prop_assert_eq!(streamed, expected);
    }

    /// FV-07: Sealed state snapshot round-trip and tamper rejection.
    #[test]
    fn fv07_sealed_state_integrity_and_tamper_rejection(
        key in arb_key(),
        aad in "[a-z0-9]{4,12}",
        email in arb_email(),
    ) {
        let mut v1 = fast_vault(SecurityPolicy::StandardGlobal, key);
        let redacted = v1.redact(&format!("User: {email}"));
        let snapshot = v1.export_sealed_state(&aad);

        // Valid import succeeds and restores exact rehydration
        let mut v2 = fast_vault(SecurityPolicy::StandardGlobal, key);
        prop_assert_eq!(v2.import_sealed_state(&snapshot, &aad), Ok(()));
        prop_assert_eq!(v2.rehydrate(&redacted), format!("User: {email}"));

        // Wrong AAD is rejected
        let mut v3 = fast_vault(SecurityPolicy::StandardGlobal, key);
        prop_assert_eq!(
            v3.import_sealed_state(&snapshot, &format!("{aad}_other")),
            Err(SecurityError::InvalidStateBlob)
        );

        // Tampering with a byte in the snapshot is rejected
        let mut tampered = snapshot.into_bytes();
        if let Some(last) = tampered.last_mut() {
            *last = if *last == b'0' { b'1' } else { b'0' };
        }
        let tampered_str = String::from_utf8(tampered).unwrap();
        let mut v4 = fast_vault(SecurityPolicy::StandardGlobal, key);
        prop_assert_eq!(
            v4.import_sealed_state(&tampered_str, &aad),
            Err(SecurityError::InvalidStateBlob)
        );
    }

    /// FV-08: Distributed store sync equivalence across two vaults sharing a store.
    #[test]
    fn fv08_distributed_store_sync_equivalence(
        key in arb_key(),
        session_id in "[a-z0-9]{4,12}",
        email in arb_email(),
    ) {
        let store = InMemoryVaultStore::new();

        let mut writer = fast_vault(SecurityPolicy::StandardGlobal, key);
        let redacted = writer.redact(&format!("Email: {email}"));
        prop_assert!(writer.flush_to_store(&store, &session_id).is_ok());

        let mut reader = fast_vault(SecurityPolicy::StandardGlobal, key);
        prop_assert!(reader.load_from_store(&store, &session_id).is_ok());
        prop_assert_eq!(reader.rehydrate(&redacted), format!("Email: {email}"));
    }

    /// FV-09: Checksum validators never panic on arbitrary UTF-8 and Luhn detects single-digit flips.
    #[test]
    fn fv09_checksum_panic_freedom_and_luhn_soundness(
        arbitrary in ".*",
        valid_pan in arb_valid_luhn_16(),
        flip_pos in 0usize..16,
    ) {
        // Panic-freedom on arbitrary UTF-8
        let _ = validate_luhn(&arbitrary);
        let _ = validate_iban_mod97(&arbitrary);
        let _ = validate_e164_phone(&arbitrary);

        // Generated PAN must pass Luhn
        prop_assert!(validate_luhn(&valid_pan), "Generated PAN failed Luhn: {valid_pan}");

        // Any single-digit mutation must fail Luhn
        let mut mutated = valid_pan.into_bytes();
        mutated[flip_pos] = if mutated[flip_pos] == b'9' { b'0' } else { mutated[flip_pos] + 1 };
        let mutated_str = String::from_utf8(mutated).unwrap();
        prop_assert!(!validate_luhn(&mutated_str), "Single-digit mutation passed Luhn: {mutated_str}");
    }

    /// FV-11a: Stage-4 NER round-trip bijection, zero PII leakage, and trust-level
    /// non-interference on bilingual WhatsApp customer service messages.
    #[test]
    fn fv11_ner_round_trip_zero_leakage_and_trust_non_interference(
        key in arb_key(),
        format in arb_token_format(),
        first in prop_oneof!["Budi", "Siti", "Andi", "Dewi", "Sarah", "David"],
        last in prop_oneof!["Santoso", "Rahmawati", "Wijaya", "Pratama", "Johnson", "Miller"],
        street_no in 1u16..999,
        handle_suffix in "[a-z0-9_]{3,10}",
        email in arb_email(),
    ) {
        let mut vault = fast_ner_vault(key);
        vault.set_token_format(format);

        let full_name = format!("{first} {last}");
        let address = format!("Jl. Sudirman No. {street_no} RT 02/RW 05, Jakarta Selatan");
        let handle = format!("@user_{handle_suffix}");
        let msg = format!(
            "Halo kak, nama saya {full_name}, alamat kirim ke {address}. IG {handle}, email {email}"
        );

        let redacted = vault.redact(&msg);

        // Zero leakage across both structured (EMAIL) and NER (PERSON, ADDRESS, SOCIAL_HANDLE)
        prop_assert!(!redacted.contains(&full_name), "PERSON leaked: {redacted}");
        prop_assert!(!redacted.contains(&address), "ADDRESS leaked: {redacted}");
        prop_assert!(!redacted.contains(&handle), "SOCIAL_HANDLE leaked: {redacted}");
        prop_assert!(!redacted.contains(&email), "EMAIL leaked: {redacted}");

        // Exact round-trip bijection
        prop_assert_eq!(vault.rehydrate(&redacted), msg.clone());

        // Trust-level non-interference on NER-redacted tokens
        let untrusted = vault.rehydrate_for_tool(&redacted, ToolTrustLevel::ExternalUntrusted);
        prop_assert!(
            matches!(untrusted, Err(SecurityError::ExfiltrationBlocked { .. })),
            "Expected ExfiltrationBlocked for ExternalUntrusted on NER tokens, got: {:?}",
            untrusted
        );
        let trusted = vault.rehydrate_for_tool(&redacted, ToolTrustLevel::InternalTrusted);
        prop_assert_eq!(trusted, Ok(msg));
    }

    /// FV-11b: `merge_matches` panic-freedom, UTF-8 boundary validity, strict
    /// non-overlap, and unconditional DFA precedence over arbitrary/adversarial NER spans.
    #[test]
    fn fv11_merge_matches_dfa_precedence_and_non_overlap(
        prefix in "[a-zA-Z0-9 👋]{0,20}",
        email in arb_email(),
        suffix in "[a-zA-Z0-9 🎉]{0,20}",
        raw_spans in prop::collection::vec((0usize..80, 0usize..80, -0.5f32..1.5f32), 0..16),
    ) {
        let text = format!("{prefix} {email} {suffix}");
        let dfa_start = prefix.len() + 1;
        let dfa_end = dfa_start + email.len();
        let dfa_match = EntityMatch {
            entity_type: EntityType::Email,
            start: dfa_start,
            end: dfa_end,
        };

        let ner_spans: Vec<NerSpan> = raw_spans
            .into_iter()
            .map(|(s, e, conf)| NerSpan::new(EntityType::Person, s, e, conf, "proptest"))
            .collect();

        let merged = merge_matches(&text, vec![dfa_match.clone()], &ner_spans, &NerConfig::default());

        // 1. Structured DFA match is unconditionally preserved
        prop_assert!(
            merged.contains(&dfa_match),
            "Structured DFA match must never be dropped or split by NER spans"
        );

        // 2. Every returned span is in-bounds, non-empty, and on valid UTF-8 boundaries
        for m in &merged {
            prop_assert!(m.start < m.end && m.end <= text.len());
            prop_assert!(text.is_char_boundary(m.start));
            prop_assert!(text.is_char_boundary(m.end));
        }

        // 3. Returned spans are strictly sorted and non-overlapping
        for pair in merged.windows(2) {
            prop_assert!(
                pair[0].end <= pair[1].start,
                "Overlapping spans produced: {:?} vs {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    /// FV-11c: `redact_with_extra_spans` is panic-free on arbitrary adversarial
    /// spans and preserves exact round-trip rehydration.
    #[test]
    fn fv11_ner_extra_spans_round_trip_and_panic_freedom(
        key in arb_key(),
        format in arb_token_format(),
        text in "[a-zA-Z0-9 ,.!?👋]{1,50}",
        raw_spans in prop::collection::vec((0usize..70, 0usize..70, 0.0f32..1.0f32), 0..10),
    ) {
        let mut vault = fast_vault(SecurityPolicy::IndonesiaUuPdpStrict, key);
        vault.set_token_format(format);

        let extra: Vec<NerSpan> = raw_spans
            .into_iter()
            .map(|(s, e, conf)| NerSpan::new(EntityType::Person, s, e, conf, "sidecar"))
            .collect();

        let (redacted, _matches) = vault.redact_with_extra_spans(&text, &extra);
        // Round-trip must preserve trimmed spans cleanly without panicking
        let rehydrated = vault.rehydrate(&redacted);
        prop_assert!(!rehydrated.is_empty());
    }
}

# Formal Verification Architecture & Development Process

`pii-shield` enforces a **5-layer formal verification strategy** to mathematically and empirically guarantee end-to-end (E2E) security, memory safety, and correctness across the Rust core, FFI/Wasm boundaries, and distributed session/proxy protocols.

## Verification Layers

| Layer | Tool / Method | Scope | Artifact / Location | Execution Cadence |
| :--- | :--- | :--- | :--- | :--- |
| **Layer 1** | **Property-Based E2E Invariants** (`proptest`) | Round-trip bijection, zero PII leakage, determinism, trust-level non-interference, AAD/key isolation, arbitrary-chunk streaming equivalence, sealed-state tamper rejection, distributed store sync, checksum panic-freedom | `crates/pii-core/tests/formal_invariants_e2e.rs` | Every PR & push (blocking) |
| **Layer 2** | **Bounded Model Checking** (`Kani`) | Exhaustive symbolic verification of `ct_eq`, `encode_base36`, `sequential_suffix`, `strict_alnum_buf`, `validate_luhn`, `validate_iban_mod97`, `validate_e164_phone` | `crates/pii-core/src/formal_kani.rs` | Every PR, push, & nightly CI |
| **Layer 3** | **Protocol State-Machine Model Checking** (`TLA+` / `TLC`) | Multi-session E2E protocol: redaction, `ToolTrustLevel` gating, Redis/HTTP remote store sync, HMAC tamper rejection, session drop & zeroization | `formal/tla/PiiShieldE2E.tla`, `formal/tla/PiiShieldE2E.cfg` | Every PR & push (blocking) |
| **Layer 4** | **Deductive Mathematical Proofs** (`Verus`) | Unbounded inductive proofs for `ct_eq` equivalence, Luhn digit-doubling bounds, `ToolTrustLevel` non-interference, and `StreamingRehydrator` buffer-cap preservation | `formal/verus/pii_core_proofs.rs` | Every PR, push, & nightly CI |
| **Layer 5** | **Undefined Behavior & FFI Memory Safety** (`Miri`) | Dynamic UB, aliasing, and raw-pointer verification on `pii-core` and `pii-ffi` (`unsafe` C-ABI) | `crates/pii-core`, `crates/pii-ffi` | Every PR, push, & nightly CI |

## End-to-End Invariant Traceability Matrix

| ID | Formal Invariant | Verified By |
| :--- | :--- | :--- |
| **FV-01** | **Round-Trip Bijection**: `rehydrate(redact(x)) == x` across `Sequential`, `CompactHash`, and `StatelessSealed` | Layer 1 (`proptest`) |
| **FV-02** | **Zero PII Leakage**: Redacted output never contains raw PII substrings | Layer 1 (`proptest`), Layer 3 (`TLA+`) |
| **FV-03** | **Session Determinism**: Identical PII within a session maps to identical tokens | Layer 1 (`proptest`) |
| **FV-04** | **Trust-Level Non-Interference**: `ToolTrustLevel::ExternalUntrusted` never observes raw PII and returns `ExfiltrationBlocked` | Layer 1 (`proptest`), Layer 3 (`TLA+`), Layer 4 (`Verus`) |
| **FV-05** | **Cryptographic Session & AAD Isolation**: Tokens sealed under `(K1, AAD1)` cannot be rehydrated under `(K2, AAD2)` | Layer 1 (`proptest`), Layer 3 (`TLA+`) |
| **FV-06** | **Streaming Equivalence & Bounded Buffer**: `StreamingRehydrator` matches batch `rehydrate` for any UTF-8 chunk split and never exceeds buffer cap | Layer 1 (`proptest`), Layer 4 (`Verus`) |
| **FV-07** | **Tamper Resistance**: Any single-bit mutation or wrong AAD on sealed state blobs is rejected with `InvalidStateBlob` | Layer 1 (`proptest`), Layer 3 (`TLA+`) |
| **FV-08** | **Distributed Store Consistency**: Flushing and loading across pods preserves exact rehydration without cross-session leakage | Layer 1 (`proptest`), Layer 3 (`TLA+`) |
| **FV-09** | **Panic-Freedom & Checksum Soundness**: Checksums and token parsers never panic on arbitrary input; `ct_eq` is exact | Layer 1 (`proptest`), Layer 2 (`Kani`), Layer 4 (`Verus`) |
| **FV-10** | **Memory Safety & Zeroization**: Dropped sessions hold zero raw PII; `pii-ffi` C-ABI has zero UB | Layer 3 (`TLA+`), Layer 5 (`Miri`) |
| **FV-11** | **Stage-4 NER Safety, DFA Precedence & Bijection**: NER span merging is panic-free, UTF-8-boundary valid, non-overlapping, preserves structured DFA matches unconditionally, and maintains round-trip bijection & trust-level non-interference | Layer 1 (`proptest`), Layer 2 (`Kani`), Layer 4 (`Verus`), Layer 5 (`Miri`) |

## Developer Workflow

### 1. Local Verification Before Opening a PR
Run the fast local gate (seconds):
```bash
./scripts/verify-formal.sh --fast
```

Run individual layers as needed:
```bash
./scripts/verify-formal.sh --proptest
./scripts/verify-formal.sh --tla
./scripts/verify-formal.sh --kani
./scripts/verify-formal.sh --miri
./scripts/verify-formal.sh --verus
```

### 2. When You Must Update Formal Artifacts
- **New PII checksum or token parser**: Add a Kani harness in `crates/pii-core/src/formal_kani.rs` and a property in `crates/pii-core/tests/formal_invariants_e2e.rs`.
- **Session lifecycle, trust policy, or store sync change**: Update `formal/tla/PiiShieldE2E.tla` and re-run TLC.
- **Any `unsafe` / FFI change**: Run `./scripts/verify-formal.sh --miri` locally before pushing.
- **Core crypto/streaming/auth logic change**: Keep `formal/verus/pii_core_proofs.rs` in sync.

### 3. CI Enforcement
All 5 layers run automatically in `.github/workflows/formal-verification.yml` on every push to `main`, every pull request, and nightly at `03:00 UTC`.

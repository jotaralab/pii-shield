## Summary
<!-- Describe what changed and why. -->

## Formal Verification & Security Checklist
<!-- Required for any changes to pii-core, pii-ffi, pii-store-redis, pii-mcp-proxy, pii-server, or formal/ -->

- [ ] **Layer 1 (`proptest`)**: Ran `./scripts/verify-formal.sh --proptest` (or `cargo test -p pii-core --test formal_invariants_e2e`) and added/updated property tests for any new invariants.
- [ ] **Layer 2 (`Kani`)**: Updated `crates/pii-core/src/formal_kani.rs` if modifying crypto primitives, checksums, or token parsing.
- [ ] **Layer 3 (`TLA+`)**: Updated `formal/tla/PiiShieldE2E.tla` if modifying session lifecycle, `ToolTrustLevel` enforcement, or distributed store sync semantics.
- [ ] **Layer 4 (`Verus`)**: Updated `formal/verus/pii_core_proofs.rs` if modifying proven core algorithms (`ct_eq`, Luhn, streaming bounds, trust authorization).
- [ ] **Layer 5 (`Miri`)**: Verified any `unsafe` or FFI changes under Miri (`./scripts/verify-formal.sh --miri`).
- [ ] **Standard CI**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked` pass.

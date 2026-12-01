#!/usr/bin/env bash
# Unified Formal Verification Runner for pii-shield.
#
# Usage:
#   ./scripts/verify-formal.sh --fast      # PR gate: proptest E2E invariants + TLA+ TLC (if installed)
#   ./scripts/verify-formal.sh --all       # Run all available layers (proptest, TLA+, Kani, Miri, Verus)
#   ./scripts/verify-formal.sh --proptest  # Run property-based E2E formal invariants
#   ./scripts/verify-formal.sh --tla       # Run TLA+ TLC model checker on formal/tla/PiiShieldE2E.tla
#   ./scripts/verify-formal.sh --kani      # Run Kani bounded model checking harnesses
#   ./scripts/verify-formal.sh --miri      # Run Miri UB & FFI memory-safety checks
#   ./scripts/verify-formal.sh --verus     # Run Verus deductive proofs

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:---fast}"

run_proptest() {
  echo "==> [Layer 1] Running proptest E2E formal invariants (pii-core)..."
  cargo test -p pii-core --test formal_invariants_e2e --locked
}

run_tla() {
  echo "==> [Layer 3] Running TLA+ TLC model checker (formal/tla/PiiShieldE2E.tla)..."
  local jar="${TLA2TOOLS_JAR:-$HOME/.local/share/tla2tools/tla2tools.jar}"
  if [[ -f "$jar" ]]; then
    java -XX:+UseParallelGC -cp "$jar" tlc2.TLC \
      -workers auto \
      -config formal/tla/PiiShieldE2E.cfg \
      formal/tla/PiiShieldE2E.tla
  elif command -v tlc >/dev/null 2>&1; then
    tlc -config formal/tla/PiiShieldE2E.cfg formal/tla/PiiShieldE2E.tla
  else
    echo "WARN: tla2tools.jar / tlc not found. Set TLA2TOOLS_JAR or install TLA+ toolbox."
    return 1
  fi
}

run_kani() {
  echo "==> [Layer 2] Running Kani bounded model checking (pii-core)..."
  if command -v cargo-kani >/dev/null 2>&1 || cargo kani --version >/dev/null 2>&1; then
    cargo kani -p pii-core
  else
    echo "WARN: cargo-kani not installed. Install via: cargo install --locked kani-verifier && cargo kani setup"
    return 1
  fi
}

run_miri() {
  echo "==> [Layer 5] Running Miri UB & memory-safety checks (pii-core)..."
  if rustup toolchain list | grep -q nightly; then
    MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test -p pii-core --lib checksum::
    MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test -p pii-core --lib ner::tests::normalizes_standard_ner_labels
    MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test -p pii-core --lib ner::tests::merge_prefers_structured_dfa_over_overlapping_ner
  else
    echo "WARN: nightly toolchain with miri not installed. Install via: rustup toolchain install nightly --component miri --component rust-src"
    return 1
  fi
}

run_verus() {
  echo "==> [Layer 4] Running Verus deductive proofs (formal/verus/pii_core_proofs.rs)..."
  if command -v verus >/dev/null 2>&1; then
    verus formal/verus/pii_core_proofs.rs
  else
    echo "WARN: verus not installed. See https://github.com/verus-lang/verus/releases"
    return 1
  fi
}

case "$MODE" in
  --fast)
    run_proptest
    if [[ -f "${TLA2TOOLS_JAR:-$HOME/.local/share/tla2tools/tla2tools.jar}" ]] || command -v tlc >/dev/null 2>&1; then
      run_tla
    else
      echo "INFO: Skipping TLA+ TLC in --fast mode (tla2tools.jar not installed locally; enforced in CI)."
    fi
    ;;
  --all)
    run_proptest
    run_tla
    run_kani
    run_miri
    run_verus
    ;;
  --proptest) run_proptest ;;
  --tla)      run_tla ;;
  --kani)     run_kani ;;
  --miri)     run_miri ;;
  --verus)    run_verus ;;
  *)
    echo "Unknown mode: $MODE"
    echo "Usage: $0 [--fast|--all|--proptest|--tla|--kani|--miri|--verus]"
    exit 2
    ;;
esac

echo "==> Formal verification ($MODE) completed successfully."

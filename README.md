# 🛡️ pii-shield

> **Sub-millisecond, Stateful PII Redaction & Reversible Pseudonymization Engine for AI Agents, MCP Servers, and Edge Runtimes.**  
> Built by [Jotara Lab](https://jotaralab.com) (`jotaralab/pii-shield`)

[![License](https://img.shields.io/badge/license-Apache%202.0%20%2F%20MIT-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org/)
[![Wasm Ready](https://img.shields.io/badge/wasm-%3C250KB-blueviolet.svg)](#wasm-cloudflare-workers)
[![UU PDP & International](https://img.shields.io/badge/PII-UU%20PDP%20%7C%20GDPR%20%7C%20CCPA-emerald.svg)](#built-in-entity-recognizers)

`pii-shield` is an embeddable, zero-backtracking PII firewall engineered in Rust. Unlike traditional regex scanners or heavy Python sidecars (like Microsoft Presidio), `pii-shield` uses a **Declarative i18n Rule Catalog**, a **3-Stage Cascading Sieve**, and a **Session-Scoped Bi-Directional Vault** so AI agents can reason over sensitive user data, execute database/MCP tool calls, and stream responses—without a single byte of raw PII ever reaching the LLM provider.

---

## ✨ Why `pii-shield`?

| Feature | `pii-shield` | Microsoft Presidio | Regex Scanners | LLM Guardrails |
| :--- | :--- | :--- | :--- | :--- |
| **P99 Latency** | **`< 0.1 ms`** (short msg, in-process; `~0.2–1.6 ms` @ 2 KB) | `45 - 180 ms` | Variable (ReDoS risk) | `250 - 800 ms` |
| **Memory Footprint** | **`~6–10 MB` RSS** (`pii-server`, `global,id`, no ML) | `600 MB+` (Python/spaCy) | `< 10 MB` | `2 GB+` |
| **Agent Tool Rehydration** | **Native (`PiiSessionVault`)** | Manual external DB | None | None |
| **Streaming Token Support** | **Stateful Lookahead Buffer** | Full-text only | Full-text only | Full-text only |
| **Indonesian / SEA PII (UU PDP)** | **Built-in Checksum Validation** | Custom plugins required | High false positives | Unreliable |
| **International PII (US, EU, SG)** | **Declarative TOML Catalog** | Hardcoded logic | High false positives | Unreliable |
| **Browser / Edge Wasm** | **Yes (`< 250KB` `.wasm`)** | No | JS-only | No |

---

## 🏗️ Architecture: The 3-Stage Cascading Sieve

```text
[Input Stream / Text]
         │
         ▼
┌─────────────────────────────────────────────────────────────┐
│ Stage 1: Word-Boundary Multi-Pattern DFA Scan                │
│ Fast O(N) candidate detection via regex-automata            │
└───────┬─────────────────────────────────────────────────────┘
        │ Candidate matches (start..end)
        ▼
┌─────────────────────────────────────────────────────────────┐
│ Stage 2: UTF-8 Safe Context Keyword & Priority Scoring       │
│ ±48 byte context window boosts confidence & disambiguates   │
└───────┬─────────────────────────────────────────────────────┘
        │ Scored candidate rules
        ▼
┌─────────────────────────────────────────────────────────────┐
│ Stage 3: Algorithmic Checksum & Structural Verification      │
│ Luhn, Kemendagri NIK (38 prov), NPWP, SSN, IBAN, SG NRIC   │
└───────┬─────────────────────────────────────────────────────┘
        │ Verified EntityMatch
        ▼
   [PiiSessionVault: Consistent Pseudonymization Token]
```

---

<a id="wasm-cloudflare-workers"></a>

## 📦 Workspace Crates

- **`crates/pii-core`**: Pure Rust engine. Declarative TOML locale catalogs (`rules/*.toml`), multi-pattern DFA scanner, algorithmic checksum verifiers (Luhn, Indonesian NIK/NPWP/Phone, US SSN, IBAN, SG NRIC), `PiiSessionVault` with `Zeroize` memory wiping, 3-layer taint-tracking ACLs, and streaming lookahead rehydration.
- **`crates/pii-wasm`**: `wasm-bindgen` bindings for Browser demos, Cloudflare Workers, and Vercel Edge middleware.
- **`crates/pii-ffi`**: C-ABI (`cbindgen`) thread-safe exports for zero-overhead embedding in Go, C/C++, Ruby, Elixir, and Python.
- **`crates/pii-mcp-proxy`**: Fail-closed bidirectional STDIO wrapper for Model Context Protocol (MCP) servers that automatically rehydrates tool arguments and scrubs tool outputs.
- **`crates/pii-store-redis`**: Valkey / Redis backed `PiiVaultStore` adapter for distributed multi-pod sessions (atomic `MULTI`/`HSET`/`EXPIRE`/`EXEC` writes and per-session TTLs).
- **`crates/pii-server`**: Production HTTP/JSON & MCP JSON-RPC sidecar server (`axum`) with `/v1/redact`, `/v1/redact/batch`, `/v1/rehydrate`, `/mcp`, Prometheus `/metrics`, `/healthz`, `/readyz`, and graceful `SIGTERM`/`SIGINT` shutdown.

---

## 🚀 Quick Start (Rust)

```rust
use pii_core::{PiiSessionVault, SecurityPolicy, ToolTrustLevel};

fn main() {
    let mut vault = PiiSessionVault::new(SecurityPolicy::IndonesiaUuPdpStrict);

    // 1. Scrub inbound prompt before sending to LLM
    let raw_prompt = "Tolong kirim invoice ke budi.santoso@gmail.com untuk NIK 3573012203950001.";
    let safe_prompt = vault.redact(raw_prompt);
    assert_eq!(
        safe_prompt,
        "Tolong kirim invoice ke <EMAIL_1> untuk NIK <ID_NIK_1>."
    );

    // 2. Rehydrate LLM tool call arguments for internal DB execution
    let llm_tool_args = r#"{"nik": "<ID_NIK_1>", "notify": "<EMAIL_1>"}"#;
    let real_args = vault
        .rehydrate_for_tool(llm_tool_args, ToolTrustLevel::InternalTrusted)
        .expect("Trusted internal tool allowed");

    // 3. Rehydrate final LLM response back to the user
    let llm_reply = "Invoice untuk <ID_NIK_1> telah dikirim ke <EMAIL_1>.";
    let final_reply = vault.rehydrate(llm_reply);
    assert_eq!(
        final_reply,
        "Invoice untuk 3573012203950001 telah dikirim ke budi.santoso@gmail.com."
    );
}
```

---

## 🌍 Contributing & Extending PII Rules

`pii-shield` supports both **built-in open-source locale contributions** and **runtime rule extension without modifying code**.

For detailed step-by-step instructions and the full TOML schema reference, see [**docs/contributing-pii-rules.md**](docs/contributing-pii-rules.md).

- **Option 1: Built-in Locale Contribution**: Add a declarative `crates/pii-core/rules/<locale>.toml` file with `valid_samples` and `invalid_samples` test cases.
- **Option 2: Runtime Extension**: Call `PiiCatalog::merge_toml_str()` in Rust, or pass `--rules-file ./rules/<locale>.toml` to `pii-mcp-proxy` to load custom regional rules dynamically.

```toml
[[rules]]
id = "BR_CPF"
tag_prefix = "BR_CPF"
description = "Brazilian Cadastro de Pessoas Físicas (CPF)"
regex = '\b[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}\b'
validator = "none" # or register a built-in checksum algorithm
priority = 90
context_keywords = ["cpf", "receita", "brasil"]
valid_samples = ["123.456.789-00"]
invalid_samples = ["12345678900"]
```

Run `cargo test --workspace` to automatically compile and verify the rules.

---

## 🔍 Built-in Entity Recognizers & Checksum Validators

1. **`ID_NIK` (Indonesian National ID / KTP)**: 16-digit structural validation checking all 38 Kemendagri/BPS province codes (`11`–`96`), leap-year-aware `DDMMYY` date of birth (including `+40` female offset), and non-zero serial suffix.
2. **`ID_NPWP` (Indonesian Tax ID)**: 15-digit and 16-digit (PMK 112/2022 NITKU) formatted and unformatted tax identification numbers.
3. **`CREDIT_CARD`**: 13–19 digit payment cards (Visa, Mastercard, Amex, Discover) verified in-memory via the **Luhn algorithm** to eliminate false positives.
4. **`EMAIL`**: Robust word-boundary email matcher with domain validation.
5. **`PHONE_ID`**: Indonesian cellular and landline numbers (`+62`, `62`, `08xx`) verified against allocated operator prefixes and area codes.
6. **`US_SSN`**: 9-digit United States Social Security Number excluding invalid area (`000`, `666`, `900`–`999`), group, and serial numbers.
7. **`IBAN`**: International Bank Account Number verified via ISO 7064 Mod 97-10 checksum.
8. **`SG_NRIC`**: Singapore National Registration Identity Card / FIN Mod-11 checksum.
9. **`PHONE_SG`**: Singapore NANP-style mobile/landline numbers (`+65` optional, `3`/`6`/`8`/`9` prefixes) validated as E.164.

**GDPR (European Union & UK) — `eu` locale:**

- **`DE_STEUER_ID`**: 11-digit German Steuer-Identifikationsnummer with ISO 7064 Mod 11,10 check digit and dedup-protected digit histogram (single pair or single triple, no 3-digit runs).
- **`FR_NIR`**: 15-character French social security number (NIR) with Mod 97 key check, Corse `2A`/`2B` normalization, and overseas DOM-TOM department validation (`971–978`, `984–988`).
- **`ES_DNI` / NIE**: 9-character Spanish national ID with Mod 23 letter check (`TRWAGMYFPDXBNJZSQVHLCKE`), including `X/Y/Z` foreigner prefixes.
- **`IT_CODICE_FISCALE`**: 16-character Italian fiscal code with official odd/even check-char tables and omocodia day decoding (`L→0 … V→9`).
- **`NL_BSN`**: 9-digit Dutch Burgerservicenummer validated with the 11-proef (dot-separated or contiguous).
- **`PL_PESEL`**: 11-digit Polish national number with century-aware month encoding, full Gregorian date validation (leap years 1900–2200; the 1800s century block is deliberately rejected to avoid colliding with Indonesian 11-digit mobile numbers), and weighted check digit.
- **`UK_NHS`**: 10-digit UK National Health Service number verified with the Mod 11 algorithm (spaced, hyphenated, or contiguous).
- **`UK_NINO`**: 9-character UK National Insurance number with reserved first/second letter rules and forbidden prefix list (`BG`, `GB`, `NK`, `KN`, `TN`, `NT`, `ZZ`).
- **`PHONE_EU`**: European E.164 telephone numbers (`+3x` / `+4x` country codes) normalized and validated before redaction.

**CCPA / US — `us` locale:**

- **`US_ITIN`**: Individual Taxpayer Identification Number (`9XX-XX-XXXX`) with IRS group-range validation — mathematically disjoint from `US_SSN`, which rejects the 900–999 area range.
- **`US_ROUTING_ABA`**: 9-digit ABA transit number with Federal Reserve prefix ranges (`01–12`, `21–32`, `61–72`, `80`) and the weight `3-7-1` mod 10 checksum.
- **`US_CA_DL`**: California driver's license (`\b[A-Z][0-9]{7}\b`) with **`require_context = true`** — matched only when a keyword like `driver`, `license`, `dl`, `dmv`, or `california` appears within ±48 bytes, so product SKUs, ticket IDs and commit SHAs are never falsely redacted.
- **`PHONE_US`**: North American NANP numbers (`+1` optional, `555-234-5678`, `(555) 234-5678`) with area-code / exchange digit constraints.

All new validators enforce strict separator discipline: leading/trailing separators, consecutive separators (`--`, `  `, `..`), and stray characters are rejected up front. New declarative rules may also opt into context gating with `require_context = true` combined with `context_keywords` (see [docs/contributing-pii-rules.md](docs/contributing-pii-rules.md)).

---

## 🛠️ MCP Proxy Usage

Run the zero-trust STDIO MCP proxy wrapper with a fail-closed tool ACL:

```bash
# Allow only trusted internal query tools to rehydrate PII:
pii-mcp-proxy --trusted-tools query_db,lookup_user -- npx -y @modelcontextprotocol/server-postgres postgresql://...
```

### Built-in locales & dynamic custom rules

The proxy fails closed: unknown flags, unknown locales, unreadable/invalid rule
files, invalid regexes, or a merged catalog with 0 rules all exit with status
code `2` and an error on `stderr`.

```bash
# Built-in locales (default: global,id). Other built-ins: us, eu, sg, none
pii-mcp-proxy --locales global,id -- npx .../server

# Load external TOML rule files via --rules-file (repeatable or comma-separated).
# Built-ins load first, then each rules file in order; custom rules with an
# existing rule id replace that rule, new ids compete by `priority`.
pii-mcp-proxy \
    --rules-file ./rules/br.toml,./rules/de.toml \
    --trusted-tools query_db \
    -- npx .../server

# Rule file paths are also accepted inline in --locales:
pii-mcp-proxy --locales "global,./rules/br.toml" -- npx .../server

# Only custom rules, no built-in locales:
pii-mcp-proxy --locales none --rules-file ./rules/br.toml -- npx .../server
```

### Token formats & explicit session key

```bash
--token-format sequential        # <EMAIL_1> (default)
--token-format compact-hash      # <EMAIL_4F7Q01>, deterministic per session key
--token-format stateless-sealed  # <PII:EMAIL:HEX>, self-contained encrypted token

PII_SHIELD_SESSION_KEY=  # 64-char hex (32 bytes); required for cross-process
                         # sealed-token decryption (always required by filter mode)
PII_SHIELD_TOKEN_FORMAT= # env alias for --token-format
PII_SHIELD_STATELESS=1   # env alias for stateless-sealed when --token-format is omitted
```

`PiiCatalog::merge_toml_str()` validates every rule: `tag_prefix` must be
non-empty uppercase `[A-Z0-9_]+`, the regex must compile with the scanner's
syntax config (bounded NFA/DFA sizes), and `pii-mcp-proxy` refuses to start if
the merged catalog would contain no rules — invalid configuration can never
silently disable PII redaction. STDIO filter mode (`--stdio-filter`, or running
without a child command) requires `PII_SHIELD_SESSION_KEY` and either
`--token-format stateless-sealed`, or `compact-hash` tokens together with
`--valkey-url` so the proxy can hydrate them from the shared store.

### Distributed sessions (Valkey / Redis)

Multiple proxy pods can share one session through
[`crates/pii-store-redis`](crates/pii-store-redis): each session is a Redis
hash (`pii:v1:{session_id}`) of `token -> SIV-sealed hex` entries, written with
an atomic `MULTI`/`HSET`/`EXPIRE`/`EXEC` pipeline. Pod A can redact on one
replica and Pod B can rehydrate (trusted) or block (untrusted) using the same
token after loading the store.

```bash
pii-mcp-proxy \
    --valkey-url redis://valkey.internal:6379 \
    --session-id "$SESSION_ID" \
    --session-ttl 3600 \
    --trusted-tools query_db \
    -- npx .../server

PII_SHIELD_VALKEY_URL=          # env alias (`PII_SHIELD_REDIS_URL` / `PII_REDIS_URL` also accepted)
PII_SHIELD_SESSION_ID=          # env alias for --session-id
PII_SHIELD_SESSION_TTL=         # env alias for --session-ttl (default 3600s)
PII_SHIELD_STORE_KEY_PREFIX=    # env alias for --store-key-prefix (default "pii:v1")
PII_SHIELD_STORE_TIMEOUT=       # env alias for --store-timeout in ms (default 2000ms)
PII_SHIELD_MAX_LINE_BYTES=      # env alias for --max-line-bytes (default 10485760)
```

`pii-server` accepts both `PII_*` and unified `PII_SHIELD_*` environment variables (`PII_SEAL_KEY` / `PII_SHIELD_SESSION_KEY`, `PII_REDIS_URL` / `PII_SHIELD_REDIS_URL` / `PII_SHIELD_VALKEY_URL`, `PII_TOKEN_FORMAT` / `PII_SHIELD_TOKEN_FORMAT`, `PII_LOCALES` defaulting to `global,id`, `PII_MAX_BODY_BYTES`, `PII_BIND_ADDR`, `PII_LOG_FORMAT`). Add `us`, `eu`, or `sg` explicitly when handling those regions.

Distributed mode fails closed (exit `2`) unless a non-empty `--session-id` and
a 32-byte `PII_SHIELD_SESSION_KEY` are set. Tokens default to `compact-hash`;
`--token-format sequential` is rejected because per-pod counters collide across
replicas, and `stateless-sealed` is rejected because it never writes session
state. With a store configured, `--stdio-filter` may use `compact-hash` tokens
and hydrates them on inbound `tools/call`; without a store, filter mode requires
`stateless-sealed`. Startup hydration must succeed, inbound `tools/call`
failures return JSON-RPC `-32003`, and outbound writes release the vault lock
during network I/O with dirty tokens retained and retried before the next
inbound call and on child EOF when the store is unavailable.

> **TLS:** `rediss://` URLs are supported out of the box via `redis` with the `tls-rustls` feature enabled. Use `rediss://` in production deployments when connecting over untrusted networks.

Run `pii-mcp-proxy --help` / `--version` for the full CLI reference.

---

## 🛡️ Formal Verification

`pii-shield` enforces a **5-layer formal verification architecture** integrated into CI (`.github/workflows/formal-verification.yml`) and the local development workflow:

1. **Property-Based E2E Invariants (`proptest`)**: Round-trip bijection, zero PII leakage, determinism, `ToolTrustLevel` non-interference, AAD/key isolation, arbitrary-chunk streaming equivalence, and tamper rejection (`crates/pii-core/tests/formal_invariants_e2e.rs`).
2. **Bounded Model Checking (`Kani`)**: Exhaustive symbolic verification of `ct_eq`, `encode_base36`, `sequential_suffix`, and checksum validators (`crates/pii-core/src/formal_kani.rs`).
3. **Protocol Model Checking (`TLA+` / `TLC`)**: Multi-session E2E state machine covering trust gating, distributed store sync, HMAC tamper detection, and zeroization (`formal/tla/PiiShieldE2E.tla`).
4. **Deductive Mathematical Proofs (`Verus`)**: Unbounded inductive proofs for `ct_eq`, Luhn bounds, streaming buffer caps, and trust authorization (`formal/verus/pii_core_proofs.rs`).
5. **UB & FFI Memory Safety (`Miri`)**: Undefined behavior checks across `pii-core` and `pii-ffi`.

Run the local verification gate before opening a PR:
```bash
./scripts/verify-formal.sh --fast
```

See [docs/formal-verification.md](docs/formal-verification.md) for the full invariant traceability matrix and developer workflow.

---

## 🧠 Named Entity Recognition (NER) for WhatsApp & Social Media

For conversational channels like WhatsApp customer service where most PII consists of unstructured **names (`PERSON`)**, **street/postal addresses (`ADDRESS`)**, **locations (`LOCATION`)**, **organizations (`ORGANIZATION`)**, and **social handles (`SOCIAL_HANDLE`)**, `pii-shield` provides a **Stage-4 pluggable NER pipeline** on top of the deterministic DFA + checksum engine:

1. **Zero-ML Contextual NER (`pii_core::ContextualNerRecognizer`)**: Built into `pii-core` with zero ML dependencies and full Wasm/FFI compatibility. Detects Indonesian & English names (self-introductions, labels, formal & informal honorifics), street/residential addresses (`Jl./Jalan/Perum/Komp ... RT/RW`, US/EN street addresses), organizations/merchants (`PT/CV/Toko/Warung`, `Inc./LLC/Ltd.`), cities/provinces, `@handles`, and JSON field keys (`customer_name`, `shipping_address`, `alamat`).
2. **External HTTP NER Sidecar (`crates/pii-ner`, default `http` feature)**: Connects `pii-server` or `pii-mcp-proxy` to a GLiNER, Microsoft Presidio Analyzer, or custom JSON NER microservice with safe Unicode character-to-byte offset conversion and optional fail-closed mode (`PII_NER_FAIL_CLOSED=true` / `--ner-fail-closed`).
3. **Local ONNX Runtime Inference (`--features onnx` on `pii-ner`, `pii-server`, and `pii-mcp-proxy`)**: Runs multilingual token-classification ONNX models (e.g. Piiranha / mDeBERTa NER, XLM-RoBERTa NER, BERT/IndoBERT NER) in-process via `ort` + `tokenizers` with a shared process-wide ORT environment, automatic `token_type_ids`, static-shape padding, word-aligned sliding-window chunking beyond `max_seq_len`, and configurable thread counts. Default binary builds omit `ort` to stay lightweight; build with `cargo build --release -p pii-server --features onnx` (or `-p pii-mcp-proxy --features onnx`) to enable `onnx` and `hybrid-onnx` modes.

Structured checksum-verified DFA matches always take priority over overlapping NER spans so emails, phone numbers, NIKs, and payment cards are never fragmented. Likewise, composite `ADDRESS` spans supersede shorter overlapping `LOCATION`/`PERSON`/`ORGANIZATION` spans during hybrid merging.

```rust
use pii_core::{PiiSessionVault, SecurityPolicy};

let mut vault = PiiSessionVault::new(SecurityPolicy::IndonesiaUuPdpStrict);
vault.enable_contextual_ner();

let safe = vault.redact(
    "Halo kak, nama saya Budi Santoso, alamat kirim ke Jl. Sudirman No. 45 RT 02/RW 05, Jakarta Selatan. IG @budi_wa"
);
// "Halo kak, nama saya <PERSON_1>, alamat kirim ke <ADDRESS_1>. IG <SOCIAL_HANDLE_1>"
```

**`pii-server` environment variables:**

```bash
PII_NER_MODE=hybrid                       # off (default) | contextual | http | hybrid | onnx | hybrid-onnx
PII_NER_ENDPOINT=http://gliner:8000/v1/ner
PII_NER_FORMAT=generic                    # generic (GLiNER/JSON) | presidio
PII_NER_TIMEOUT_MS=500
PII_NER_MIN_CONFIDENCE=0.5
PII_NER_FAIL_CLOSED=false                 # true returns HTTP 503 if HTTP/ONNX NER fails

# Local ONNX mode (requires `pii-server` built with `--features onnx`):
PII_NER_ONNX_MODEL=/models/model_int8.onnx
PII_NER_ONNX_TOKENIZER=/models/tokenizer.json
PII_NER_ONNX_CONFIG=/models/config.json
PII_NER_ONNX_MAX_SEQ_LEN=512              # use 128 for sentence-trained BERT NER models
PII_NER_ONNX_THREADS=2
```

**`pii-mcp-proxy` CLI flags:**

```bash
pii-mcp-proxy --ner-mode contextual --trusted-tools lookup_order -- npx .../server
pii-mcp-proxy --ner-mode hybrid --ner-endpoint http://127.0.0.1:8000/v1/ner --ner-fail-closed -- npx .../server
pii-mcp-proxy --ner-mode hybrid-onnx --ner-onnx-model ./model.onnx --ner-onnx-tokenizer ./tokenizer.json --ner-onnx-config ./config.json -- npx .../server
```

---

## 📊 Benchmarks

### Independent Public-Dataset Accuracy (Overlap P / R / F1)

Reproducible via [`scripts/bench-public-datasets.py`](scripts/bench-public-datasets.py) against `pii-server --features onnx` (`POST /v1/redact/batch`) on two public HuggingFace datasets that `pii-shield`'s rules were **not** authored or tuned on:

**1. `ai4privacy/pii-masking-200k`** (first 500 rows, multilingual English/EU PII; gold spans: 196 `PERSON`, 47 `EMAIL`, 37 `ADDRESS`, 24 `LOCATION`, 27 `CREDIT_CARD`):

| Configuration | `EMAIL` | `CREDIT_CARD`* | `PERSON` | `ADDRESS` | `LOCATION` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Stages 1–3 (`global,us,eu`) | **1.00 / 1.00 / 1.00** | 0.60 / 0.11 / 0.19 | — | — | — |
| + Contextual NER | **1.00 / 1.00 / 1.00** | 0.60 / 0.11 / 0.19 | 0.78 / 0.16 / 0.27 | 0.32 / 0.19 / 0.24 | — |
| + ONNX `piiranha-v1` (int8) | **1.00 / 1.00 / 1.00** | 0.60 / 0.11 / 0.19 | 0.82 / 0.25 / 0.38 | **0.53 / 0.70 / 0.60** | 0.39 / 0.92 / 0.54 |
| Hybrid Contextual + `piiranha-v1` | **1.00 / 1.00 / 1.00** | 0.60 / 0.11 / 0.19 | **0.78 / 0.35 / 0.48** | 0.44 / 0.73 / 0.55 | 0.36 / 0.88 / 0.51 |

*\*Most synthetic `CREDITCARDNUMBER` spans in `ai4privacy/pii-masking-200k` fail the Luhn checksum and are intentionally rejected by `pii-shield`'s Stage-3 Luhn verifier.*

**2. `unimelb-nlp/wikiann`** (`id/test`, first 500 rows, un-cued Indonesian Wikipedia NER; gold spans: 182 `PERSON`, 177 `ORGANIZATION`, 205 `LOCATION`):

| Configuration | `PERSON` | `ORGANIZATION` | `LOCATION` |
| :--- | :---: | :---: | :---: |
| + Contextual NER (`pii-core`, cue-led rules) | 0.33 / 0.01 / 0.01 | 1.00 / 0.02 / 0.03 | 0.50 / 0.03 / 0.06 |
| + ONNX `cahya-bert-base-indonesian-ner` (int8) | **0.91 / 0.81 / 0.85** | **0.83 / 0.51 / 0.63** | **0.73 / 0.91 / 0.81** |
| + ONNX `piiranha-v1` (int8) | 0.49 / 0.10 / 0.16 | — | 0.70 / 0.07 / 0.12 |

> **Takeaway:** `ContextualNerRecognizer` is designed for cue-led conversational CS messages (`nama saya ...`, `Pak/Bu/Kak ...`, `Jl. ...`) and has near-zero recall on un-cued encyclopedic prose. For un-cued Indonesian entities, use an Indonesian-trained ONNX/HTTP NER model; for multilingual addresses, `piiranha-v1` adds strong `ADDRESS` recall.

### Peak Throughput, Latency & Memory (Release Build, 2 vCPUs)

**In-process Rust (`pii-core`, vault-per-message, `global,id`):**

| Mode | Peak Throughput | Latency p50 / p95 / p99 | `VmRSS` / Peak `VmHWM` |
| :--- | :---: | :---: | :---: |
| Stages 1–3 (1 thread) | **81,333 msgs/s** | 0.011 / 0.022 / 0.045 ms | 10.7 / 10.7 MB |
| Stages 1–3 (2 threads) | **149,118 msgs/s** | 0.012 / 0.025 / 0.054 ms | 12.1 / 12.6 MB |
| + Contextual NER (1 thread) | **40,368 msgs/s** | 0.020 / 0.046 / 0.071 ms | 13.7 / 13.7 MB |
| + Contextual NER (2 threads) | **77,079 msgs/s** | 0.019 / 0.048 / 0.085 ms | 18.1 / 18.1 MB |

**`pii-server` HTTP (16 concurrent keep-alive workers, `PII_LOCALES=global,id`, 0 errors):**

| Mode & Endpoint | Peak Throughput | Latency p50 / p95 / p99 | `VmRSS` / Peak `VmHWM` |
| :--- | :---: | :---: | :---: |
| NER off — `POST /v1/redact` | **13,675 req/s** (`13,675 msgs/s`) | 0.91 / 3.22 / 4.85 ms | 7.2 / 7.2 MB |
| NER off — `POST /v1/redact/batch` (20) | **3,525 req/s** (**`70,494 msgs/s`**) | 4.42 / 8.38 / 10.31 ms | 8.0 / 8.0 MB |
| Contextual — `POST /v1/redact` | **10,490 req/s** (`10,490 msgs/s`) | 1.35 / 3.61 / 5.14 ms | 10.3 / 10.3 MB |
| Contextual — `POST /v1/redact/batch` (20) | **1,938 req/s** (**`38,764 msgs/s`**) | 8.14 / 13.97 / 16.64 ms | 11.0 / 11.0 MB |

**Local ONNX NER (`pii-ner --features onnx`, isolated processes, CPU 2 threads):**

| Model | Peak Throughput | Latency p50 / p95 / p99 | `VmRSS` / Peak `VmHWM` |
| :--- | :---: | :---: | :---: |
| `onnx-community/piiranha-v1` (int8, 303 MB, dynamic) | **14.7 msgs/s** | 67.3 / 80.5 / 93.1 ms | 553.5 / 558.8 MB |
| `cahya-bert-base-indonesian-ner` (int8, 106 MB, dynamic) | **19.7 msgs/s** | 51.2 / 59.5 / 61.1 ms | 212.6 / 212.6 MB |
| `XkAI/piiranha-asean-unified-v2` (309 MB, static `[1, 256]`) | ~1.1 msgs/s | ~937.8 ms p50 | ~771.7 MB |

---

## 📄 License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

# `pii-shield` Performance Benchmarks

This document tracks runtime throughput, latency, startup time, binary size, and memory footprint across `pii-core`, `pii-ner`, `pii-server`, and `pii-mcp-proxy`.

For **independent public-dataset accuracy** (`ai4privacy/pii-masking-200k` and `unimelb-nlp/wikiann`), see [README.md](README.md#-benchmarks) and [`scripts/bench-public-datasets.py`](scripts/bench-public-datasets.py).

## Test Environment

- **Host:** 2 vCPUs, 7.8 GiB RAM, Linux x86_64
- **Build:** `cargo build --locked --release` (with `--features onnx` where noted)
- **Workload:** 500-message Indonesian WhatsApp customer-service corpus (`locales=global,id`)

---

## 1. In-Process Rust (`pii-core`)

Vault-per-message redaction (`PiiSessionVault::from_shared_scanner`) with `global,id` locales:

| Mode | Peak Throughput | Latency p50 / p95 / p99 | `VmRSS` / Peak `VmHWM` |
| :--- | :---: | :---: | :---: |
| Stages 1–3 (1 thread) | **81,333 msgs/s** | 0.011 / 0.022 / 0.045 ms | 10.7 / 10.7 MB |
| Stages 1–3 (2 threads) | **149,118 msgs/s** | 0.012 / 0.025 / 0.054 ms | 12.1 / 12.6 MB |
| + Contextual NER (1 thread) | **40,368 msgs/s** | 0.020 / 0.046 / 0.071 ms | 13.7 / 13.7 MB |
| + Contextual NER (2 threads) | **77,079 msgs/s** | 0.019 / 0.048 / 0.085 ms | 18.1 / 18.1 MB |

---

## 2. `pii-server` HTTP Sidecar (No ML / Contextual NER)

16 concurrent HTTP keep-alive workers, `PII_LOCALES=global,id`, 0 errors:

| Mode & Endpoint | Peak Throughput | Latency p50 / p95 / p99 | `VmRSS` / Peak `VmHWM` |
| :--- | :---: | :---: | :---: |
| NER off — `POST /v1/redact` | **13,675 req/s** (`13,675 msgs/s`) | 0.91 / 3.22 / 4.85 ms | 7.2 / 7.2 MB |
| NER off — `POST /v1/redact/batch` (20) | **3,525 req/s** (**`70,494 msgs/s`**) | 4.42 / 8.38 / 10.31 ms | 8.0 / 8.0 MB |
| Contextual — `POST /v1/redact` | **10,490 req/s** (`10,490 msgs/s`) | 1.35 / 3.61 / 5.14 ms | 10.3 / 10.3 MB |
| Contextual — `POST /v1/redact/batch` (20) | **1,938 req/s** (**`38,764 msgs/s`**) | 8.14 / 13.97 / 16.64 ms | 11.0 / 11.0 MB |

---

## 3. `pii-server` & `pii-mcp-proxy` ONNX Integration (`--features onnx`)

End-to-end measurements for the built-in `onnx` and `hybrid-onnx` modes (`PII_LOCALES=global,id`, `intra_threads=2`, `max_seq_len=128` for `cahya-int8` and `512` for `piiranha-v1-int8`).

- **Binary sizes (`--release --features onnx`):** `pii-server` **40.4 MB**, `pii-mcp-proxy` **37.9 MB** (vs ~8 MB / ~5.6 MB without `onnx`).
- **Models:**
  - `cahya-int8`: `cahya-bert-base-indonesian-ner` int8 quantized (106 MB)
  - `piiranha-v1-int8`: `onnx-community/piiranha-v1-detect-personal-information-ONNX` int8 quantized (303 MB)
- **`pii-mcp-proxy` setup:** STDIO JSON-RPC with `--ner-fail-closed` wrapping a Python echo child process (measures full request redaction + child round-trip + response pass).

| Binary & Mode | Startup | Throughput | Latency p50 / p95 / p99 | `VmRSS` / Peak `VmHWM` |
| :--- | :---: | :---: | :---: | :---: |
| `pii-server` (`onnx`, `cahya-int8`) — `/v1/redact` | 1,122 ms | 17.5 msgs/s | 57.3 / 66.0 / 75.7 ms | 215.1 / 215.1 MB |
| `pii-server` (`onnx`, `cahya-int8`) — `/v1/redact/batch` (20) | 1,122 ms | 17.8 msgs/s | 1,131.8 / 1,136.5 / 1,136.5 ms | 215.1 / 215.1 MB |
| `pii-server` (`hybrid-onnx`, `cahya-int8`) — `/v1/redact` | 656 ms | 19.2 msgs/s | 52.6 / 61.1 / 62.8 ms | 220.7 / 220.7 MB |
| `pii-server` (`hybrid-onnx`, `cahya-int8`) — `/v1/redact/batch` (20) | 656 ms | 18.9 msgs/s | 1,052.0 / 1,086.4 / 1,086.4 ms | 220.7 / 220.7 MB |
| `pii-server` (`onnx`, `piiranha-v1-int8`) — `/v1/redact` | 6,008 ms | 14.3 msgs/s | 68.5 / 86.9 / 99.1 ms | 556.9 / 560.9 MB |
| `pii-server` (`onnx`, `piiranha-v1-int8`) — `/v1/redact/batch` (20) | 6,008 ms | 14.4 msgs/s | 1,397.7 / 1,414.2 / 1,414.2 ms | 556.9 / 560.9 MB |
| `pii-server` (`hybrid-onnx`, `piiranha-v1-int8`) — `/v1/redact` | 2,075 ms | 14.1 msgs/s | 70.4 / 81.5 / 84.3 ms | 557.2 / 561.3 MB |
| `pii-server` (`hybrid-onnx`, `piiranha-v1-int8`) — `/v1/redact/batch` (20) | 2,075 ms | 14.8 msgs/s | 1,340.2 / 1,378.1 / 1,378.1 ms | 557.2 / 561.3 MB |
| `pii-mcp-proxy` (`onnx`, `cahya-int8`) — STDIO RPC | 639 ms | 12.3 msgs/s | 60.7 / 134.0 / 136.6 ms | 217.3 / 217.3 MB |
| `pii-mcp-proxy` (`hybrid-onnx`, `cahya-int8`) — STDIO RPC | 685 ms | 12.8 msgs/s | 59.6 / 132.6 / 143.5 ms | 221.0 / 221.0 MB |
| `pii-mcp-proxy` (`onnx`, `piiranha-v1-int8`) — STDIO RPC | 2,202 ms | 5.9 msgs/s | 174.2 / 189.7 / 199.3 ms | 553.5 / 559.8 MB |
| `pii-mcp-proxy` (`hybrid-onnx`, `piiranha-v1-int8`) — STDIO RPC | 2,092 ms | 10.0 msgs/s | 74.5 / 160.3 / 180.0 ms | 553.9 / 560.2 MB |

### Notes
- **Negligible `hybrid-onnx` overhead:** Adding `ContextualNerRecognizer` alongside ONNX adds <6 MB RSS and virtually no latency overhead because CPU ONNX inference (~50–70 ms/msg on 2 vCPUs) dominates.
- **CPU-bound batching under ONNX:** Unlike `contextual` mode (where `/v1/redact/batch` improves throughput ~3.7× by amortizing HTTP framing), ONNX batch throughput matches single-request throughput because each text executes sequential ONNX inference.
- **Cold vs. warm startup:** Initial uncached model loads took ~1.1 s (`cahya`) / ~6.0 s (`piiranha-v1`), dropping to ~0.65 s / ~2.1 s once resident in OS page cache.

---

## 4. Library-Level ONNX NER (`pii-ner --features onnx`)

Isolated in-process `OnnxNerRecognizer` benchmarks (CPU, `intra_threads=2`):

| Model | Peak Throughput | Latency p50 / p95 / p99 | `VmRSS` / Peak `VmHWM` |
| :--- | :---: | :---: | :---: |
| `onnx-community/piiranha-v1` (int8, 303 MB, dynamic) | **14.7 msgs/s** | 67.3 / 80.5 / 93.1 ms | 553.5 / 558.8 MB |
| `cahya-bert-base-indonesian-ner` (int8, 106 MB, dynamic) | **19.7 msgs/s** | 51.2 / 59.5 / 61.1 ms | 212.6 / 212.6 MB |
| `XkAI/piiranha-asean-unified-v2` (309 MB, static `[1, 256]`) | ~1.1 msgs/s | ~937.8 ms p50 | ~771.7 MB |

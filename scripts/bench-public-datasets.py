#!/usr/bin/env python3
"""Reproducible independent public-dataset benchmark for pii-shield.

Evaluates pii-server (via POST /v1/redact/batch) against two independent public
HuggingFace datasets that pii-shield rules were NOT authored or tuned on:
  1. ai4privacy/pii-masking-200k (first 500 rows, default/train)
  2. unimelb-nlp/wikiann (first 500 rows, id/test — Indonesian NER)

Usage:
  python3 scripts/bench-public-datasets.py <pii-server-bin> [--onnx-dir <dir>]
"""
import argparse
import http.client
import json
import os
import subprocess
import sys
import time
import urllib.request
from collections import Counter

AI4P_MAP = {
    "EMAIL": "EMAIL",
    "CREDITCARDNUMBER": "CREDIT_CARD",
    "GIVENNAME": "PERSON",
    "SURNAME": "PERSON",
    "FIRSTNAME": "PERSON",
    "LASTNAME": "PERSON",
    "STREET": "ADDRESS",
    "STREETADDRESS": "ADDRESS",
    "BUILDINGNUM": "ADDRESS",
    "CITY": "LOCATION",
    "USERNAME": "SOCIAL_HANDLE",
}

WIKIANN_TAGS = {
    1: ("B", "PERSON"),
    2: ("I", "PERSON"),
    3: ("B", "ORGANIZATION"),
    4: ("I", "ORGANIZATION"),
    5: ("B", "LOCATION"),
    6: ("I", "LOCATION"),
}


def fetch_hf_rows(dataset: str, config: str, split: str, total: int = 500):
    rows = []
    offset = 0
    while len(rows) < total:
        length = min(100, total - len(rows))
        url = (
            f"https://datasets-server.huggingface.co/rows?"
            f"dataset={dataset}&config={config}&split={split}&offset={offset}&length={length}"
        )
        with urllib.request.urlopen(url, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        batch = [r["row"] for r in data.get("rows", [])]
        if not batch:
            break
        rows.extend(batch)
        offset += len(batch)
    return rows[:total]


def load_ai4privacy(total: int = 500):
    raw = fetch_hf_rows("ai4privacy/pii-masking-200k", "default", "train", total)
    items = []
    for idx, r in enumerate(raw):
        text = r["source_text"]
        spans = []
        for m in r.get("privacy_mask", []):
            mapped = AI4P_MAP.get(m.get("label", "").upper())
            if not mapped:
                continue
            # privacy_mask offsets are char offsets; convert to UTF-8 byte offsets
            cs, ce = int(m["start"]), int(m["end"])
            bs = len(text[:cs].encode("utf-8"))
            be = len(text[:ce].encode("utf-8"))
            if bs < be:
                spans.append({"type": mapped, "start": bs, "end": be})
        items.append({"id": idx, "text": text, "spans": spans})
    return items


def load_wikiann_id(total: int = 500):
    raw = fetch_hf_rows("unimelb-nlp/wikiann", "id", "test", total)
    items = []
    for idx, r in enumerate(raw):
        tokens = r["tokens"]
        tags = r["ner_tags"]
        parts = []
        tok_offsets = []
        cur_byte = 0
        for ti, tok in enumerate(tokens):
            if ti > 0:
                parts.append(" ")
                cur_byte += 1
            start_b = cur_byte
            parts.append(tok)
            cur_byte += len(tok.encode("utf-8"))
            tok_offsets.append((start_b, cur_byte))
        text = "".join(parts)

        spans = []
        cur_type = None
        cur_start = 0
        cur_end = 0
        for (ts, te), tag in zip(tok_offsets, tags):
            info = WIKIANN_TAGS.get(tag)
            if info is None:
                if cur_type is not None:
                    spans.append({"type": cur_type, "start": cur_start, "end": cur_end})
                    cur_type = None
            else:
                bio, etype = info
                if bio == "B" or cur_type != etype:
                    if cur_type is not None:
                        spans.append({"type": cur_type, "start": cur_start, "end": cur_end})
                    cur_type = etype
                    cur_start = ts
                    cur_end = te
                else:
                    cur_end = te
        if cur_type is not None:
            spans.append({"type": cur_type, "start": cur_start, "end": cur_end})
        items.append({"id": idx, "text": text, "spans": spans})
    return items


def overlaps(a, b):
    return a["start"] < b["end"] and b["start"] < a["end"]


def score(items, preds_per_item, scored_types):
    tp, fp, fn = Counter(), Counter(), Counter()
    for item, pspans in zip(items, preds_per_item):
        gspans = item["spans"]
        matched_g = set()
        for p in pspans:
            pt = p["type"]
            if pt not in scored_types:
                continue
            hit = None
            for gi, gs in enumerate(gspans):
                if gi not in matched_g and gs["type"] == pt and overlaps(p, gs):
                    hit = gi
                    break
            if hit is not None:
                tp[pt] += 1
                matched_g.add(hit)
            else:
                fp[pt] += 1
        for gi, gs in enumerate(gspans):
            if gi not in matched_g and gs["type"] in scored_types:
                fn[gs["type"]] += 1

    out = {}
    for t in scored_types:
        if tp[t] == 0 and fp[t] == 0 and fn[t] == 0:
            out[t] = "—"
            continue
        p = tp[t] / (tp[t] + fp[t]) if (tp[t] + fp[t]) else 0.0
        r = tp[t] / (tp[t] + fn[t]) if (tp[t] + fn[t]) else 0.0
        f1 = 2 * p * r / (p + r) if (p + r) else 0.0
        out[t] = f"{p:.2f}/{r:.2f}/{f1:.2f}"
    return out


def eval_server(server_bin, items, locales, ner_mode, port, onnx_dir=None, max_seq_len=512):
    env = os.environ.copy()
    env["PII_SEAL_KEY"] = "ab" * 32
    env["PII_BIND_ADDR"] = f"127.0.0.1:{port}"
    env["PII_LOCALES"] = locales
    env["PII_NER_MODE"] = ner_mode
    env["PII_LOG_FORMAT"] = "json"
    if onnx_dir and ner_mode in ("onnx", "hybrid-onnx"):
        env["PII_NER_ONNX_MODEL"] = os.path.join(onnx_dir, "model_quantized.onnx")
        env["PII_NER_ONNX_TOKENIZER"] = os.path.join(onnx_dir, "tokenizer.json")
        env["PII_NER_ONNX_CONFIG"] = os.path.join(onnx_dir, "config.json")
        env["PII_NER_ONNX_MAX_SEQ_LEN"] = str(max_seq_len)
        env["PII_NER_ONNX_THREADS"] = "2"

    proc = subprocess.Popen(
        [server_bin], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    try:
        ready = False
        for _ in range(120):
            if proc.poll() is not None:
                err = proc.stderr.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"pii-server exited early ({proc.returncode}): {err}")
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c.request("GET", "/healthz")
                if c.getresponse().status == 200:
                    c.close()
                    ready = True
                    break
            except Exception:
                time.sleep(0.1)
        if not ready:
            raise RuntimeError("pii-server did not become ready")

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
        headers = {"Content-Type": "application/json"}
        all_preds = []
        batch_size = 50
        for i in range(0, len(items), batch_size):
            batch_texts = [it["text"] for it in items[i : i + batch_size]]
            conn.request(
                "POST",
                "/v1/redact/batch",
                json.dumps({"texts": batch_texts}),
                headers,
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200, f"HTTP {resp.status}: {body}"
            for res in body["results"]:
                spans = []
                for ent in res["entities"]:
                    et = ent["entity_type"]
                    if isinstance(et, dict) and "Custom" in et:
                        et_str = et["Custom"]
                    else:
                        # Map serde PascalCase enum to tag prefix
                        et_str = {
                            "Email": "EMAIL",
                            "CreditCard": "CREDIT_CARD",
                            "Person": "PERSON",
                            "Address": "ADDRESS",
                            "Location": "LOCATION",
                            "Organization": "ORGANIZATION",
                            "SocialHandle": "SOCIAL_HANDLE",
                        }.get(et, str(et).upper())
                    spans.append(
                        {"type": et_str, "start": ent["start"], "end": ent["end"]}
                    )
                all_preds.append(spans)
        conn.close()
        return all_preds
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("server_bin")
    ap.add_argument("--onnx-piiranha-dir", default=None)
    ap.add_argument("--onnx-cahya-dir", default=None)
    ap.add_argument("--count", type=int, default=500)
    args = ap.parse_args()

    print(f"Fetching {args.count} rows from ai4privacy/pii-masking-200k...")
    ai4p = load_ai4privacy(args.count)
    ai4p_types = ["EMAIL", "CREDIT_CARD", "PERSON", "ADDRESS", "LOCATION"]
    ai4p_gold = Counter(s["type"] for it in ai4p for s in it["spans"])
    print("AI4Privacy gold counts:", dict(ai4p_gold))

    print("\n### AI4Privacy (`ai4privacy/pii-masking-200k`, 500 rows, overlap P/R/F1)")
    print("| Mode | " + " | ".join(ai4p_types) + " |")
    print("|---|" + "|".join(["---"] * len(ai4p_types)) + "|")
    configs = [("Stages 1-3 (`global,us,eu`)", "global,us,eu", "off", None)]
    configs.append(("+ Contextual NER", "global,us,eu", "contextual", None))
    if args.onnx_piiranha_dir:
        configs.append(("+ ONNX `piiranha-v1`", "global,us,eu", "onnx", args.onnx_piiranha_dir))
        configs.append(("Hybrid Contextual + `piiranha-v1`", "global,us,eu", "hybrid-onnx", args.onnx_piiranha_dir))

    port = 18090
    for label, locs, mode, odir in configs:
        preds = eval_server(args.server_bin, ai4p, locs, mode, port, onnx_dir=odir)
        sc = score(ai4p, preds, ai4p_types)
        print(f"| {label} | " + " | ".join(sc[t] for t in ai4p_types) + " |")
        port += 1

    print(f"\nFetching {args.count} rows from unimelb-nlp/wikiann (id/test)...")
    wiki = load_wikiann_id(args.count)
    wiki_types = ["PERSON", "ORGANIZATION", "LOCATION"]
    wiki_gold = Counter(s["type"] for it in wiki for s in it["spans"])
    print("WikiANN-id gold counts:", dict(wiki_gold))

    print("\n### WikiANN Indonesian (`unimelb-nlp/wikiann`, `id/test`, 500 rows, overlap P/R/F1)")
    print("| Mode | " + " | ".join(wiki_types) + " |")
    print("|---|" + "|".join(["---"] * len(wiki_types)) + "|")
    w_configs = [("+ Contextual NER", "global,id", "contextual", None)]
    if args.onnx_cahya_dir:
        w_configs.append(("+ ONNX `cahya-bert-id`", "global,id", "onnx", args.onnx_cahya_dir))
    if args.onnx_piiranha_dir:
        w_configs.append(("+ ONNX `piiranha-v1`", "global,id", "onnx", args.onnx_piiranha_dir))

    for label, locs, mode, odir in w_configs:
        preds = eval_server(args.server_bin, wiki, locs, mode, port, onnx_dir=odir)
        sc = score(wiki, preds, wiki_types)
        print(f"| {label} | " + " | ".join(sc[t] for t in wiki_types) + " |")
        port += 1


if __name__ == "__main__":
    main()

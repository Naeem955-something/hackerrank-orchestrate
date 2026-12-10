# Ghost Data Still Exists — Deletion Audit Agent

An automated multi-modal compliance auditing pipeline for verifying GDPR/user data deletion requests across heterogeneous enterprise evidence (`SQL` replicas, `JSON` exports, service logs, `TXT` handovers, `PDF` reports, and `PNG` screenshots).

For each request, the agent resolves historical identities, verifies deletion authorization, detects lingering personal data or recreation risks within `[requested_at, audit_at]`, and emits an ordered remediation and verification plan to [`output.csv`](./output.csv).

---

## System Architecture

```mermaid
flowchart LR
    subgraph Ingestion["1. Multi-Modal Ingestion"]
        SQL["SQLite .sql Snapshots"]
        JSON["JSON Exports & Bundles"]
        LOG["Service Logs & TXT"]
        DOC["PDF (PyMuPDF) & PNG (EasyOCR)"]
    end

    subgraph Resolution["2. Identity & Intent"]
        ID["Identity Index (IDs, History, Hashes)"]
        INT["Multilingual Intent Classifier"]
    end

    subgraph Engine["3. Audit & Ordering"]
        ENG["Window Scoping & Replica Drift Engine"]
        ORD["FINDING -> REMEDIATION -> VERIFICATION"]
    end

    SQL & JSON & LOG & DOC --> ID
    ID --> ENG
    INT --> ENG
    ENG --> ORD
    ORD --> OUT["output.csv (518 Cases)"]
```

---

## Project Structure

| Path | Role |
| --- | --- |
| [`code/main.py`](./code/main.py) | CLI entry point generating root `output.csv` (`--use-llm`, `--no-ocr-cache`, `--stats`) |
| [`code/auditor/parsers.py`](./code/auditor/parsers.py) | Parses 94 evidence files across SQL, JSON, 5 log schemas, TXT, PDF, and PNG OCR |
| [`code/auditor/identity.py`](./code/auditor/identity.py) | Resolves user IDs, `user_audit_log.csv` history, SHA-256 email hashes, and phones |
| [`code/auditor/intent.py`](./code/auditor/intent.py) | Multilingual deletion-intent & negation classifier (`NOT_APPLICABLE` detection) |
| [`code/auditor/engine.py`](./code/auditor/engine.py) | Temporal windowing, replica-drift resolution, retry-chain & 1-to-1 anonymization matching |
| [`code/auditor/constants.py`](./code/auditor/constants.py) | Policy loader (`deletion_rules.csv`) and canonical step ordering |
| [`code/evaluation/main.py`](./code/evaluation/main.py) | Sample benchmark, synthetic edge-case suite, and `output.csv` validator |

---

## Quick Start

Requires **Python 3.10+**.

```bash
# Install dependencies
pip install pymupdf easyocr pillow

# Run full audit (writes output.csv at repository root)
python code/main.py

# Run benchmark, edge-case suite, and schema validation
python code/evaluation/main.py
```

---

## Verification Results

| Check | Result | Details |
| --- | --- | --- |
| Sample Benchmark (`32` cases) | **32 / 32 (100%)** status | **30 / 32 (93.75%)** exact sequence match (`F1 = 0.9948`, `P = 1.0000`) |
| Custom Edge-Case Suite | **5 / 5 PASS** | Replica drift, `+2d` bundle trap, multilingual negation, window isolation, ordering |
| Production Output (`518` cases) | **0 errors** | `154 COMPLETE`, `354 INCOMPLETE`, `10 NOT_APPLICABLE` |

See [`problem_statement.md`](./problem_statement.md), [`code/evaluation/evaluation_report.md`](./code/evaluation/evaluation_report.md), and [`code/evaluation/usage_report.md`](./code/evaluation/usage_report.md) for full details.

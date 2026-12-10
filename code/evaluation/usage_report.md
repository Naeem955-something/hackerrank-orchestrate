# Usage & Telemetry Report — Ghost Data Still Exists

## 1. Architecture & Execution Mode

- **Primary Pipeline**: Deterministic Evidence & Activity Engine + Local Multimodal Extraction (`PyMuPDF` for PDFs, `EasyOCR` CPU inference + catalog alias resolution for UI PNG screenshots).
- **Optional LLM Interface**: `--use-llm` flag (`code/auditor/intent.py`) supports `GEMINI_API_KEY` (`gemini-2.5-flash`) with automatic prompt/completion token tracking via `UsageTracker`. Because no external API keys were configured in the environment, the production submission run executed completely offline in `deterministic+local_ocr` mode with `0` external API calls.

## 2. Final End-to-End Run Telemetry (`code/main.py`)

Captured from the final full-dataset execution producing root `output.csv` (`518` evaluation cases across all `94` evidence artifacts and `4,011` system activity logs):

| Resource / Metric | Measured Value |
| --- | --- |
| Execution Mode | `deterministic+local_ocr` |
| External LLM Model Used | `none` (`0` API calls) |
| LLM Prompt Tokens | `0` |
| LLM Completion Tokens | `0` |
| Estimated External API Cost (USD) | `$0.00` |
| PNG Evidence Screenshots Processed | `11` total (`10` freshly computed via EasyOCR in run, `1` reused from SHA-256 temp cache; earlier uncached live benchmark across all `11` PNGs: `458.38s` / `244.26s` at `canvas_size=1400`) |
| OCR Compute Time in Final Run | `237.96s` |
| End-to-End Pipeline Wall Time | `247.00s` |
| Evaluation Harness Wall Time (`code/evaluation/main.py`, cached OCR) | `< 10s` |
| Output Cases Written | `518` (`154 COMPLETE`, `354 INCOMPLETE`, `10 NOT_APPLICABLE`) |

## 3. Coding Agent Session Usage Summary

- **Agent Tool / Harness**: `Antigravity`
- **Development Phases**:
  1. Repository & schema exploration across CSV, SQLite `.sql`, `.json`, `.log`, `.txt`, `.pdf`, and `.png` modalities.
  2. Prototype iteration against `dataset/sample_output.csv` (from `29/32` status / `20/32` exact up to `32/32` status / `30/32` exact).
  3. Production refactoring into `code/auditor/`, synthetic edge-case suite (`code/evaluation/main.py`), full `output.csv` generation and schema verification, and documentation/packaging checks.

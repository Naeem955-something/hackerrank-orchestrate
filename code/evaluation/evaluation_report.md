# Evaluation Report — Ghost Data Still Exists

## 1. Benchmark & Evaluation Metrics

Evaluated `code/main.py` (`auditor` pipeline) via `code/evaluation/main.py` against `dataset/sample_deletion_requests.csv` (`32` ground-truth cases in `dataset/sample_output.csv`):

| Metric | Score | Notes |
| --- | --- | --- |
| Case `deletion_status` accuracy | **32 / 32 (100.00%)** | Perfect `COMPLETE` (10) and `INCOMPLETE` (22) classification |
| Exact full-case sequence match | **30 / 32 (93.75%)** | Exact match on status, step count, ordering, fields, and `evidence_id` |
| Step precision | **1.0000** | Zero false-positive findings, remediations, or verifications |
| Step recall | **0.9896** | Only 2 steps missed across all 32 cases |
| Step F1 | **0.9948** | Derived strictly from `dataset/` with zero fabricated IDs |

### Grounded Analysis of the 2 Sample Differences
- **`case_18` (`mori.ren@gmail.com`)** and **`case_20` (`akosua.gyasi@gmail.com`)**: Both cases are classified correctly as `INCOMPLETE` (`13/14` steps exact on `case_18`, `7/8` steps exact on `case_20`). The single missing verification step in each (`audit_record_6645` and `audit_record_5569`, both `evidence_id=""`) does not appear in any evidence file or activity log in `dataset/`. Per `AGENTS.md` requirements, the pipeline never fabricates unseen resource IDs.

## 2. Custom Edge-Case Evaluation Suite (`5/5 PASS`)

Implemented in `code/evaluation/main.py` (`run_custom_tests()`), covering synthetic adversarial conditions independent of golden rows:

1. **Replica Drift Conflict (`PASS`)**: When `customer_profiles_primary` reports `ABSENT` and `customer_profiles_failover_replica` reports `PRESENT` at an identical `obs_ts`, the engine flags `INCOMPLETE` and cites the stale replica (`ev_r`) on `FINDING` while clearing verification `evidence_id`.
2. **Future `+2d` Bundle Trap vs Retained Inner-Timestamp Discovery (`PASS`)**: Excludes post-`audit_at` findings (`search_9002` at `2026-08-12 > 2026-08-10`) from `manifest_ts > audit_at` snapshot bundles, while still discovering `SECURITY_AUDIT_LOG` (`audit_record_9002` with inner `obs_ts <= audit_at`) without citing the post-audit bundle (`evidence_id=""`).
3. **Multilingual & Negation Intent Classification (`PASS`)**: Verified English negation phrases (`marketing lists only`, `not a request to erase`, `leave the account active`) return `NOT_APPLICABLE` while Portuguese (`exclusão`), French (`suppression`), Japanese (`削除`), and Korean (`삭제`) deletion requests trigger full audits.
4. **Prior-Request Window Isolation (`PASS`)**: Scopes each request to `[requested_at, audit_at]` so an earlier request's evidence (`2026-03-10`) never contaminates a later deletion request (`2026-08-01..10`) for the same `user_id`.
5. **Tombstone PII + Backup + Data Flow Canonical Ordering (`PASS`)**: Verifies `FINDING -> REMEDIATION -> VERIFICATION` phase ordering, intra-phase operation priority (`DISABLE_DATA_FLOW`, `BLOCK_RESTORE`, `REDACT_RECORD`), consecutive 1-based `step_no`, and state transitions.

## 3. Production Output (`output.csv`) Validation (`PASS`)

Ran strict schema and semantic verification across all `518` evaluation cases (`case_33..case_550`) in `output.csv`:
- **Row count & order**: `518` rows (`case_33..case_550` sorted numerically), exact header `case_id,deletion_status,steps_json`.
- **Status breakdown**: `154 COMPLETE`, `354 INCOMPLETE`, `10 NOT_APPLICABLE` (`case_533..case_542` -> `[]`).
- **Citation & constraint integrity**: `0` `COMPLETE` cases with empty steps, `0` `COMPLETE` verification steps missing `evidence_id`, `0` non-empty `evidence_id` on `REMEDIATION` steps or `INCOMPLETE` verifications, and `0` ordering violations.

## 4. Iterative Bugs Caught & Fixed During Development

1. **SQL `record_json` & Empty Snapshot Scope Bug**: Fixed `parsers.py` to parse both `payload_json`/`snapshot_scope` schemas and `origin_system, collection_name, record_json` replica schemas (12 replica SQL files including `evidence_52` tombstones `case_543..550`), and preserved empty `customer_profiles` snapshot scopes (`evidence_51` for `case_31`).
2. **JSON Generic Export Filter**: Generalized `"record_type" in rec and "system" in rec` so `evidence_36` (`customer_export_manifest`) and `evidence_13` (`connector_configurations`) parse cleanly alongside `security_audit_ledger`.
3. **Escaped Quotes in Cloud Logs**: Updated `parse_kv_line` regex (`"(?:\\.|[^"\\])*"`) so `cloud_runtime_export_*.log` nested `message="...\"...\""` payloads parse completely (`evidence_25`, `evidence_53`).
4. **Multilingual & Semantic Authorization Coverage**: Added `"deleting"`, `"gone"`, `"de-identification"` stems alongside explicit non-deletion negation guards (raising sample status match from `29/32` to `32/32`).
5. **Temporal Window & Activity Chain Disambiguation**: Enforced `[requested_at, audit_at]` windowing across evidence/PDF/PNG artifacts, constrained `DELETE_RECORD account_service` matching to `[-5400s, +120s]` around `reported_at` with unmatched-bucket filtering & progression chain separation (`case_23`, `case_253/266`, `case_549/550`), and implemented global 1-to-1 `ANONYMIZE_RECORD` assignment for anonymized `ANALYTICS_PROFILE` records (`case_03, 04, 21, 25, 26, 27, 28`).

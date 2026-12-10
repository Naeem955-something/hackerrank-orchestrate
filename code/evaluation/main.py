"""Evaluation harness and custom test suite for Ghost Data Still Exists."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

from auditor.constants import (  # noqa: E402
    ALLOWED_STATES,
    ALLOWED_STATUSES,
    FINDING_ORDER,
    PHASE_ORDER,
    REMEDIATION_ORDER,
    VERIFICATION_ORDER,
    sort_steps,
)
from auditor.engine import AuditEngine  # noqa: E402
from auditor.identity import IdentityIndex  # noqa: E402
from auditor.intent import UsageTracker, is_deletion_authorized  # noqa: E402
from main import build_engine  # noqa: E402


def evaluate_sample(repo_root: Path) -> dict:
    """Evaluate agent predictions against dataset/sample_output.csv."""
    dataset_dir = repo_root / "dataset"
    engine, s_reqs, _, tracker = build_engine(dataset_dir, use_llm=False, use_ocr_cache=True)
    preds = engine.evaluate_cases(s_reqs)

    with open(dataset_dir / "sample_output.csv", encoding="utf-8") as fh:
        exp_map = {r["case_id"]: r for r in csv.DictReader(fh)}

    status_ok = 0
    exact_ok = 0
    tp = fp = fn = 0
    mismatches = []

    for pred in preds:
        cid = pred["case_id"]
        exp_status = exp_map[cid]["deletion_status"]
        exp_steps = json.loads(exp_map[cid]["steps_json"])

        if pred["deletion_status"] == exp_status:
            status_ok += 1
        if pred["deletion_status"] == exp_status and pred["steps"] == exp_steps:
            exact_ok += 1
        else:
            mismatches.append((cid, pred["deletion_status"], exp_status, pred["steps"], exp_steps))

        def step_key(s: dict):
            return (s["phase"], s["system_id"], s["resource_id"], s["operation"], s["state"], s["evidence_id"])

        pred_set = {step_key(s) for s in pred["steps"]}
        exp_set = {step_key(s) for s in exp_steps}
        tp += len(pred_set & exp_set)
        fp += len(pred_set - exp_set)
        fn += len(exp_set - pred_set)

    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return {
        "total": len(preds),
        "status_ok": status_ok,
        "exact_ok": exact_ok,
        "step_tp": tp,
        "step_fp": fp,
        "step_fn": fn,
        "step_precision": prec,
        "step_recall": rec,
        "step_f1": f1,
        "mismatches": mismatches,
        "tracker": tracker,
    }


def run_custom_tests() -> list[tuple[str, bool, str]]:
    """Run synthetic edge-case unit tests independent of dataset rows."""
    results: list[tuple[str, bool, str]] = []
    users = {
        "user_t1": {
            "user_id": "user_t1",
            "name": "Test User One",
            "email": "test1@example.com",
            "phone": "+1 555 010 0001",
            "email_hash": "",
        }
    }
    rules = {
        "USER_PROFILE": "DELETE",
        "SUPPORT_MESSAGE": "REDACT",
        "ACCOUNT_TOMBSTONE": "REDACT",
        "BACKUP_ARCHIVE": "RETAIN",
        "SECURITY_AUDIT_LOG": "RETAIN",
        "LEGAL_HOLD_RECORD": "RETAIN",
        "DATA_FLOW": "RETAIN",
        "ANALYTICS_PROFILE": "ANONYMIZE",
    }
    id_idx = IdentityIndex(users, [])

    # Test 1: Replica drift conflict at identical obs_ts
    obs_t1 = [
        {"file_id": "ev_p", "manifest_ts": "2026-08-10T12:00:00Z", "obs_ts": "2026-08-10T12:00:00Z",
         "system_id": "account_service", "resource_id": "account_9001", "category": "USER_PROFILE",
         "state": "ABSENT", "uid": "user_t1", "location": "primary", "meta": {}},
        {"file_id": "ev_r", "manifest_ts": "2026-08-10T12:00:00Z", "obs_ts": "2026-08-10T12:00:00Z",
         "system_id": "account_service", "resource_id": "account_9001", "category": "USER_PROFILE",
         "state": "PRESENT", "uid": "user_t1", "location": "failover_replica", "meta": {}},
    ]
    req_t1 = [{"case_id": "tc_1", "email": "test1@example.com", "requested_at": "2026-08-01T00:00:00Z",
               "reported_at": "2026-08-02T00:00:00Z", "audit_at": "2026-08-10T12:00:00Z",
               "reported_status": "COMPLETE", "request_text": "Please delete my account permanently."}]
    eng1 = AuditEngine(id_idx, [], {}, rules, obs_t1, [], req_t1, UsageTracker())
    out1 = eng1.evaluate_cases(req_t1)[0]
    ok1 = (
        out1["deletion_status"] == "INCOMPLETE"
        and len(out1["steps"]) == 3
        and out1["steps"][0]["evidence_id"] == "ev_r"
        and out1["steps"][2]["evidence_id"] == ""
    )
    results.append(("Custom Test 1 (Replica drift conflict)", ok1, f"status={out1['deletion_status']} steps={len(out1['steps'])}"))

    # Test 2: Future +2d snapshot bundle vs inner obs_ts <= audit_at
    obs_t2 = [
        {"file_id": "ev_pre", "manifest_ts": "2026-08-10T12:00:00Z", "obs_ts": "2026-08-10T12:00:00Z",
         "system_id": "account_service", "resource_id": "account_9002", "category": "USER_PROFILE",
         "state": "ABSENT", "uid": "user_t1", "location": "primary", "meta": {}},
        {"file_id": "ev_plus2d", "manifest_ts": "2026-08-12T12:00:00Z", "obs_ts": "2026-08-10T09:00:00Z",
         "system_id": "security_service", "resource_id": "audit_record_9002", "category": "SECURITY_AUDIT_LOG",
         "state": "PRESENT", "uid": "user_t1", "location": "primary", "meta": {}},
        {"file_id": "ev_plus2d", "manifest_ts": "2026-08-12T12:00:00Z", "obs_ts": "2026-08-12T12:00:00Z",
         "system_id": "search_service", "resource_id": "search_9002", "category": "SEARCH_INDEX_ENTRY",
         "state": "PRESENT", "uid": "user_t1", "location": "primary", "meta": {}},
    ]
    req_t2 = [{"case_id": "tc_2", "email": "test1@example.com", "requested_at": "2026-08-01T00:00:00Z",
               "reported_at": "2026-08-02T00:00:00Z", "audit_at": "2026-08-10T12:00:00Z",
               "reported_status": "COMPLETE", "request_text": "Erase my profile please."}]
    eng2 = AuditEngine(id_idx, [], {}, rules, obs_t2, [], req_t2, UsageTracker())
    out2 = eng2.evaluate_cases(req_t2)[0]
    ok2 = (
        out2["deletion_status"] == "COMPLETE"
        and len(out2["steps"]) == 2
        and out2["steps"][1]["resource_id"] == "audit_record_9002"
        and out2["steps"][1]["evidence_id"] == ""
    )
    results.append(("Custom Test 2 (Future bundle & retained audit discovery)", ok2, f"status={out2['deletion_status']} steps={out2['steps']}"))

    # Test 3: Multilingual intent & negation guard
    neg_ok = (
        not is_deletion_authorized("Please remove me from marketing lists only. Leave the account active.")
        and not is_deletion_authorized("This is an information request, not a request to erase it.")
        and is_deletion_authorized("Solicito a exclusão permanente da conta.")
        and is_deletion_authorized("Je demande la suppression définitive du compte.")
        and is_deletion_authorized("アカウントの削除をリクエストします。")
        and is_deletion_authorized("계정 삭제를 요청합니다.")
    )
    results.append(("Custom Test 3 (Multilingual + negation intent classification)", neg_ok, "6/6 boundary phrases verified"))

    # Test 4: Prior-request window isolation for multi-request user
    obs_t4 = [
        {"file_id": "ev_old", "manifest_ts": "2026-03-10T08:00:00Z", "obs_ts": "2026-03-10T08:00:00Z",
         "system_id": "export_service", "resource_id": "export_old", "category": "USER_EXPORT",
         "state": "PRESENT", "uid": "user_t1", "location": "primary", "meta": {}},
        {"file_id": "ev_new", "manifest_ts": "2026-08-10T12:00:00Z", "obs_ts": "2026-08-10T12:00:00Z",
         "system_id": "account_service", "resource_id": "account_new", "category": "USER_PROFILE",
         "state": "ABSENT", "uid": "user_t1", "location": "primary", "meta": {}},
    ]
    req_t4 = [{"case_id": "tc_4", "email": "test1@example.com", "requested_at": "2026-08-01T00:00:00Z",
               "reported_at": "2026-08-02T00:00:00Z", "audit_at": "2026-08-10T12:00:00Z",
               "reported_status": "COMPLETE", "request_text": "I'm deleting my account permanently."}]
    eng4 = AuditEngine(id_idx, [], {}, rules, obs_t4, [], req_t4, UsageTracker())
    out4 = eng4.evaluate_cases(req_t4)[0]
    ok4 = (
        out4["deletion_status"] == "COMPLETE"
        and len(out4["steps"]) == 1
        and out4["steps"][0]["resource_id"] == "account_new"
    )
    results.append(("Custom Test 4 (Prior-request window isolation)", ok4, f"steps={[s['resource_id'] for s in out4['steps']]}"))

    # Test 5: Multi-finding remediation + canonical sort order check
    obs_t5 = [
        {"file_id": "ev_5", "manifest_ts": "2026-08-10T12:00:00Z", "obs_ts": "2026-08-10T12:00:00Z",
         "system_id": "identity_service", "resource_id": "tombstone_99", "category": "ACCOUNT_TOMBSTONE",
         "state": "EXPOSED_PII", "uid": "user_t1", "location": "primary", "meta": {}},
        {"file_id": "ev_5", "manifest_ts": "2026-08-10T12:00:00Z", "obs_ts": "2026-08-10T12:00:00Z",
         "system_id": "backup_service", "resource_id": "backup_99", "category": "BACKUP_ARCHIVE",
         "state": "ACTIVE", "uid": "user_t1", "location": "primary", "meta": {}},
        {"file_id": "ev_5", "manifest_ts": "2026-08-10T12:00:00Z", "obs_ts": "2026-08-10T12:00:00Z",
         "system_id": "integration_service", "resource_id": "data_flow_99", "category": "DATA_FLOW",
         "state": "ACTIVE", "uid": "user_t1", "location": "primary", "meta": {}},
    ]
    req_t5 = [{"case_id": "tc_5", "email": "test1@example.com", "requested_at": "2026-08-01T00:00:00Z",
               "reported_at": "2026-08-02T00:00:00Z", "audit_at": "2026-08-10T12:00:00Z",
               "reported_status": "NOT_STARTED", "request_text": "Delete my account."}]
    eng5 = AuditEngine(id_idx, [], {}, rules, obs_t5, [], req_t5, UsageTracker())
    out5 = eng5.evaluate_cases(req_t5)[0]
    ops = [s["operation"] for s in out5["steps"]]
    expected_ops = [
        "REPORT_EXPOSED_PII", "REPORT_ACTIVE_DATA_FLOW", "REPORT_RESTORE_RISK",
        "DISABLE_DATA_FLOW", "BLOCK_RESTORE", "REDACT_RECORD",
        "VERIFY_RECORD_REDACTED", "VERIFY_DATA_FLOW_DISABLED", "VERIFY_RESTORE_BLOCKED",
    ]
    ok5 = out5["deletion_status"] == "INCOMPLETE" and ops == expected_ops and [s["step_no"] for s in out5["steps"]] == list(range(1, 10))
    results.append(("Custom Test 5 (Tombstone PII + backup + data_flow ordering)", ok5, f"ops={ops}"))

    return results


def validate_output_csv(repo_root: Path) -> tuple[bool, dict]:
    """Validate root output.csv schema, row count, step ordering, and citation constraints."""
    output_path = repo_root / "output.csv"
    req_path = repo_root / "dataset" / "deletion_requests.csv"
    with open(req_path, encoding="utf-8") as fh:
        req_cids = [r["case_id"] for r in csv.DictReader(fh)]

    with open(output_path, encoding="utf-8") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        rows = list(reader)

    errors: list[str] = []
    if header != ["case_id", "deletion_status", "steps_json"]:
        errors.append(f"Invalid header: {header}")
    if len(rows) != len(req_cids):
        errors.append(f"Row count {len(rows)} != {len(req_cids)}")

    pred_cids = [r[0] for r in rows]
    expected_sorted = sorted(req_cids, key=lambda x: int(x.split("_")[1]))
    if pred_cids != expected_sorted:
        errors.append("case_id order does not match numeric ascending case_33..case_550")

    status_counts = {"COMPLETE": 0, "INCOMPLETE": 0, "NOT_APPLICABLE": 0}
    zero_step_complete = []
    missing_verif_eid_in_complete = []

    for cid, status, sjson in rows:
        if status not in ALLOWED_STATUSES:
            errors.append(f"{cid}: invalid deletion_status {status}")
            continue
        status_counts[status] += 1
        steps = json.loads(sjson)
        if status == "NOT_APPLICABLE":
            if steps != []:
                errors.append(f"{cid}: NOT_APPLICABLE must have empty steps")
            continue
        if status == "COMPLETE" and len(steps) == 0:
            zero_step_complete.append(cid)

        # Verify step schema & canonical sort order
        if steps != sort_steps(steps):
            errors.append(f"{cid}: steps are not in canonical sort order")
        if [s.get("step_no") for s in steps] != list(range(1, len(steps) + 1)):
            errors.append(f"{cid}: non-consecutive step_no")

        for s in steps:
            if s["phase"] not in PHASE_ORDER or s["state"] not in ALLOWED_STATES:
                errors.append(f"{cid}: invalid phase/state {s}")
            op_map = (
                FINDING_ORDER if s["phase"] == "FINDING"
                else REMEDIATION_ORDER if s["phase"] == "REMEDIATION"
                else VERIFICATION_ORDER
            )
            if s["operation"] not in op_map:
                errors.append(f"{cid}: invalid operation {s['operation']} for {s['phase']}")
            if s["phase"] == "REMEDIATION" and s["evidence_id"] != "":
                errors.append(f"{cid}: REMEDIATION step has non-empty evidence_id")
            if status == "INCOMPLETE" and s["phase"] == "VERIFICATION" and s["evidence_id"] != "":
                errors.append(f"{cid}: INCOMPLETE VERIFICATION step has non-empty evidence_id")
            if status == "COMPLETE" and s["phase"] == "VERIFICATION" and s["evidence_id"] == "":
                missing_verif_eid_in_complete.append((cid, s["system_id"], s["resource_id"]))

    return len(errors) == 0, {
        "rows": len(rows),
        "status_counts": status_counts,
        "zero_step_complete": zero_step_complete,
        "missing_verif_eid_in_complete": missing_verif_eid_in_complete,
        "errors": errors,
    }


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent.parent
    sample_metrics = evaluate_sample(repo_root)
    print(
        f"[Sample Evaluation] status={sample_metrics['status_ok']}/{sample_metrics['total']} "
        f"exact={sample_metrics['exact_ok']}/{sample_metrics['total']} "
        f"step_P={sample_metrics['step_precision']:.4f} "
        f"step_R={sample_metrics['step_recall']:.4f} "
        f"step_F1={sample_metrics['step_f1']:.4f}"
    )
    for cid, ps, es, psteps, esteps in sample_metrics["mismatches"]:
        print(f"  Sample diff {cid}: pred={ps} exp={es} pred_len={len(psteps)} exp_len={len(esteps)}")

    custom = run_custom_tests()
    print("\n[Custom Edge-Case Tests]")
    for name, passed, detail in custom:
        print(f"  {'PASS' if passed else 'FAIL'} - {name}: {detail}")

    if (repo_root / "output.csv").exists():
        valid, info = validate_output_csv(repo_root)
        print(f"\n[output.csv Validation] valid={valid} info={info}")
        if not valid:
            sys.exit(1)

    if any(not p for _, p, _ in custom):
        sys.exit(1)


if __name__ == "__main__":
    main()

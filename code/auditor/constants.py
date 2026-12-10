"""Schema constants, ordering rules, and deletion policy loaders."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Dict, List

PHASE_ORDER: Dict[str, int] = {
    "FINDING": 0,
    "REMEDIATION": 1,
    "VERIFICATION": 2,
}

FINDING_ORDER: Dict[str, int] = {
    "REPORT_REMAINING_RECORD": 0,
    "REPORT_EXPOSED_PII": 1,
    "REPORT_ACTIVE_DATA_FLOW": 2,
    "REPORT_RESTORE_RISK": 3,
}

REMEDIATION_ORDER: Dict[str, int] = {
    "DISABLE_DATA_FLOW": 0,
    "BLOCK_RESTORE": 1,
    "DELETE_RECORD": 2,
    "REDACT_RECORD": 3,
    "ANONYMIZE_RECORD": 4,
}

VERIFICATION_ORDER: Dict[str, int] = {
    "VERIFY_RECORD_ABSENT": 0,
    "VERIFY_RECORD_PRESENT": 1,
    "VERIFY_RECORD_REDACTED": 2,
    "VERIFY_RECORD_ANONYMIZED": 3,
    "VERIFY_DATA_FLOW_DISABLED": 4,
    "VERIFY_RESTORE_BLOCKED": 5,
}

ALLOWED_STATUSES = {"COMPLETE", "INCOMPLETE", "NOT_APPLICABLE"}

OP_ORDER_BY_PHASE = {
    "FINDING": FINDING_ORDER,
    "REMEDIATION": REMEDIATION_ORDER,
    "VERIFICATION": VERIFICATION_ORDER,
}

ALLOWED_STATES = {"PRESENT", "ABSENT", "REDACTED", "ANONYMIZED", "ACTIVE", "DISABLED", "BLOCKED"}


def sort_steps(steps: List[dict]) -> List[dict]:
    """Sort remediation/verification steps deterministically and assign consecutive 1-based step_no."""

    def key_fn(step: dict):
        phase = step["phase"]
        op_order = OP_ORDER_BY_PHASE[phase][step["operation"]]
        return (PHASE_ORDER[phase], op_order, step["system_id"], step["resource_id"])

    ordered = [dict(s) for s in sorted(steps, key=key_fn)]
    for idx, step in enumerate(ordered, start=1):
        step["step_no"] = idx
    return ordered


def load_deletion_rules(dataset_dir: Path) -> Dict[str, str]:
    """Load category -> target disposition policy mapping from dataset/deletion_rules.csv."""
    rules: Dict[str, str] = {}
    with open(dataset_dir / "deletion_rules.csv", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            rules[row["data_category"]] = row["required_action"]
    return rules

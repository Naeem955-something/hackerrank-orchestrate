"""Entry point for running the Ghost Data Still Exists deletion-audit agent."""

from __future__ import annotations

import argparse
import csv
import json
import time
from dataclasses import asdict
from pathlib import Path

from auditor.constants import load_deletion_rules
from auditor.engine import AuditEngine
from auditor.identity import IdentityIndex
from auditor.intent import UsageTracker
from auditor.parsers import load_all_evidence


def build_engine(
    dataset_dir: Path,
    use_llm: bool = False,
    use_ocr_cache: bool = True,
) -> tuple[AuditEngine, list[dict], list[dict], UsageTracker]:
    """Load dataset artifacts and construct an AuditEngine ready for evaluation/prediction."""
    tracker = UsageTracker()
    with open(dataset_dir / "user_identities.csv", encoding="utf-8") as fh:
        users = {u["user_id"]: u for u in csv.DictReader(fh)}
    with open(dataset_dir / "user_audit_log.csv", encoding="utf-8") as fh:
        audits = list(csv.DictReader(fh))
    with open(dataset_dir / "system_activity.csv", encoding="utf-8") as fh:
        acts = list(csv.DictReader(fh))
    with open(dataset_dir / "evidence_files.csv", encoding="utf-8") as fh:
        ev_files = {r["file_id"]: r for r in csv.DictReader(fh)}
    with open(dataset_dir / "sample_deletion_requests.csv", encoding="utf-8") as fh:
        s_reqs = list(csv.DictReader(fh))
    with open(dataset_dir / "deletion_requests.csv", encoding="utf-8") as fh:
        d_reqs = list(csv.DictReader(fh))

    rules = load_deletion_rules(dataset_dir)
    id_idx = IdentityIndex(users, audits)
    obs, full_scopes, _ = load_all_evidence(
        dataset_dir, ev_files, id_idx, acts, tracker, use_ocr_cache=use_ocr_cache
    )
    engine = AuditEngine(
        id_idx=id_idx,
        acts=acts,
        ev_files=ev_files,
        rules=rules,
        obs=obs,
        full_scopes=full_scopes,
        all_reqs=s_reqs + d_reqs,
        tracker=tracker,
        use_llm=use_llm,
    )
    return engine, s_reqs, d_reqs, tracker


def main() -> None:
    """Run deletion audit over dataset/deletion_requests.csv and write root output.csv."""
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Ghost Data Still Exists — Deletion Audit Agent")
    parser.add_argument("--dataset", type=Path, default=repo_root / "dataset")
    parser.add_argument("--output", type=Path, default=repo_root / "output.csv")
    parser.add_argument("--stats", type=Path, default=None, help="Optional JSON path for runtime/usage stats")
    parser.add_argument("--use-llm", action="store_true", help="Enable optional LLM intent classification via API key env var")
    parser.add_argument("--no-ocr-cache", action="store_true", help="Force fresh EasyOCR inference without temp cache")
    args = parser.parse_args()

    t0 = time.time()
    engine, _, d_reqs, tracker = build_engine(
        args.dataset, use_llm=args.use_llm, use_ocr_cache=not args.no_ocr_cache
    )
    ordered_reqs = sorted(d_reqs, key=lambda r: int(r["case_id"].split("_")[1]))
    results = engine.evaluate_cases(ordered_reqs)

    with open(args.output, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["case_id", "deletion_status", "steps_json"])
        for res in results:
            writer.writerow([
                res["case_id"],
                res["deletion_status"],
                json.dumps(res["steps"], ensure_ascii=False, separators=(",", ":")),
            ])

    tracker.total_seconds = round(time.time() - t0, 3)
    tracker.ocr_seconds = round(tracker.ocr_seconds, 3)

    if args.stats:
        args.stats.parent.mkdir(parents=True, exist_ok=True)
        args.stats.write_text(json.dumps(asdict(tracker), indent=2), encoding="utf-8")

    counts = {
        s: sum(1 for r in results if r["deletion_status"] == s)
        for s in ("COMPLETE", "INCOMPLETE", "NOT_APPLICABLE")
    }
    print(f"Wrote {len(results)} cases to {args.output} in {tracker.total_seconds:.2f}s | counts={counts}")


if __name__ == "__main__":
    main()

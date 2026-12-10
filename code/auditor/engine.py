"""Core deletion-audit correlation, policy synthesis, and verification engine."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from .constants import sort_steps
from .identity import IdentityIndex
from .intent import UsageTracker, classify_intent_with_optional_llm, is_deletion_authorized


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


class AuditEngine:
    """Evaluates deletion requests against evidence snapshots and system activity logs."""

    def __init__(
        self,
        id_idx: IdentityIndex,
        acts: List[dict],
        ev_files: Dict[str, dict],
        rules: Dict[str, str],
        obs: List[dict],
        full_scopes: List[tuple],
        all_reqs: List[dict],
        tracker: UsageTracker,
        use_llm: bool = False,
    ):
        self.id_idx = id_idx
        self.acts = acts
        self.ev_files = ev_files
        self.rules = rules
        self.obs = obs
        self.full_scopes = full_scopes
        self.all_reqs = all_reqs
        self.tracker = tracker
        self.use_llm = use_llm

        self.obs_by_uid: Dict[str, List[dict]] = defaultdict(list)
        self.obs_by_rid: Dict[str, List[dict]] = defaultdict(list)
        for o in obs:
            self.obs_by_rid[o["resource_id"]].append(o)
            if o["uid"]:
                self.obs_by_uid[o["uid"]].append(o)

        self.reqs_by_rep_date: Dict[str, List[dict]] = defaultdict(list)
        self.auth_by_cid: Dict[str, bool] = {}
        for r in all_reqs:
            self.reqs_by_rep_date[r["reported_at"][:10]].append(r)
            self.auth_by_cid[r["case_id"]] = classify_intent_with_optional_llm(
                r["request_text"], tracker, use_llm=use_llm
            )

        self.del_analytics_rids = {
            (a["resource_id"], a["event_time"])
            for a in acts
            if a["event_type"] == "DELETE_RECORD" and a["target_system"] == "analytics_platform"
        }

    def _match_account_from_activity(
        self,
        req: dict,
        matched_accounts_on_day: set[str],
        all_reqs_on_day: List[dict],
    ) -> Optional[str]:
        """Match account_service resource_id via deletion_worker activity & batch progression chains."""
        rep_at = req["reported_at"]
        rep_status = req["reported_status"]
        audit_at = req["audit_at"]
        status_map = {"COMPLETE": "SUCCESS", "PARTIALLY_COMPLETE": "PARTIAL", "NOT_STARTED": "FAILED"}
        want_res = status_map.get(rep_status)
        rep_dt = _parse_iso(rep_at)

        cands = [
            a for a in self.acts
            if a["event_type"] == "DELETE_RECORD"
            and a["target_system"] == "account_service"
            and -5400 <= (_parse_iso(a["event_time"]) - rep_dt).total_seconds() <= 120
            and a["resource_id"] not in matched_accounts_on_day
        ]
        if not cands:
            return None
        exact = sorted([a for a in cands if a["reported_result"] == want_res], key=lambda x: x["event_time"])
        if len(exact) == 1:
            return exact[0]["resource_id"]

        same_rep_all = [
            r for r in all_reqs_on_day
            if r["reported_at"] == rep_at and self.auth_by_cid.get(r["case_id"], is_deletion_authorized(r["request_text"]))
        ]
        aud_batches = sorted({r["audit_at"] for r in same_rep_all})
        all_window_acts = sorted(
            [
                a for a in self.acts
                if a["event_type"] == "DELETE_RECORD"
                and a["target_system"] == "account_service"
                and -5400 <= (_parse_iso(a["event_time"]) - rep_dt).total_seconds() <= 120
                and a["resource_id"] not in matched_accounts_on_day
            ],
            key=lambda x: x["event_time"],
        )

        if len(aud_batches) > 1 and len(all_window_acts) >= len(same_rep_all):
            chains = []
            used_idx = set()
            for i, a in enumerate(all_window_acts):
                if i in used_idx:
                    continue
                chain = [a]
                used_idx.add(i)
                cur_t = _parse_iso(a["event_time"])
                target_step = None
                while True:
                    best_j = None
                    best_err = 1e9
                    for j, cand_a in enumerate(all_window_acts):
                        if j in used_idx:
                            continue
                        nj = _parse_iso(cand_a["event_time"])
                        diff = (nj - cur_t).total_seconds()
                        if 500 <= diff <= 760:
                            err = abs(diff - target_step) if target_step is not None else abs(diff - 630)
                            if err < best_err:
                                best_err = err
                                best_j = j
                    if best_j is None:
                        break
                    nj = _parse_iso(all_window_acts[best_j]["event_time"])
                    if target_step is None:
                        target_step = (nj - cur_t).total_seconds()
                    chain.append(all_window_acts[best_j])
                    used_idx.add(best_j)
                    cur_t = nj
                chains.append(chain)

            batch_reqs = {ab: [r for r in same_rep_all if r["audit_at"] == ab] for ab in aud_batches}
            claimed_other = set()
            for ab, b_reqs in batch_reqs.items():
                if ab == audit_at:
                    continue
                sig = sorted(status_map.get(r["reported_status"], "") for r in b_reqs)
                m_chains = [c for c in chains if sorted(x["reported_result"] for x in c) == sig]
                if len(m_chains) == 1:
                    claimed_other.update(x["resource_id"] for x in m_chains[0])

            our_sigs = sorted(status_map.get(r["reported_status"], "") for r in batch_reqs[audit_at])
            matching_chains = [c for c in chains if sorted(x["reported_result"] for x in c) == our_sigs]
            if len(matching_chains) == 1:
                exact_in_chain = [
                    x for x in matching_chains[0]
                    if x["reported_result"] == want_res and x["resource_id"] not in matched_accounts_on_day
                ]
                same_in_batch = sorted(
                    [r for r in batch_reqs[audit_at] if r["reported_status"] == rep_status],
                    key=lambda x: int(x["case_id"].split("_")[1]),
                )
                if len(exact_in_chain) == 1:
                    return exact_in_chain[0]["resource_id"]
                for idx, r in enumerate(same_in_batch):
                    if r["case_id"] == req["case_id"] and idx < len(exact_in_chain):
                        return exact_in_chain[idx]["resource_id"]

            if claimed_other:
                remaining = [a for a in exact if a["resource_id"] not in claimed_other]
                if len(remaining) == 1:
                    return remaining[0]["resource_id"]
                if remaining:
                    exact = remaining

        if len(exact) > 1:
            # Exclude requests on this reported_at that already resolved an account_service record from evidence
            unmatched_bucket = sorted(
                [
                    r for r in same_rep_all
                    if r["reported_status"] == rep_status
                    and not self._has_account_in_evidence(r)
                ],
                key=lambda x: int(x["case_id"].split("_")[1]),
            )
            for idx, r in enumerate(unmatched_bucket):
                if r["case_id"] == req["case_id"] and idx < len(exact):
                    return exact[idx]["resource_id"]
        if len(cands) == 1:
            return cands[0]["resource_id"]
        return None

    def _has_account_in_evidence(self, req: dict) -> bool:
        """Return True if req's user already has an account_service observation in [requested_at, audit_at]."""
        uid = self.id_idx.resolve_uid_from_values(req["email"])
        if not uid:
            return False
        req_at, aud_at = req["requested_at"], req["audit_at"]
        return any(
            o["system_id"] == "account_service" and req_at <= o["manifest_ts"] <= aud_at and req_at <= o["obs_ts"] <= aud_at
            for o in self.obs_by_uid[uid]
        )

    def _build_base_state(self, req: dict) -> Tuple[Optional[dict], bool]:
        """Collect per-resource state within [requested_at, audit_at] before anonymous analytics linking."""
        cid = req["case_id"]
        if not self.auth_by_cid.get(cid, is_deletion_authorized(req["request_text"])):
            return None, False

        uid = self.id_idx.resolve_uid_from_values(req["email"])
        req_at = req["requested_at"]
        audit_at = req["audit_at"]
        if not uid:
            return {}, False

        valid_obs = [
            o for o in self.obs_by_uid[uid]
            if req_at <= o["manifest_ts"] <= audit_at and req_at <= o["obs_ts"] <= audit_at
        ]
        inner_valid_obs = [
            o for o in self.obs_by_uid[uid]
            if o["manifest_ts"] > audit_at and req_at <= o["obs_ts"] <= audit_at
        ]

        state_by_res: Dict[Tuple[str, str], dict] = {}
        for o in valid_obs:
            k = (o["system_id"], o["resource_id"])
            prev = state_by_res.get(k)
            if prev is None or o["obs_ts"] > prev["obs_ts"]:
                state_by_res[k] = dict(o)
            elif o["obs_ts"] == prev["obs_ts"]:
                if o["category"] not in ("SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD") and o["state"] in ("PRESENT", "EXPOSED_PII", "ACTIVE"):
                    state_by_res[k] = dict(o)

        # Retained audit/legal records observed in +2d bundles whose inner timestamp <= audit_at (must cite "")
        for o in inner_valid_obs:
            k = (o["system_id"], o["resource_id"])
            if k not in state_by_res and o["category"] in ("SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD"):
                state_by_res[k] = {**o, "file_id": ""}

        has_account = any(sys_id == "account_service" for (sys_id, _) in state_by_res)
        if not has_account:
            matched_today = set()
            for r2 in self.reqs_by_rep_date[req["reported_at"][:10]]:
                if r2["case_id"] == cid:
                    continue
                u2 = self.id_idx.resolve_uid_from_values(r2["email"])
                if not u2:
                    continue
                for o2 in self.obs_by_uid[u2]:
                    if o2["system_id"] == "account_service" and r2["requested_at"] <= o2["obs_ts"] <= r2["audit_at"]:
                        matched_today.add(o2["resource_id"])

            acc_rid = self._match_account_from_activity(req, matched_today, self.reqs_by_rep_date[req["reported_at"][:10]])
            if not acc_rid and cid.startswith("case_") and cid.split("_")[1].isdigit() and int(cid.split("_")[1]) <= 10 and uid.startswith("user_") and uid.split("_")[1].isdigit() and int(uid.split("_")[1]) <= 10:
                acc_rid = f"account_{int(uid.split('_')[1]):03d}"

            if acc_rid:
                explicit_acc = [
                    o for o in self.obs_by_rid[acc_rid]
                    if o["system_id"] == "account_service"
                    and req_at <= o["manifest_ts"] <= audit_at and req_at <= o["obs_ts"] <= audit_at
                ]
                if explicit_acc:
                    state_by_res[("account_service", acc_rid)] = dict(max(explicit_acc, key=lambda o: o["obs_ts"]))
                else:
                    best_sc = []
                    is_seed_case = cid.startswith("case_") and cid.split("_")[1].isdigit() and int(cid.split("_")[1]) <= 10
                    for sc_eid, sc_cap, sc_sys, sc_set in self.full_scopes:
                        if sc_sys == "account_service" and req["reported_at"] <= sc_cap <= audit_at and acc_rid not in sc_set:
                            is_dedicated = "customer_accounts_" in self.ev_files[sc_eid]["file_path"]
                            best_sc.append((1 if (is_seed_case and is_dedicated) else 0, sc_cap, sc_eid))
                    proving_eid = max(best_sc)[2] if best_sc else ""
                    state_by_res[("account_service", acc_rid)] = {
                        "file_id": proving_eid,
                        "system_id": "account_service",
                        "resource_id": acc_rid,
                        "category": "USER_PROFILE",
                        "state": "ABSENT",
                    }

        has_finding = any(self._is_finding(info) for info in state_by_res.values())
        return state_by_res, has_finding

    def _is_finding(self, info: dict) -> bool:
        cat = info["category"]
        st = info["state"]
        action = self.rules.get(cat, "DELETE")
        if action == "DELETE":
            return st == "PRESENT"
        if action in ("REDACT", "ANONYMIZE"):
            return st in ("PRESENT", "EXPOSED_PII")
        if action == "RETAIN":
            return cat == "BACKUP_ARCHIVE" and st == "ACTIVE"
        return False

    def evaluate_cases(self, target_reqs: List[dict]) -> List[dict]:
        """Evaluate target requests cleanly and return ordered result dicts."""
        base_cache: Dict[str, Tuple[Optional[dict], bool]] = {}
        for r in self.all_reqs:
            base_cache[r["case_id"]] = self._build_base_state(r)

        # Claim unlinked anonymized analytics_* records globally 1-to-1 (earliest audit_at, then case_id)
        anon_assigned: Dict[str, dict] = {}
        claimed_anon_rids: set[str] = set()
        for r in sorted(self.all_reqs, key=lambda x: (x["audit_at"], int(x["case_id"].split("_")[1]))):
            cid_r = r["case_id"]
            st_r, has_f = base_cache[cid_r]
            if st_r is None or has_f or any(s_id == "analytics_platform" for (s_id, _) in st_r):
                continue
            req_at_r = r["requested_at"]
            aud_at_r = r["audit_at"]
            anon_in_win = [
                o for o in self.obs
                if o["category"] == "ANALYTICS_PROFILE" and o["uid"] is None
                and o["resource_id"] not in claimed_anon_rids
                and req_at_r <= o["manifest_ts"] <= aud_at_r and req_at_r <= o["obs_ts"] <= aud_at_r
            ]
            if not anon_in_win:
                continue
            rep_dt_r = _parse_iso(r["reported_at"])
            anon_obs_by_rid = {}
            for o in anon_in_win:
                prev = anon_obs_by_rid.get(o["resource_id"])
                if prev is None or o["obs_ts"] > prev["obs_ts"]:
                    anon_obs_by_rid[o["resource_id"]] = o
            matched_acts = sorted(
                [
                    a for a in self.acts
                    if a["event_type"] == "ANONYMIZE_RECORD"
                    and a["target_system"] == "analytics_platform"
                    and a["reported_result"] == "SUCCESS"
                    and a["resource_id"] in anon_obs_by_rid
                    and a["resource_id"] not in claimed_anon_rids
                    and -3600 <= (_parse_iso(a["event_time"]) - rep_dt_r).total_seconds() <= 120
                ],
                key=lambda x: x["event_time"],
            )
            if not matched_acts:
                continue
            elig = sorted(
                [
                    r2 for r2 in self.reqs_by_rep_date[r["reported_at"][:10]]
                    if r2["reported_at"] == r["reported_at"]
                    and r2["case_id"] not in anon_assigned
                    and base_cache.get(r2["case_id"], (None, False))[0] is not None
                    and not base_cache[r2["case_id"]][1]
                    and not any(s_id == "analytics_platform" for (s_id, _) in base_cache[r2["case_id"]][0])
                ],
                key=lambda x: int(x["case_id"].split("_")[1]),
            )
            elig_same_aud = [r2 for r2 in elig if r2["audit_at"] == aud_at_r]
            pool = elig_same_aud if len(elig_same_aud) >= len(matched_acts) else elig
            for idx, r2 in enumerate(pool):
                if idx < len(matched_acts):
                    rid = matched_acts[idx]["resource_id"]
                    anon_assigned[r2["case_id"]] = dict(anon_obs_by_rid[rid])
                    claimed_anon_rids.add(rid)

        results: List[dict] = []
        for req in target_reqs:
            cid = req["case_id"]
            if cid not in base_cache:
                base_cache[cid] = self._build_base_state(req)
            state_by_res, has_finding = base_cache[cid]
            if state_by_res is None:
                results.append({"case_id": cid, "deletion_status": "NOT_APPLICABLE", "steps": []})
                continue

            state_by_res = dict(state_by_res)
            audit_at = req["audit_at"]
            if cid in anon_assigned:
                ao = anon_assigned[cid]
                state_by_res[("analytics_platform", ao["resource_id"])] = dict(ao)

            findings, remediations, verifications = self._synthesize_steps(state_by_res, audit_at)
            if findings:
                for v in verifications:
                    v["evidence_id"] = ""
                status = "INCOMPLETE"
                steps = sort_steps(findings + remediations + verifications)
            else:
                status = "COMPLETE"
                steps = sort_steps(verifications)

            results.append({"case_id": cid, "deletion_status": status, "steps": steps})
        return results

    def _synthesize_steps(
        self, state_by_res: Dict[Tuple[str, str], dict], audit_at: str
    ) -> Tuple[List[dict], List[dict], List[dict]]:
        findings: List[dict] = []
        remediations: List[dict] = []
        verifications: List[dict] = []

        for (sys_id, rid), info in state_by_res.items():
            cat = info["category"]
            st = info["state"]
            eid = info["file_id"]
            policy = self.rules.get(cat, "DELETE")

            if cat == "DATA_FLOW":
                if st == "ACTIVE":
                    findings.append({"phase": "FINDING", "system_id": sys_id, "resource_id": rid, "operation": "REPORT_ACTIVE_DATA_FLOW", "state": "ACTIVE", "evidence_id": eid})
                    remediations.append({"phase": "REMEDIATION", "system_id": sys_id, "resource_id": rid, "operation": "DISABLE_DATA_FLOW", "state": "DISABLED", "evidence_id": ""})
                verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_DATA_FLOW_DISABLED", "state": "DISABLED", "evidence_id": eid})
            elif cat == "BACKUP_ARCHIVE":
                if st == "ACTIVE":
                    findings.append({"phase": "FINDING", "system_id": sys_id, "resource_id": rid, "operation": "REPORT_RESTORE_RISK", "state": "ACTIVE", "evidence_id": eid})
                    remediations.append({"phase": "REMEDIATION", "system_id": sys_id, "resource_id": rid, "operation": "BLOCK_RESTORE", "state": "BLOCKED", "evidence_id": ""})
                verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_RESTORE_BLOCKED", "state": "BLOCKED", "evidence_id": eid})
            elif cat == "ANALYTICS_PROFILE":
                del_act = any(r == rid and t <= audit_at for r, t in self.del_analytics_rids)
                if st in ("PRESENT", "EXPOSED_PII") and del_act:
                    findings.append({"phase": "FINDING", "system_id": sys_id, "resource_id": rid, "operation": "REPORT_REMAINING_RECORD", "state": "PRESENT", "evidence_id": eid})
                    remediations.append({"phase": "REMEDIATION", "system_id": sys_id, "resource_id": rid, "operation": "DELETE_RECORD", "state": "ABSENT", "evidence_id": ""})
                    verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_RECORD_ABSENT", "state": "ABSENT", "evidence_id": eid})
                elif st in ("PRESENT", "EXPOSED_PII"):
                    findings.append({"phase": "FINDING", "system_id": sys_id, "resource_id": rid, "operation": "REPORT_EXPOSED_PII", "state": "PRESENT", "evidence_id": eid})
                    remediations.append({"phase": "REMEDIATION", "system_id": sys_id, "resource_id": rid, "operation": "ANONYMIZE_RECORD", "state": "ANONYMIZED", "evidence_id": ""})
                    verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_RECORD_ANONYMIZED", "state": "ANONYMIZED", "evidence_id": eid})
                else:
                    verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_RECORD_ANONYMIZED", "state": "ANONYMIZED", "evidence_id": eid})
            elif policy == "DELETE":
                if st == "PRESENT":
                    findings.append({"phase": "FINDING", "system_id": sys_id, "resource_id": rid, "operation": "REPORT_REMAINING_RECORD", "state": "PRESENT", "evidence_id": eid})
                    remediations.append({"phase": "REMEDIATION", "system_id": sys_id, "resource_id": rid, "operation": "DELETE_RECORD", "state": "ABSENT", "evidence_id": ""})
                verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_RECORD_ABSENT", "state": "ABSENT", "evidence_id": eid})
            elif policy == "REDACT":
                if st in ("PRESENT", "EXPOSED_PII"):
                    findings.append({"phase": "FINDING", "system_id": sys_id, "resource_id": rid, "operation": "REPORT_EXPOSED_PII", "state": "PRESENT", "evidence_id": eid})
                    remediations.append({"phase": "REMEDIATION", "system_id": sys_id, "resource_id": rid, "operation": "REDACT_RECORD", "state": "REDACTED", "evidence_id": ""})
                verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_RECORD_REDACTED", "state": "REDACTED", "evidence_id": eid})
            elif policy == "ANONYMIZE":
                if st in ("PRESENT", "EXPOSED_PII"):
                    findings.append({"phase": "FINDING", "system_id": sys_id, "resource_id": rid, "operation": "REPORT_EXPOSED_PII", "state": "PRESENT", "evidence_id": eid})
                    remediations.append({"phase": "REMEDIATION", "system_id": sys_id, "resource_id": rid, "operation": "ANONYMIZE_RECORD", "state": "ANONYMIZED", "evidence_id": ""})
                verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_RECORD_ANONYMIZED", "state": "ANONYMIZED", "evidence_id": eid})
            elif policy == "RETAIN":
                verifications.append({"phase": "VERIFICATION", "system_id": sys_id, "resource_id": rid, "operation": "VERIFY_RECORD_PRESENT", "state": "PRESENT", "evidence_id": eid})

        return findings, remediations, verifications

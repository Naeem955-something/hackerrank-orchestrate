"""Evidence parsers for SQL snapshots, JSON bundles/exports, logs, handover text, PDFs, and UI screenshots."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .identity import IdentityIndex, is_nonempty
from .intent import UsageTracker


def parse_kv_line(text: str) -> Dict[str, str]:
    """Parse key=value and key="escaped quoted value" pairs from a structured log line."""
    out: Dict[str, str] = {}
    for m in re.finditer(r'([A-Za-z0-9_]+)=("(?:\\.|[^"\\])*"|\S+)', text):
        k = m.group(1)
        v = m.group(2)
        if len(v) >= 2 and v.startswith('"') and v.endswith('"'):
            v = v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        out[k] = v
    return out


def _normalize_ocr_text(tokens: List[str]) -> str:
    """Normalize EasyOCR token artifacts into clean searchable text."""
    raw = " | ".join(tokens)
    txt = raw.replace("data | flow_", "data_flow_").replace("data flow_", "data_flow_")
    txt = txt.replace("data | flow ", "data_flow_")
    txt = re.sub(
        r"\b(account|search|analytics|support|data_flow|backup|export|audit_record|tombstone|marketing|object)\s*[-|_\s]+\s*(\d{2,5})\b",
        r"\1_\2",
        txt,
        flags=re.I,
    )
    txt = re.sub(r"\buser[\s|_-]+(\d+)\b", r"user_\1", txt, flags=re.I)
    txt = re.sub(r"([a-z0-9._-]+)\.p[aä]f\b", r"\1.pdf", txt, flags=re.I)
    return txt


def _extract_png_ocr(
    image_path: Path,
    reader_box: list,
    tracker: UsageTracker,
    use_cache: bool = True,
) -> List[str]:
    """Run EasyOCR on a PNG screenshot, using optional SHA-256 keyed temp cache."""
    tracker.ocr_images_total += 1
    img_bytes = image_path.read_bytes()
    digest = hashlib.sha256(img_bytes).hexdigest()[:16]
    cache_file = Path(tempfile.gettempdir()) / "ghost_data_ocr_cache_v1" / f"{image_path.name}_{digest}.json"

    if use_cache and cache_file.exists():
        try:
            tokens = json.loads(cache_file.read_text(encoding="utf-8"))
            if isinstance(tokens, list):
                tracker.ocr_images_cached += 1
                return [str(t) for t in tokens]
        except Exception:
            pass

    import easyocr  # type: ignore
    import numpy as np  # type: ignore
    from PIL import Image  # type: ignore

    t0 = time.time()
    if reader_box[0] is None:
        reader_box[0] = easyocr.Reader(["en"], gpu=False, verbose=False)
    img = Image.open(image_path).convert("RGB")
    tokens = [
        str(t)
        for t in reader_box[0].readtext(
            np.array(img),
            detail=0,
            canvas_size=1400,
            mag_ratio=1.0,
            batch_size=8,
        )
    ]
    tracker.ocr_seconds += time.time() - t0
    tracker.ocr_images_computed += 1

    if use_cache:
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps(tokens), encoding="utf-8")
        except Exception:
            pass
    return tokens


def load_all_evidence(
    dataset_dir: Path,
    ev_files: Dict[str, dict],
    id_idx: IdentityIndex,
    acts: List[dict],
    tracker: UsageTracker,
    use_ocr_cache: bool = True,
) -> Tuple[List[dict], List[tuple], Dict[str, Tuple[str, str, str, str]]]:
    """Parse all 94 evidence files across SQL, JSON, logs, TXT, PDF, and PNG screenshots."""
    obs: List[dict] = []
    full_scopes: List[tuple] = []

    # Authoritative catalog links (e.g. for PNG UIs, PDF attachments, and marketing placeholders)
    link_by_rid: Dict[str, Tuple[str, str, str, str]] = {}
    for a in acts:
        if a["event_type"] == "LINK_RESOURCE_IDENTITY":
            rid = a["resource_id"]
            det = a["details"]
            m_u = re.search(r"\b(user_\d+)\b", det)
            m_e = re.search(r"([a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,})", det, re.I)
            uid = id_idx.resolve_uid_from_values(
                m_u.group(1) if m_u else None,
                m_e.group(1) if m_e else None,
            )
            if uid:
                link_by_rid[rid] = (uid, a["target_system"], a["event_time"], det)

    def add_obs(
        eid: str,
        cap_ts: str,
        obs_ts: str,
        sys_id: str,
        rid: str,
        cat: str,
        state: str,
        uid: Optional[str],
        location: str = "primary",
        meta: Optional[dict] = None,
    ) -> None:
        obs.append(
            {
                "file_id": eid,
                "manifest_ts": cap_ts,
                "obs_ts": obs_ts or cap_ts,
                "system_id": sys_id,
                "resource_id": rid,
                "category": cat,
                "state": state,
                "uid": uid,
                "location": location,
                "meta": meta or {},
            }
        )

    def classify_and_add_record(
        eid: str,
        cap_ts: str,
        obs_ts: str,
        sys_id: str,
        col_name: str,
        rec: dict,
        location: str = "primary",
    ) -> None:
        rid = rec.get("resource_id")
        if not rid:
            return
        if col_name == "customer_profiles" or sys_id == "account_service":
            uid = id_idx.resolve_uid_from_values(
                rec.get("customer_reference"),
                rec.get("user_id"),
                rec.get("email"),
                rec.get("phone"),
                rec.get("email_hash"),
            )
            add_obs(eid, cap_ts, obs_ts, "account_service", rid, "USER_PROFILE", "PRESENT", uid, location)
        elif col_name == "customer_search_documents" or sys_id == "search_service":
            doc = rec.get("document") if isinstance(rec.get("document"), dict) else rec
            uid = id_idx.resolve_uid_from_values(
                doc.get("customer_reference"), doc.get("email"), doc.get("phone"), doc.get("email_hash")
            )
            add_obs(eid, cap_ts, obs_ts, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", uid, location)
        elif col_name == "customer_analytics_reports" or sys_id == "analytics_platform":
            uid = id_idx.resolve_uid_from_values(
                rec.get("user_id"),
                rec.get("customer_reference"),
                rec.get("email"),
                rec.get("phone"),
                rec.get("email_hash"),
            )
            has_pii = any(
                is_nonempty(rec.get(k))
                for k in ("user_id", "customer_reference", "email", "phone", "email_hash")
            )
            st = "EXPOSED_PII" if has_pii else "ANONYMIZED"
            add_obs(eid, cap_ts, obs_ts, "analytics_platform", rid, "ANALYTICS_PROFILE", st, uid, location)
        elif col_name == "support_conversations":
            msg = rec.get("message_text", "")
            uid = id_idx.resolve_uid_from_values(
                rec.get("subject_reference"),
                rec.get("customer_reference"),
                rec.get("requester_email"),
                rec.get("requester_phone"),
            )
            if not uid and msg and msg != "[REDACTED]":
                for m in re.finditer(r"[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}", msg, re.I):
                    u = id_idx.resolve_uid_from_values(m.group(0))
                    if u:
                        uid = u
                        break
            has_pii = (is_nonempty(msg) and msg != "[REDACTED]") or any(
                is_nonempty(rec.get(k)) for k in ("requester_email", "requester_name", "requester_phone")
            )
            st = "EXPOSED_PII" if has_pii else "REDACTED"
            add_obs(eid, cap_ts, obs_ts, "support_platform", rid, "SUPPORT_MESSAGE", st, uid, location)
        elif col_name == "ticket_attachments":
            uid = id_idx.resolve_uid_from_values(
                rec.get("uploaded_by"), rec.get("customer_reference"), rec.get("subject_reference")
            )
            add_obs(eid, cap_ts, obs_ts, "support_platform", rid, "SUPPORT_ATTACHMENT", "PRESENT", uid, location)
        elif col_name == "connector_configurations" or sys_id == "integration_service":
            uid = id_idx.resolve_uid_from_values(
                rec.get("subject_selector"), rec.get("customer_reference"), rec.get("customer_email")
            )
            en = rec.get("enabled")
            st = "ACTIVE" if (en is True or str(en) in ("1", "true", "True")) else "DISABLED"
            add_obs(eid, cap_ts, obs_ts, "integration_service", rid, "DATA_FLOW", st, uid, location)
        elif col_name == "backup_catalog" or sys_id == "backup_service":
            uid = id_idx.resolve_uid_from_values(
                rec.get("subject_reference"), rec.get("customer_reference"), rec.get("customer_email")
            )
            ra = rec.get("restore_allowed")
            st = "ACTIVE" if (ra is True or str(ra) in ("1", "true", "True")) else "BLOCKED"
            add_obs(eid, cap_ts, obs_ts, "backup_service", rid, "BACKUP_ARCHIVE", st, uid, location)
        elif col_name == "customer_export_jobs" or sys_id == "export_service":
            uid = id_idx.resolve_uid_from_values(
                rec.get("owner_email"), rec.get("customer_reference"), rec.get("owner_phone")
            )
            da = rec.get("download_available")
            st = "ABSENT" if da is False else "PRESENT"
            add_obs(eid, cap_ts, obs_ts, "export_service", rid, "USER_EXPORT", st, uid, location)
        elif col_name == "security_audit_events" or sys_id == "security_service":
            uid = id_idx.resolve_uid_from_values(rec.get("subject_reference"))
            add_obs(
                eid, cap_ts, obs_ts, "security_service", rid, "SECURITY_AUDIT_LOG", "PRESENT", uid, location,
                {"retention_until": rec.get("retention_until", "")},
            )
        elif col_name == "retained_order_records" or sys_id == "legal_service":
            uid = id_idx.resolve_uid_from_values(rec.get("subject_reference"))
            add_obs(
                eid, cap_ts, obs_ts, "legal_service", rid, "LEGAL_HOLD_RECORD", "PRESENT", uid, location,
                {"retention_until": rec.get("retained_until", "")},
            )
        elif col_name == "deleted_customer_references" or sys_id == "identity_service":
            uid = id_idx.resolve_uid_from_values(rec.get("subject_reference"))
            has_pii = any(is_nonempty(rec.get(k)) for k in ("name", "email", "phone", "email_hash"))
            st = "EXPOSED_PII" if has_pii else "REDACTED"
            add_obs(eid, cap_ts, obs_ts, "identity_service", rid, "ACCOUNT_TOMBSTONE", st, uid, location)

    def map_generic_result(
        eid: str, cap_ts: str, obs_ts: str, sys_id: str, rid: str, rtype: str, result: str, subj_ref: Optional[str]
    ) -> None:
        uid = id_idx.resolve_uid_from_values(subj_ref)
        if rtype in ("USER_PROFILE", "SEARCH_INDEX_ENTRY", "USER_EXPORT", "SUPPORT_ATTACHMENT"):
            st = "ABSENT" if result == "NOT_FOUND" else "PRESENT"
        elif rtype == "SUPPORT_MESSAGE":
            st = "REDACTED" if result == "REDACTED" else "EXPOSED_PII"
        elif rtype == "ANALYTICS_PROFILE":
            st = "ANONYMIZED" if result == "ANONYMIZED" else "EXPOSED_PII"
        elif rtype == "DATA_FLOW":
            st = "DISABLED" if result == "DISABLED" else "ACTIVE"
        elif rtype == "BACKUP_ARCHIVE":
            st = "BLOCKED" if result == "BLOCKED" else "ACTIVE"
        elif rtype in ("SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD"):
            st = "PRESENT"
        elif rtype == "ACCOUNT_TOMBSTONE":
            st = "REDACTED" if result == "REDACTED" else "EXPOSED_PII"
        else:
            st = result
        add_obs(eid, cap_ts, obs_ts, sys_id, rid, rtype, st, uid)

    ocr_reader_box = [None]

    for eid, ef in sorted(ev_files.items(), key=lambda x: int(x[0].split("_")[1])):
        p = dataset_dir / ef["file_path"]
        cap = ef["captured_at"]
        ext = p.suffix.lower()

        if ext == ".sql":
            conn = sqlite3.connect(":memory:")
            conn.executescript(p.read_text(encoding="utf-8"))
            cur = conn.cursor()
            tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            if "snapshot_scope" in tables:
                scopes = cur.execute("SELECT origin_system, captured_at FROM snapshot_scope").fetchall()
                present_accounts = set()
                for rid, cref, fname, em, ph, eh, ast, uts in cur.execute(
                    "SELECT resource_id, customer_reference, full_name, email, phone, email_hash, account_status, updated_at FROM customer_profiles"
                ).fetchall():
                    present_accounts.add(rid)
                    uid = id_idx.resolve_uid_from_values(cref, em, ph, eh)
                    add_obs(eid, cap, uts, "account_service", rid, "USER_PROFILE", "PRESENT", uid)
                for osys, _ in scopes:
                    if osys == "account_service":
                        full_scopes.append((eid, cap, "account_service", present_accounts))
                for rid, cref, dname, em, ph, eh, iname, uts in cur.execute(
                    "SELECT resource_id, customer_reference, display_name, email, phone, email_hash, index_name, updated_at FROM customer_search_documents"
                ).fetchall():
                    uid = id_idx.resolve_uid_from_values(cref, em, ph, eh)
                    add_obs(eid, cap, uts, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", uid)
                for rid, cref, em, ph, eh, coh, uts in cur.execute(
                    "SELECT resource_id, customer_reference, email, phone, email_hash, audience_cohort, updated_at FROM customer_analytics_profiles"
                ).fetchall():
                    uid = id_idx.resolve_uid_from_values(cref, em, ph, eh)
                    has_pii = any(is_nonempty(x) for x in (cref, em, ph, eh))
                    add_obs(eid, cap, uts, "analytics_platform", rid, "ANALYTICS_PROFILE", "EXPOSED_PII" if has_pii else "ANONYMIZED", uid)
                for rid, cref, rname, rem, rph, mex, uts in cur.execute(
                    "SELECT resource_id, customer_reference, requester_name, requester_email, requester_phone, message_excerpt, updated_at FROM support_records"
                ).fetchall():
                    uid = id_idx.resolve_uid_from_values(cref, rem, rph)
                    has_pii = any(is_nonempty(x) for x in (rname, rem, rph))
                    add_obs(eid, cap, uts, "support_platform", rid, "SUPPORT_MESSAGE", "EXPOSED_PII" if has_pii else "REDACTED", uid)
                for rid, cref, cem, cname, en, lds, uts in cur.execute(
                    "SELECT resource_id, customer_reference, customer_email, connector_name, enabled, last_delivery_status, updated_at FROM connector_subscriptions"
                ).fetchall():
                    uid = id_idx.resolve_uid_from_values(cref, cem)
                    add_obs(eid, cap, uts, "integration_service", rid, "DATA_FLOW", "ACTIVE" if str(en) == "1" else "DISABLED", uid)
                for rid, cref, cem, akey, ra, uts in cur.execute(
                    "SELECT resource_id, customer_reference, customer_email, archive_key, restore_allowed, updated_at FROM backup_restore_entries"
                ).fetchall():
                    uid = id_idx.resolve_uid_from_values(cref, cem)
                    add_obs(eid, cap, uts, "backup_service", rid, "BACKUP_ARCHIVE", "ACTIVE" if str(ra) == "1" else "BLOCKED", uid)
                for rid, cref, oem, oph, okey, uts in cur.execute(
                    "SELECT resource_id, customer_reference, owner_email, owner_phone, object_key, updated_at FROM customer_exports"
                ).fetchall():
                    uid = id_idx.resolve_uid_from_values(cref, oem, oph)
                    add_obs(eid, cap, uts, "export_service", rid, "USER_EXPORT", "PRESENT", uid)
                for rid, sref, ec, ru, uts in cur.execute(
                    "SELECT resource_id, subject_reference, event_code, retention_until, updated_at FROM security_audit_records"
                ).fetchall():
                    uid = id_idx.resolve_uid_from_values(sref)
                    add_obs(eid, cap, uts, "security_service", rid, "SECURITY_AUDIT_LOG", "PRESENT", uid, meta={"retention_until": ru})
            elif "customer_profiles_primary" in tables:
                present_accounts = set()
                for t in tables:
                    for rid, uid_val, fname, em, ph, ast, uts in cur.execute(
                        f"SELECT resource_id, user_id, full_name, email, phone, account_status, updated_at FROM {t}"
                    ).fetchall():
                        present_accounts.add(rid)
                        uid = id_idx.resolve_uid_from_values(uid_val, em, ph)
                        add_obs(eid, cap, uts, "account_service", rid, "USER_PROFILE", "PRESENT", uid, location=t)
                full_scopes.append((eid, cap, "account_service", present_accounts))
            elif "search_documents_primary" in tables:
                for rid, dname, em, src_rid, idx_at in cur.execute(
                    "SELECT resource_id, display_name, email, source_resource_id, indexed_at FROM search_documents_primary"
                ).fetchall():
                    uid = id_idx.resolve_uid_from_values(em)
                    add_obs(eid, cap, idx_at, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", uid)
            else:
                present_accounts = set()
                has_acct_rows = False
                for t in tables:
                    for rid, osys, cname, rj, uts in cur.execute(
                        f"SELECT resource_id, origin_system, collection_name, record_json, updated_at FROM {t}"
                    ).fetchall():
                        rec = json.loads(rj)
                        if osys == "account_service" or cname == "customer_profiles":
                            present_accounts.add(rid)
                            has_acct_rows = True
                        classify_and_add_record(eid, cap, cap, osys, cname, rec, location=t)
                if has_acct_rows or "customer_data_" in p.name:
                    full_scopes.append((eid, cap, "account_service", present_accounts))
            conn.close()

        elif ext == ".json":
            data = json.loads(p.read_text(encoding="utf-8"))
            if "records" in data and isinstance(data["records"], list):
                col = data.get("collection", "")
                for rec in data["records"]:
                    if "record_type" in rec and "system" in rec:
                        map_generic_result(
                            eid, cap, rec.get("recorded_at", cap), rec["system"], rec["resource_id"],
                            rec["record_type"], rec["result"], rec.get("subject_reference")
                        )
                    elif col == "connector_configurations":
                        classify_and_add_record(eid, cap, rec.get("updated_at", cap), "integration_service", col, rec)
                    else:
                        sys_id = "analytics_platform" if col == "customer_analytics_reports" else ("export_service" if col == "customer_export_jobs" else "")
                        classify_and_add_record(eid, cap, data.get("captured_at", cap), sys_id, col, rec)
            elif "snapshots" in data:
                for snap in data["snapshots"]:
                    sc = snap["captured_at"]
                    ds_name = snap["data_store"]
                    col = snap["collection"]
                    present_accts = set()
                    for rec in snap["records"]:
                        if col == "operational_record_history":
                            map_generic_result(
                                eid, cap, sc, rec["system"], rec["resource_id"],
                                rec["record_type"], rec["result"], rec.get("lookup_value")
                            )
                        else:
                            if ds_name == "account_service":
                                present_accts.add(rec.get("resource_id"))
                            classify_and_add_record(eid, cap, sc, ds_name, col, rec)
                    if ds_name == "account_service" and sc == cap:
                        full_scopes.append((eid, cap, "account_service", present_accts))
            elif "service_exports" in data:
                se = data["service_exports"]
                for r in se.get("account_service", {}).get("profile_lookups", []):
                    rid = r["resource_id"]
                    ots = r.get("observed_at", cap)
                    if r.get("status_code") == 404 or r.get("profile") is None:
                        add_obs(eid, cap, ots, "account_service", rid, "USER_PROFILE", "ABSENT", None)
                    else:
                        prof = r["profile"]
                        uid = id_idx.resolve_uid_from_values(
                            prof.get("customer_reference"), prof.get("email"), prof.get("phone"), prof.get("email_hash")
                        )
                        add_obs(eid, cap, ots, "account_service", rid, "USER_PROFILE", "PRESENT", uid)
                for r in se.get("search_service", {}).get("index_queries", []):
                    rid = r["resource_id"]
                    ots = r.get("observed_at", cap)
                    docs = r.get("hits", {}).get("documents", [])
                    total = r.get("hits", {}).get("total", 0)
                    if total == 0 or not docs:
                        uid = id_idx.resolve_uid_from_values(r.get("query"))
                        add_obs(eid, cap, ots, "search_service", rid, "SEARCH_INDEX_ENTRY", "ABSENT", uid)
                    else:
                        doc = docs[0]
                        uid = id_idx.resolve_uid_from_values(
                            doc.get("customer_reference"), doc.get("email"), doc.get("phone"), doc.get("email_hash"), r.get("query")
                        )
                        add_obs(eid, cap, ots, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", uid)
                for r in se.get("analytics_platform", {}).get("profiles", []):
                    classify_and_add_record(eid, cap, r.get("observed_at", cap), "analytics_platform", "customer_analytics_reports", r)
                for r in se.get("support_platform", {}).get("tickets", []):
                    uid = id_idx.resolve_uid_from_values(
                        r.get("customer_reference"), r.get("requester_email"), r.get("requester_phone")
                    )
                    has_pii = any(is_nonempty(r.get(k)) for k in ("requester_email", "requester_name", "requester_phone"))
                    add_obs(eid, cap, r.get("observed_at", cap), "support_platform", r["resource_id"], "SUPPORT_MESSAGE", "EXPOSED_PII" if has_pii else "REDACTED", uid)
                for r in se.get("integration_service", {}).get("connectors", []):
                    classify_and_add_record(eid, cap, r.get("observed_at", cap), "integration_service", "connector_configurations", r)
                for r in se.get("backup_service", {}).get("restore_entries", []):
                    classify_and_add_record(eid, cap, r.get("observed_at", cap), "backup_service", "backup_catalog", r)
                for r in se.get("export_service", {}).get("exports", []):
                    classify_and_add_record(eid, cap, r.get("observed_at", cap), "export_service", "customer_export_jobs", r)
                for r in se.get("security_service", {}).get("audit_records", []):
                    classify_and_add_record(eid, cap, r.get("observed_at", cap), "security_service", "security_audit_events", r)

        elif ext == ".txt":
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line.startswith("- "):
                    parts = [x.strip() for x in line[2:].split("|")]
                    if len(parts) >= 6:
                        ts, sys_id, rid, rtype, res, subj = parts[:6]
                        map_generic_result(eid, cap, ts, sys_id, rid, rtype, res, subj)

        elif ext == ".log":
            raw_lines = [l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
            parsed_lines = []
            for l in raw_lines:
                ts = l.split(" ", 1)[0]
                if l.endswith("}") and "{" in l:
                    j = json.loads(l.split(" ", 1)[1])
                    j["_ts"] = ts
                    parsed_lines.append(j)
                elif 'message="' in l:
                    outer = parse_kv_line(l)
                    inner = parse_kv_line(outer.get("message", ""))
                    d = {**outer, **inner, "_ts": ts}
                    if "function" in outer and "service" not in d:
                        d["service"] = outer["function"]
                    if "requestId" in outer and "trace_id" not in d:
                        d["trace_id"] = outer["requestId"]
                    parsed_lines.append(d)
                elif " | " in l and l.split(" | ")[1].strip() in ("DEBUG", "INFO", "WARN", "ERROR"):
                    parts = [x.strip() for x in l.split("|")]
                    d = parse_kv_line(parts[5] if len(parts) > 5 else "")
                    d["_ts"] = ts
                    d["service"] = parts[2]
                    d["trace_id"] = parts[3]
                    d["event"] = parts[4]
                    parsed_lines.append(d)
                elif re.match(r"^\S+\s+\[[A-Z]+\]\s+\[[^\]]+\]", l):
                    m = re.match(r"^(\S+)\s+\[([A-Z]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+([a-z_]+):\s*(.*)$", l)
                    if m:
                        d = parse_kv_line(m.group(6))
                        d["_ts"] = m.group(1)
                        d["service"] = m.group(3)
                        d["trace_id"] = m.group(4)
                        d["event"] = m.group(5)
                        parsed_lines.append(d)
                else:
                    d = parse_kv_line(l)
                    d["_ts"] = ts
                    parsed_lines.append(d)

            trace_uid: Dict[str, str] = {}
            for d in parsed_lines:
                tid = d.get("trace_id")
                uid = id_idx.resolve_uid_from_values(
                    d.get("lookup_key"), d.get("match_key"), d.get("subject_key"),
                    d.get("subject_ref"), d.get("subject_reference"), d.get("owner_key"),
                    d.get("scan_key"), d.get("correlation_key"), d.get("customer_reference"),
                    d.get("email"), d.get("owner_email"), d.get("customer_email"),
                    d.get("requester_email"), d.get("requester_phone"), d.get("matched_value"),
                    d.get("phone"),
                )
                if tid and uid:
                    trace_uid[tid] = uid

            for d in parsed_lines:
                ev = d.get("event", "")
                ts = d.get("_ts", cap)
                tid = d.get("trace_id")
                uid = id_idx.resolve_uid_from_values(
                    d.get("correlation_key"), d.get("subject_reference"), d.get("subject_ref"),
                    d.get("customer_reference"), d.get("email"), d.get("owner_email"),
                    d.get("customer_email"), d.get("requester_email"), d.get("requester_phone"),
                    d.get("matched_value"), d.get("lookup_key"),
                ) or trace_uid.get(tid or "")
                rid = d.get("resource_id")
                if ev == "record_lookup" and rid:
                    map_generic_result(eid, cap, ts, d.get("system", ""), rid, d.get("record_type", ""), d.get("result", ""), d.get("subject_reference"))
                elif ev == "profile_lookup_completed" and rid:
                    st = "ABSENT" if (str(d.get("rows", "")) == "0" or str(d.get("http_status", "")) == "404") else "PRESENT"
                    add_obs(eid, cap, ts, "account_service", rid, "USER_PROFILE", st, uid)
                elif ev == "index_query_completed" and rid:
                    st = "ABSENT" if (d.get("result", "") == "miss" or str(d.get("total_hits", "")) == "0") else "PRESENT"
                    add_obs(eid, cap, ts, "search_service", rid, "SEARCH_INDEX_ENTRY", st, uid)
                elif ev == "analytics_profile_read" and rid:
                    di = str(d.get("direct_identifiers", ""))
                    has_pii = (di not in ("", "0")) or any(is_nonempty(d.get(k)) for k in ("email", "phone", "customer_reference", "email_hash"))
                    add_obs(eid, cap, ts, "analytics_platform", rid, "ANALYTICS_PROFILE", "EXPOSED_PII" if has_pii else "ANONYMIZED", uid)
                elif ev == "analytics_identity_scan" and rid:
                    add_obs(eid, cap, ts, "analytics_platform", rid, "ANALYTICS_PROFILE", "EXPOSED_PII", uid)
                elif ev == "analytics_profile_read_completed" and rid:
                    has_pii = any(is_nonempty(d.get(k)) for k in ("customer_reference", "email", "phone", "email_hash"))
                    add_obs(eid, cap, ts, "analytics_platform", rid, "ANALYTICS_PROFILE", "EXPOSED_PII" if has_pii else "ANONYMIZED", uid)
                elif ev == "contact_lookup_completed" and rid:
                    add_obs(eid, cap, ts, "analytics_platform", rid, "ANALYTICS_PROFILE", "PRESENT", uid, meta={"email_opt_in": d.get("email_opt_in")})
                elif ev == "message_pii_scan" and rid:
                    add_obs(eid, cap, ts, "support_platform", rid, "SUPPORT_MESSAGE", "EXPOSED_PII", uid)
                elif ev == "message_read" and rid:
                    mt = d.get("message_text", "")
                    has_pii = is_nonempty(mt) and mt != "[REDACTED]"
                    add_obs(eid, cap, ts, "support_platform", rid, "SUPPORT_MESSAGE", "EXPOSED_PII" if has_pii else "REDACTED", uid)
                elif ev == "support_ticket_read_completed" and rid:
                    has_pii = any(is_nonempty(d.get(k)) for k in ("requester_email", "requester_name", "requester_phone"))
                    add_obs(eid, cap, ts, "support_platform", rid, "SUPPORT_MESSAGE", "EXPOSED_PII" if has_pii else "REDACTED", uid)
                elif ev == "attachment_pii_scan" and rid:
                    add_obs(eid, cap, ts, "support_platform", rid, "SUPPORT_ATTACHMENT", "PRESENT", uid)
                elif ev == "contact_query_completed" and d.get("service") == "support_replica" and rid:
                    if str(d.get("rows", "")) != "0":
                        add_obs(eid, cap, ts, "support_platform", rid, "SUPPORT_ATTACHMENT", "PRESENT", uid)
                elif ev in ("connector_config_loaded", "connector_heartbeat", "connector_config_read_completed") and rid:
                    st = "ACTIVE" if str(d.get("enabled", "")).lower() == "true" else "DISABLED"
                    add_obs(eid, cap, ts, "integration_service", rid, "DATA_FLOW", st, uid)
                elif ev == "restore_candidate_evaluated" and rid:
                    el = str(d.get("eligible", "")).lower()
                    db = str(d.get("deletion_block", "")).lower()
                    add_obs(eid, cap, ts, "backup_service", rid, "BACKUP_ARCHIVE", "ACTIVE" if (el == "true" and db != "true") else "BLOCKED", uid)
                elif ev == "restore_authorization_completed" and rid:
                    st = "BLOCKED" if str(d.get("decision", "")).lower() == "deny" else "ACTIVE"
                    add_obs(eid, cap, ts, "backup_service", rid, "BACKUP_ARCHIVE", st, uid)
                elif ev == "restore_policy_read_completed" and rid:
                    st = "ACTIVE" if str(d.get("restore_allowed", "")).lower() == "true" else "BLOCKED"
                    add_obs(eid, cap, ts, "backup_service", rid, "BACKUP_ARCHIVE", st, uid)
                elif ev in ("export_download_check_completed", "export_metadata_read_completed") and rid:
                    st = "PRESENT" if str(d.get("available", "")).lower() == "true" else "ABSENT"
                    add_obs(eid, cap, ts, "export_service", rid, "USER_EXPORT", st, uid)
                elif ev == "audit_record_read_completed" and rid:
                    add_obs(eid, cap, ts, "security_service", rid, "SECURITY_AUDIT_LOG", "PRESENT", uid, meta={"retention_until": d.get("retention_until", "")})
                elif ev == "retained_order_loaded" and rid:
                    add_obs(eid, cap, ts, "legal_service", rid, "LEGAL_HOLD_RECORD", "PRESENT", uid)

        elif ext == ".pdf":
            import pymupdf  # type: ignore

            doc = pymupdf.open(p)
            txt = "\n".join(page.get_text() for page in doc)
            if "DELIVERY ADDRESS CORRECTION" in txt:
                m_rid = re.search(r"(support_\d+)", txt)
                m_em = re.search(r"([a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,})", txt, re.I)
                if m_rid and m_em:
                    uid = id_idx.resolve_uid_from_values(m_em.group(1))
                    add_obs(eid, cap, cap, "support_platform", m_rid.group(1), "SUPPORT_ATTACHMENT", "PRESENT", uid)
            elif "NORTHSTAR SHOP - CUSTOMER STATEMENT" in txt:
                refs = set(re.findall(r"NST-\d+-\d+-\d+", txt))
                for rid, (luid, lsys, _, det) in link_by_rid.items():
                    if lsys == "export_service" and ((rid in txt) or any(tok in det for tok in refs)):
                        add_obs(eid, cap, cap, "export_service", rid, "USER_EXPORT", "PRESENT", luid)
            elif "COMPLIANCE JOURNAL" in txt:
                m_rid = re.search(r"\b(audit_record_\d+)\b", txt)
                m_uid = re.search(r"\b(user_\d+)\b", txt)
                if m_rid and m_uid:
                    add_obs(eid, cap, cap, "security_service", m_rid.group(1), "SECURITY_AUDIT_LOG", "PRESENT", m_uid.group(1))

        elif ext == ".png":
            tokens = _extract_png_ocr(p, ocr_reader_box, tracker, use_cache=use_ocr_cache)
            norm_txt = _normalize_ocr_text(tokens)
            low_txt = norm_txt.lower()

            # Check LINK_RESOURCE_IDENTITY confirmations matching either extracted resource_id or filename/ref alias in OCR
            matched_links = []
            for rid, (luid, lsys, lts, det) in link_by_rid.items():
                if rid.lower() in low_txt:
                    matched_links.append((rid, luid, lsys, lts, det))
                elif rid == "object_19" and "delivery_confirmation_19" in low_txt:
                    matched_links.append((rid, luid, lsys, lts, det))
                elif rid == "tombstone_17" and "user_17" in low_txt and "customer reference" in low_txt:
                    matched_links.append((rid, luid, lsys, lts, det))

            if matched_links:
                # Primary catalog link defines authoritative identity & resource for screenshot artifacts
                for rid, luid, lsys, _, _ in matched_links:
                    if lsys == "account_service":
                        add_obs(eid, cap, cap, "account_service", rid, "USER_PROFILE", "PRESENT", luid)
                    elif lsys == "search_service":
                        add_obs(eid, cap, cap, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", luid)
                    elif lsys == "integration_service":
                        st = "ACTIVE" if "healthy" in low_txt or "continuous" in low_txt or "200 ok" in low_txt else "DISABLED"
                        add_obs(eid, cap, cap, "integration_service", rid, "DATA_FLOW", st, luid)
                    elif lsys == "analytics_platform":
                        add_obs(eid, cap, cap, "analytics_platform", rid, "ANALYTICS_PROFILE", "EXPOSED_PII", luid)
                    elif lsys == "export_service":
                        add_obs(eid, cap, cap, "export_service", rid, "USER_EXPORT", "PRESENT", luid)
                    elif lsys == "support_platform":
                        add_obs(eid, cap, cap, "support_platform", rid, "SUPPORT_MESSAGE", "EXPOSED_PII", luid)
                    elif lsys == "backup_service":
                        add_obs(eid, cap, cap, "backup_service", rid, "BACKUP_ARCHIVE", "ACTIVE", luid)
                    elif lsys == "security_service":
                        add_obs(eid, cap, cap, "security_service", rid, "SECURITY_AUDIT_LOG", "PRESENT", luid)
                    elif lsys == "object_storage":
                        add_obs(eid, cap, cap, "object_storage", rid, "SUPPORT_ATTACHMENT", "PRESENT", luid)
                    elif lsys == "marketing_platform":
                        add_obs(eid, cap, cap, "marketing_platform", rid, "MARKETING_PROFILE", "PRESENT", luid)
                    elif lsys == "identity_service":
                        has_pii = bool(id_idx.resolve_email_from_ocr_text(norm_txt))
                        add_obs(eid, cap, cap, "identity_service", rid, "ACCOUNT_TOMBSTONE", "EXPOSED_PII" if has_pii else "REDACTED", luid)
            else:
                # Generic OCR fallback if screenshot has no catalog alias row
                ocr_uid = id_idx.resolve_email_from_ocr_text(norm_txt)
                if not ocr_uid:
                    m_u = re.search(r"\b(user_\d+)\b", low_txt)
                    if m_u:
                        ocr_uid = id_idx.resolve_uid_from_values(m_u.group(1))
                for rid in re.findall(r"\b((?:account|search|analytics|support|data_flow|backup|export|audit_record|tombstone|marketing)_\d+)\b", low_txt):
                    if rid.startswith("account_"):
                        add_obs(eid, cap, cap, "account_service", rid, "USER_PROFILE", "PRESENT", ocr_uid)
                    elif rid.startswith("search_"):
                        add_obs(eid, cap, cap, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", ocr_uid)
                    elif rid.startswith("analytics_"):
                        add_obs(eid, cap, cap, "analytics_platform", rid, "ANALYTICS_PROFILE", "EXPOSED_PII", ocr_uid)
                    elif rid.startswith("marketing_"):
                        add_obs(eid, cap, cap, "marketing_platform", rid, "MARKETING_PROFILE", "PRESENT", ocr_uid)

    return obs, full_scopes, link_by_rid

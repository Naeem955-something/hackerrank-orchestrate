"""Identity resolution across current profiles, historical audit logs, hashes, phones, and OCR tokens."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Dict, Iterable, List, Optional


def is_nonempty(val) -> bool:
    """Return True when a field carries a concrete non-null/non-redacted value."""
    if val is None:
        return False
    s = str(val).strip()
    return s != "" and s.lower() not in ("null", "none", "[redacted]")


def norm_phone(val: Optional[str]) -> Optional[str]:
    """Normalize a phone string to digits, preserving >=8 digit suffix."""
    if not is_nonempty(val):
        return None
    digits = re.sub(r"\D+", "", str(val))
    return digits if len(digits) >= 8 else None


class IdentityIndex:
    """Maps current/historical emails, hashes, phones, and user IDs to canonical user_id."""

    def __init__(self, users: Dict[str, dict], audit_logs: List[dict]):
        self.users = users
        self.email_to_uid: Dict[str, str] = {}
        self.local_to_uids: Dict[str, set[str]] = defaultdict(set)
        self.hash_to_uid: Dict[str, str] = {}
        self.phone_to_uid: Dict[str, str] = {}
        self.uid_to_emails: Dict[str, set[str]] = defaultdict(set)

        for uid, u in users.items():
            em = u["email"].strip().lower()
            self._register_email(uid, em)
            if is_nonempty(u.get("email_hash")):
                self.hash_to_uid[u["email_hash"].strip().lower()] = uid
            ph = norm_phone(u.get("phone"))
            if ph:
                self.phone_to_uid[ph] = uid

        for log in audit_logs:
            uid = log["user_id"].strip()
            field = log["field_name"].strip()
            for col in ("old_value", "new_value"):
                val = (log.get(col) or "").strip()
                if not is_nonempty(val):
                    continue
                if field == "email" or "@" in val:
                    self._register_email(uid, val.lower())
                elif field == "phone":
                    ph = norm_phone(val)
                    if ph:
                        self.phone_to_uid[ph] = uid

    def _register_email(self, uid: str, email: str) -> None:
        self.email_to_uid[email] = uid
        self.uid_to_emails[uid].add(email)
        self.hash_to_uid[hashlib.sha256(email.encode()).hexdigest()] = uid
        if "@" in email:
            local = email.split("@", 1)[0]
            self.local_to_uids[local].add(uid)
            self.local_to_uids[re.sub(r"[^a-z0-9]", "", local)].add(uid)

    def resolve_uid_from_values(self, *vals: Optional[str]) -> Optional[str]:
        """Resolve canonical user_id using strict priority: explicit user_id -> email -> hash -> phone."""
        for v in vals:
            if not is_nonempty(v):
                continue
            s = str(v).strip()
            if s in self.users:
                return s
            low = s.lower()
            if low in self.email_to_uid:
                return self.email_to_uid[low]
            if low in self.hash_to_uid:
                return self.hash_to_uid[low]
            ph = norm_phone(s)
            if ph and ph in self.phone_to_uid:
                return self.phone_to_uid[ph]
        return None

    def resolve_email_from_ocr_text(self, text: str) -> Optional[str]:
        """Match noisy OCR email tokens cleanly when an unambiguous local-part@domain hint matches."""
        if not text:
            return None
        low = text.lower()
        # First check exact email containment
        for em, uid in self.email_to_uid.items():
            if em in low:
                return uid
        # Next inspect OCR @ tokens with missing dots/garbled domains (e.g. 'areed1433@9mail.com', 'kagyeman8947@fastmail com')
        for m in re.finditer(r"([a-z0-9][a-z0-9._\s-]{2,30})@", low):
            raw_local = m.group(1).strip()
            # Take last token before '@' in case preceding space captured a word
            cand = raw_local.split()[-1] if " " in raw_local else raw_local
            compact = re.sub(r"[^a-z0-9]", "", cand)
            for key in (cand, compact):
                uids = self.local_to_uids.get(key)
                if uids and len(uids) == 1:
                    return next(iter(uids))
            # Handle 'darwish omar@icloud com' -> two tokens before '@'
            two_toks = ".".join(raw_local.split()[-2:])
            compact_two = re.sub(r"[^a-z0-9]", "", two_toks)
            for key in (two_toks, compact_two):
                uids = self.local_to_uids.get(key)
                if uids and len(uids) == 1:
                    return next(iter(uids))
        return None

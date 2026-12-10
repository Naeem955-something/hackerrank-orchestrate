"""Multilingual deletion request intent classification and optional LLM tracking."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class UsageTracker:
    """Tracks model/LLM and local OCR pipeline resource usage and timings."""

    mode: str = "deterministic+local_ocr"
    llm_model: str = "none"
    llm_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    ocr_images_total: int = 0
    ocr_images_computed: int = 0
    ocr_images_cached: int = 0
    ocr_seconds: float = 0.0
    total_seconds: float = 0.0
    notes: list[str] = field(default_factory=list)


NON_DELETION_MARKERS = (
    "not asking for deletion",
    "not a request to erase",
    "do not close",
    "don't delete",
    "do not delete",
    "without removing",
    "leave the account",
    "keep the account",
    "leave my profile",
    "continue using",
    "from marketing lists only",
    "marketing lists only",
    "replace it with the new one and leave",
)

DELETION_MARKERS = (
    "delete",
    "deleting",
    "deletion",
    "erase",
    "erasure",
    "erased",
    "remove",
    "close",
    "closed",
    "gone",
    "eliminación",
    "eliminar",
    "exclusão",
    "excluir",
    "suppression",
    "supprimer",
    "effacer",
    "削除",
    "삭제",
    "de-identification",
)


def is_deletion_authorized(text: str) -> bool:
    """Return True if request_text authorizes account deletion rather than another support/privacy request."""
    low = (text or "").lower()
    if any(marker in low for marker in NON_DELETION_MARKERS):
        return False
    return any(marker in low for marker in DELETION_MARKERS)


def classify_intent_with_optional_llm(
    text: str,
    tracker: UsageTracker,
    use_llm: bool = False,
) -> bool:
    """Classify request intent deterministically, optionally delegating to Gemini/OpenAI if enabled."""
    if not use_llm:
        return is_deletion_authorized(text)

    gemini_key = os.environ.get("GEMINI_API_KEY")
    if gemini_key:
        try:
            import google.generativeai as genai  # type: ignore

            genai.configure(api_key=gemini_key)
            model = genai.GenerativeModel("gemini-2.5-flash")
            prompt = (
                "Reply with ONLY 'YES' or 'NO'. Does this message request or authorize "
                "permanent account deletion / erasure?\nMessage: " + text
            )
            resp = model.generate_content(prompt)
            tracker.mode = "llm+local_ocr"
            tracker.llm_model = "gemini-2.5-flash"
            tracker.llm_calls += 1
            meta = getattr(resp, "usage_metadata", None)
            if meta:
                tracker.prompt_tokens += int(getattr(meta, "prompt_token_count", 0) or 0)
                tracker.completion_tokens += int(getattr(meta, "candidates_token_count", 0) or 0)
            ans = (resp.text or "").strip().upper()
            if ans.startswith("YES"):
                return True
            if ans.startswith("NO"):
                return False
        except Exception as exc:  # pragma: no cover - graceful offline fallback
            tracker.notes.append(f"LLM fallback triggered: {exc}")

    return is_deletion_authorized(text)

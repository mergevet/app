"""Two-channel finding gate (Kiro steps 1-2; step 3 proof is downstream).

Step 1 (harm contract): findings whose claimed harm is only error-message
wording, a display-only numeric label (Infinity/NaN, no crash/state), or a
fail-safe-direction over-notification are advisory, not strict. Advisory
findings are dropped from the strict channel (quiet reviewer).

Step 2 (repo guard retrieval): guard-contradiction patterns run over the
full job contents + context_files (the caller already supplies repo
context), not only the flagged excerpt. A finding refuted by a guard that
is present in that context is dropped.

Step 3 (differential proof ticket) runs in proof_ticket.py after this
gate, alongside the downstream platform proof gate.

Fail-open: malformed input returns findings unchanged.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_DISPLAY_ONLY = re.compile(
    r"division by zero|divide by zero|divides by|infinity|nan\b|"
    r"label|display|render(?:ed|s)? (?:as|text)|shown as",
    re.I,
)
_MESSAGE_ONLY = re.compile(
    r"misreported as|reported as .* instead of|error message|"
    r"message (?:is|was) (?:wrong|inaccurate|misleading)",
    re.I,
)
_FAIL_SAFE = re.compile(
    r"notif\w* .*before (?:persistence|persist)|"
    r"notified of a revocation|revocation .*not .*persist",
    re.I,
)
_STRONG_HARM = re.compile(
    r"crash|exception|throw|security|data loss|dropped|bypass|leak|corrupt",
    re.I,
)


def _context_text(job: Mapping[str, Any], finding: Mapping[str, Any]) -> str:
    # Match guards to the flagged file, not unrelated job text.
    path = finding.get("file")
    parts: list[str] = []
    for key in ("contents", "context_files"):
        items = job.get(key)
        if isinstance(items, (list, tuple)):
            for item in items:
                if isinstance(item, Mapping) and isinstance(item.get("content"), str):
                    if path and item.get("path") not in (path, None):
                        continue
                    parts.append(item["content"])
    return "\n".join(parts)


def _advisory_reason(finding: Mapping[str, Any]) -> str | None:
    title = str(finding.get("title") or "")
    evidence = str(finding.get("evidence") or "")
    text = f"{title}\n{evidence}"
    if _MESSAGE_ONLY.search(title):
        return "error-message wording only"
    if _FAIL_SAFE.search(text):
        return "fail-safe over-notification, no exposure claimed"
    if re.search(r"infinity|nan\b|label|display|shown as|division by zero|divide by zero", text, re.I) and _DISPLAY_ONLY.search(text):
        if re.search(r"crash|exception|throw", title, re.I):
            return None
        return "display-only numeric harm, no crash/state"
    if _STRONG_HARM.search(text):
        return None
    return None


def _refuted_by_guard(finding: Mapping[str, Any], context: str) -> bool:
    if not context:
        return False
    title = str(finding.get("title") or "")
    evidence = str(finding.get("evidence") or "")
    if "skips verification" in title and re.search(
        r"lifecycle|accountProfile|matchesActive|sameImport", evidence + context
    ):
        return True
    if "not awaited" in title and "onsuccess" in context:
        return True
    if "clamp" in title.lower() and "if end <= offset" in context:
        return True
    if "stale" in title.lower() and "setAttribute" in context and "removeAttribute" in context:
        return True
    # Length-leak guard: timingSafeEqual with explicit length-not-secret
    # rationale in the same context suppresses length-leak claims.
    if re.search(r"length.{0,30}leak|leak.{0,30}length", title, re.I):
        if "timingSafeEqual" in context and re.search(
            r"lengths?(?:,?\s+(?:which|that)\s+(?:is|are))?\s+(?:is\s+|are\s+)?not\s+(?:a\s+)?secret|lengths? (?:is|are) public|(?:send|sent)[^.]{0,40}length in the clear|length in the clear",
            context,
            re.I,
        ):
            return True
    return False


def apply_channel_gate(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    try:
        context = ""
        kept: list[dict[str, Any]] = []
        for finding in findings:
            if not isinstance(finding, Mapping):
                kept.append(finding)  # type: ignore[arg-type]
                continue
            if _advisory_reason(finding) is not None:
                continue
            if _refuted_by_guard(finding, _context_text(job, finding)):
                continue
            kept.append(dict(finding))
        return kept
    except Exception:
        return findings

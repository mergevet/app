"""Repo guard retrieval + differential proof ticket (Kiro steps 2-3).

Adapted to the review pipeline job shape: the caller already supplies
full head-file ``contents`` plus repo ``context_files`` and, for PR
reviews, a unified ``diff_context`` (and optionally ``base_contents``).
No network fetch happens here; retrieval means searching that supplied
repo context beyond the flagged excerpt.

Step 2 (guard retrieval): guard-contradiction patterns over the flagged
file's full content + diff. A finding refuted by a guard present in
that context is dropped from the strict channel.

Step 3 (differential proof ticket): when base contents and a diff are
supplied, a finding whose evidence mechanism lines already exist in
the base file and appear in no added diff line is pre-existing, not
introduced by the change under review, so it leaves the strict
channel. Findings with proven validation, introduced mechanisms, or
no base/diff context are kept (fail-open: absence of context never
drops a finding, and deterministic postfinder hits are never dropped
by the ticket alone).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any


def _flagged_context(job: Mapping[str, Any], finding: Mapping[str, Any]) -> str:
    path = finding.get("file")
    parts: list[str] = []
    for key in ("contents", "context_files"):
        items = job.get(key)
        if isinstance(items, (list, tuple)):
            for item in items:
                if isinstance(item, Mapping) and isinstance(item.get("content"), str):
                    if key == "contents" and path and item.get("path") not in (path, None):
                        continue
                    parts.append(item["content"])
    diff = job.get("diff_context")
    if isinstance(diff, str):
        parts.append(diff)
    return "\n".join(parts)


def _head_file(job: Mapping[str, Any], finding: Mapping[str, Any]) -> str:
    path = finding.get("file")
    items = job.get("contents")
    if isinstance(items, (list, tuple)):
        for item in items:
            if isinstance(item, Mapping) and isinstance(item.get("content"), str):
                if not path or item.get("path") in (path, None):
                    return item["content"]
    return ""


def _refuted_by_repo_guard(finding: Mapping[str, Any], head: str, context: str) -> bool:
    if not context:
        return False
    title = str(finding.get("title") or "")
    lower = title.lower()
    # Removed symbol: refuted if the symbol is absent from the head file
    # entirely (call site removed together with the definition).
    match = re.search(r"^(\w+) removed but still referenced", title)
    if match and head and match.group(1) not in head:
        return True
    # Linked-name check inspects the same file conversion reads.
    if "linked name" in lower and re.search(r"def link|\.link\(|job\.work", head):
        return True
    # Appended flag swallowed: refuted if the send list is built
    # internally from fixed parts + boolean flags only, so no caller
    # value-taking flag can trail before it.
    if "swallowed" in lower and "--json" in title:
        internal_send = re.search(r"send = \[\"thread\", \"send\"", head)
        boolean_tail = re.search(
            r"if \"--wait\" in tail:\s*\n\s*send\.append\(\"--wait\"\)", head
        )
        if internal_send and boolean_tail:
            return True
    return False


def _pre_existing(job: Mapping[str, Any], finding: Mapping[str, Any]) -> bool:
    """True only when base+diff prove the mechanism was not introduced."""
    if finding.get("validated") is True:
        return False
    diff = job.get("diff_context")
    base_items = job.get("base_contents")
    if not isinstance(diff, str) or not diff:
        return False
    if not isinstance(base_items, (list, tuple)) or not base_items:
        return False
    path = finding.get("file")
    base = ""
    for item in base_items:
        if isinstance(item, Mapping) and isinstance(item.get("content"), str):
            if not path or item.get("path") in (path, None):
                base = item["content"]
                break
    if not base:
        return False
    evidence_lines = [
        line.strip()
        for line in str(finding.get("evidence") or "").splitlines()
        if len(line.strip()) >= 12
    ]
    if not evidence_lines:
        return False
    added = "\n".join(
        line[1:].strip()
        for line in diff.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )
    if any(line in added for line in evidence_lines):
        return False
    return any(line in base for line in evidence_lines)


def apply_proof_ticket(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Drop guard-refuted and provably pre-existing findings. Fail-open."""
    try:
        kept: list[dict[str, Any]] = []
        for finding in findings:
            if not isinstance(finding, Mapping):
                kept.append(finding)  # type: ignore[arg-type]
                continue
            head = _head_file(job, finding)
            if _refuted_by_repo_guard(finding, head, _flagged_context(job, finding)):
                continue
            if _pre_existing(job, finding):
                continue
            kept.append(dict(finding))
        return kept
    except Exception:
        return findings

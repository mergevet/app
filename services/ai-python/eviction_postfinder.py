"""Deterministic eviction/archive-ack post-finder for Go sources.

Mechanism: age-based prune or capacity eviction selects terminal records
for deletion while a durable archive/recorder acknowledgment may not have
been recorded yet. Deleting an unarchived public result first loses the
durable record and makes archive recovery after a restart impossible.

Guard-aware, narrow by construction. A finding requires ALL of:

* archive/recorder/acknowledgment vocabulary in the file (a durable
  archive owner exists whose ack matters);
* a public/shared-record signal (``isPublic...Record`` predicate or a
  ``publicOnly`` eviction mode);
* a prune/evict/expire/cleanup function whose selection condition picks
  terminal/evictable/expired records and whose body removes records;
* no archive-ack guard (``archiveProtected``, ``...Acked``, ``archived``,
  recorder-ack check) on that selection condition.

When every selection in a function is guarded, model claims about
eviction of unarchived records inside that function are dropped.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from auth_postfinder import (
    _content_items,
    _finding_line,
    _go_functions,
    _is_go_path,
    _scan_go,
    _split_go_lines,
)

_ARCHIVE_VOCAB_RE = re.compile(r"(?i)\b\w*(?:archive|recorder|acknowledg\w*|acked)\w*\b")
_PUBLIC_RECORD_RE = re.compile(
    r"(?i)\b(?:isPublic\w*Record|publicOnly|public\w*Record|shared\w*Record)\b"
)
_EVICT_FUNC_RE = re.compile(r"(?i)(?:prune|evict|expire|cleanup|reap)")
_SELECTION_RE = re.compile(
    r"(?i)^\s*if\b.*\b\w*(?:evictable|terminal|expired)\w*\b"
)
_REMOVE_RE = re.compile(r"(?i)\b(?:remove\w*|delete)\s*\(")
_ACK_GUARD_RE = re.compile(
    r"(?i)\b\w*(?:archive\w*(?:protect|ack)|acked|archived|ack\w*|recorder\w*ack)\w*\s*\("
)
_CLAIM_RE = re.compile(
    r"(?i)(?:evict|prune).*(?:archive|ack|public|result|record|unarchived)"
    r"|unarchived|archive.*acknowledg"
)

_TITLE = (
    "Eviction of unarchived public terminal records: prune/evict deletes "
    "public results before archive acknowledgment is recorded, losing "
    "durable records"
)
_EVIDENCE_LIMIT = 200


def analyze_items(
    items: Iterable[tuple[str, str]],
) -> tuple[list[dict[str, Any]], dict[str, list[tuple[int, int]]]]:
    """Return deterministic eviction findings and fully-guarded ranges."""
    findings: list[dict[str, Any]] = []
    guarded: dict[str, list[tuple[int, int]]] = {}
    for path, content in items:
        if not isinstance(path, str) or not isinstance(content, str) or not content:
            continue
        if not _is_go_path(path):
            continue
        if not _ARCHIVE_VOCAB_RE.search(content):
            continue
        if not _PUBLIC_RECORD_RE.search(content):
            continue
        lines = _split_go_lines(content)
        code_lines, _plain, brace_deltas, brace_opens, _started = _scan_go(lines)
        for name, start, end in _go_functions(lines, brace_deltas, brace_opens):
            if not _EVICT_FUNC_RE.search(name):
                continue
            body_code = "\n".join(code_lines[start - 1 : end])
            if not _REMOVE_RE.search(body_code):
                continue
            selections: list[int] = []
            unguarded: list[int] = []
            for line_no in range(start, end + 1):
                code = code_lines[line_no - 1]
                if not _SELECTION_RE.search(code):
                    continue
                selections.append(line_no)
                window = "\n".join(
                    code_lines[max(start, line_no - 2) - 1 : min(end, line_no + 2)]
                )
                if not _ACK_GUARD_RE.search(window):
                    unguarded.append(line_no)
            if not selections:
                continue
            if not unguarded:
                guarded.setdefault(path, []).append((start, end))
                continue
            line_no = unguarded[0]
            findings.append(
                {
                    "severity": "high",
                    "file": path,
                    "line": line_no,
                    "title": _TITLE,
                    "evidence": lines[line_no - 1].strip()[:_EVIDENCE_LIMIT],
                    "validated": False,
                }
            )
    return findings, guarded


def merge_eviction_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Merge deterministic findings; drop guarded eviction/archive claims."""
    items = _content_items(job)
    if not items:
        return findings
    deterministic, guarded = analyze_items(items)
    if not deterministic and not guarded:
        return findings
    if not isinstance(findings, list):
        return findings
    kept: list[dict[str, Any]] = []
    for finding in findings:
        if isinstance(finding, Mapping) and guarded:
            path = finding.get("file")
            line = _finding_line(finding)
            title = finding.get("title")
            if (
                isinstance(path, str)
                and line is not None
                and isinstance(title, str)
                and _CLAIM_RE.search(title)
                and any(s <= line <= e for s, e in guarded.get(path, []))
            ):
                continue
        kept.append(finding)
    merged = list(kept)
    for candidate in deterministic:
        duplicate = False
        for existing in merged:
            if not isinstance(existing, Mapping):
                continue
            if existing.get("file") != candidate["file"]:
                continue
            line = _finding_line(existing)
            title = existing.get("title")
            if (
                line is not None
                and abs(line - candidate["line"]) <= 3
                and isinstance(title, str)
                and _CLAIM_RE.search(title)
            ):
                duplicate = True
                break
        if not duplicate:
            merged.append(candidate)
    return merged

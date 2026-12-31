"""Deterministic guard for length-leak claims on constant-time compares.

Mechanism: ``timingSafeEqual`` requires equal-length buffers, so a length
pre-check with an early ``return false`` is mandatory plumbing, not a
content leak -- provided the length itself is not secret. When the code
documents that explicitly (lengths are public / sent in the clear / not
secret) and the content comparison is constant-time, a model claim that
the length pre-check "leaks secret length" is a false positive.

Guard-only: this module never emits findings. It suppresses a model claim
only when ALL of the following hold in the same JS/TS function:

* an exact length inequality pre-check (``a.length !== b.length``;
  a ``>``/``<`` prefix/truncation check does NOT qualify) followed by
  ``return false``;
* a ``timingSafeEqual(...)`` content comparison after the pre-check;
* an explicit rationale in the doc comment / nearby comments stating the
  length is not secret (public, sent in the clear, known to callers);
* no plain ``==``/``===`` content comparison of secret-like values in the
  function (that would be a real timing leak the guard must not hide).

The suppressed claim must also be a length-leak/timing claim located
inside the guarded function. Any other finding in the function is kept.
Without the explicit non-secret-length rationale nothing is suppressed:
where secret length is itself secret, the claim stands.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from auth_postfinder import _combined_text, _content_items, _finding_line

_JS_PATH_RE = re.compile(r"\.(?:ts|tsx|js|jsx|mjs|cjs)$")
_FUNC_RE = re.compile(
    r"(?:function\s+(\w+)\s*\([^)]*\)|(?:const|let|var)\s+(\w+)\s*=\s*"
    r"(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>)\s*(?::[^{]+)?\{"
)
_LENGTH_CHECK_RE = re.compile(
    r"if\s*\(\s*[\w.$]+\.(?:length|byteLength)\s*!==?\s*[\w.$]+\.(?:length|byteLength)\s*\)"
)
_RETURN_FALSE_RE = re.compile(r"\breturn\s+false\b")
_TIMING_SAFE_RE = re.compile(r"\btimingSafeEqual\s*\(")
_RATIONALE_RE = re.compile(
    r"(?is)lengths?\b[^.]{0,120}?\b(?:not\s+secret|non-?secret|public|"
    r"in\s+the\s+clear|known\s+to\s+(?:the\s+)?caller)"
    r"|\b(?:not\s+secret|non-?secret|public)\b[^.]{0,80}?\blengths?\b"
    r"|send(?:s|ing)?\s+the\s+length\s+in\s+the\s+clear"
    # "lengths, which are not secret" / "length is not a secret" variants.
    r"|lengths?\s*,\s*(?:which|that)\s+(?:is|are)\s+not\s+(?:a\s+)?secret"
    r"|lengths?\s+(?:is|are)\s+not\s+(?:a\s+)?secret"
    r"|length\s+in\s+the\s+clear"
)
_PLAIN_SECRET_COMPARE_RE = re.compile(
    r"(?i)\b(?:provided|expected|secret|token|password|signature|api_?key|key)"
    r"\w*\s*===?(?!=)|\b\w*(?:secret|token|password|signature)\w*\s*===?(?!=)"
)
_CLAIM_RE = re.compile(
    r"(?i)(?:length[^.]{0,60}?\b(?:leak|timing|early|mismatch|side[- ]channel)"
    r"|early\s+return[^.]{0,60}?\blength"
    r"|\bleaks?\b[^.]{0,40}?\blength"
    r"|timing[^.]{0,60}?\blength)"
)


def _function_spans(content: str) -> list[tuple[str, int, int]]:
    """Return (name, start_line, end_line) for JS/TS functions (1-based)."""
    spans: list[tuple[str, int, int]] = []
    for match in _FUNC_RE.finditer(content):
        name = match.group(1) or match.group(2) or ""
        depth = 0
        i = match.end() - 1  # at opening brace
        end = len(content)
        while i < len(content):
            ch = content[i]
            if ch in "\"'`":
                quote = ch
                i += 1
                while i < len(content) and content[i] != quote:
                    i += 2 if content[i] == "\\" else 1
            elif content.startswith("//", i):
                nl = content.find("\n", i)
                i = len(content) if nl == -1 else nl
                continue
            elif content.startswith("/*", i):
                close = content.find("*/", i + 2)
                i = len(content) if close == -1 else close + 2
                continue
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
            i += 1
        start_line = content.count("\n", 0, match.start()) + 1
        end_line = content.count("\n", 0, end) + 1
        spans.append((name, start_line, end_line))
    return spans


def analyze_items(
    items: Iterable[tuple[str, str]],
) -> dict[str, list[tuple[int, int]]]:
    """Return fully-guarded constant-time-compare function ranges per path."""
    guarded: dict[str, list[tuple[int, int]]] = {}
    for path, content in items:
        if not isinstance(path, str) or not isinstance(content, str) or not content:
            continue
        if not _JS_PATH_RE.search(path):
            continue
        if not _TIMING_SAFE_RE.search(content):
            continue
        lines = content.splitlines()
        for _name, start, end in _function_spans(content):
            body = "\n".join(lines[start - 1 : end])
            check = _LENGTH_CHECK_RE.search(body)
            if not check:
                continue
            after_check = body[check.end() :]
            ret = _RETURN_FALSE_RE.search(after_check[:200])
            if not ret:
                continue
            if not _TIMING_SAFE_RE.search(after_check):
                continue
            if _PLAIN_SECRET_COMPARE_RE.search(body):
                continue
            # Rationale may sit in the doc comment above the function or
            # in comments inside it; look at a window ending at the check.
            check_line = start + body.count("\n", 0, check.start())
            window = "\n".join(lines[max(0, start - 21) : check_line])
            if not _RATIONALE_RE.search(window):
                continue
            guarded.setdefault(path, []).append((start, end))
    return guarded


def merge_length_leak_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Drop length-leak claims covered by a documented non-secret length.

    Primary scope is the guarded compare function itself. A claim in a
    sibling function of the same file (for example a fingerprint helper
    returning ``len:<n>``) is also suppressed when the file documents
    that lengths are not secret, a fully-guarded constant-time compare
    exists in the file, the claim is purely about length, and the
    claim's own function contains no plain secret comparison. A plain
    ``===`` secret compare in the claim's function keeps the claim.
    """
    items = _content_items(job)
    if not items or not isinstance(findings, list):
        return findings
    guarded = analyze_items(items)
    if not guarded:
        return findings
    by_path = dict(items)
    kept: list[dict[str, Any]] = []
    for finding in findings:
        if isinstance(finding, Mapping):
            path = finding.get("file")
            line = _finding_line(finding)
            if (
                isinstance(path, str)
                and line is not None
                and path in guarded
                and _CLAIM_RE.search(_combined_text(finding))
            ):
                if any(s <= line <= e for s, e in guarded[path]):
                    continue
                content = by_path.get(path, "")
                if content and _RATIONALE_RE.search(content):
                    lines = content.splitlines()
                    own_plain = False
                    for _name, start, end in _function_spans(content):
                        if start <= line <= end:
                            body = "\n".join(lines[start - 1 : end])
                            own_plain = bool(_PLAIN_SECRET_COMPARE_RE.search(body))
                            break
                    if not own_plain:
                        continue
        kept.append(finding)
    return kept

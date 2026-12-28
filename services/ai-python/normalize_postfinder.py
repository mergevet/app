"""Deterministic canonicalization-before-lookup postfinder.

Normalizing a digest/algorithm/encoding name (``sha-256`` -> ``sha256``,
``utf-8`` -> ``utf8``) on a value that is then used as a cache/map key
misses every entry stored under the un-normalized form. The model
missed this class on webrecorder/archiveweb.page#404 twice (28 Dec
2026) even with a checklist item and a bank hint, so the shape is
checked deterministically: a canonicalization assignment to a variable
followed within 40 lines by a subscript/get/has lookup of the same
variable. Suppressed when the same variable is also stored into a
subscript earlier in the file (storage and lookup then share the
canonical form).
"""

from __future__ import annotations

import re
from typing import Any, Mapping

# Canonicalization assignments: X = X.replace("sha-256", "sha256"),
# X = "sha" + X.slice("sha-".length) guarded by startsWith("sha-"),
# X = X.replace("utf-8", "utf8"), and the same with single quotes.
_ALGO = r"(?:sha|md5|sha1|sha224|sha256|sha384|sha512|utf)"
_REPLACE_RE = re.compile(
    r"(?P<var>[\w.$]+)\s*=\s*(?P=var)\s*\.\s*replace(?:All)?\s*\(\s*"
    r"[\"'](?P<raw>" + _ALGO + r"[-_][\w-]+)[\"']\s*,\s*[\"'](?P<canon>[\w-]+)[\"']"
)
_SLICE_RE = re.compile(
    r"(?P<var>[\w.$]+)\s*=\s*[\"'](?P<prefix>[a-z]+)[\"']\s*\+\s*(?P=var)\s*\.\s*"
    r"(?:slice|substring|substr)\s*\(\s*[\"'](?P<raw>[a-z]+[-_])[\"']"
)
_TITLE = (
    "Digest/algorithm name is canonicalized ({raw} to {canon}) before a "
    "cache/map lookup, so entries stored under the un-normalized form "
    "never match"
)


def _lookup_re(var: str) -> re.Pattern[str]:
    v = re.escape(var)
    return re.compile(
        r"\[\s*" + v + r"\s*\]|\.\s*(?:get|has)\s*\(\s*" + v + r"\s*\)"
    )


def _store_re(var: str) -> re.Pattern[str]:
    v = re.escape(var)
    return re.compile(r"\[\s*" + v + r"\s*\]\s*=(?!=)|\.\s*set\s*\(\s*" + v + r"\s*,")


def analyze_file(path: str, content: str) -> list[dict[str, Any]]:
    lines = content.splitlines()
    findings: list[dict[str, Any]] = []
    # Windowed excerpts join disjoint ranges with omission markers;
    # finding lines must be true file lines, not excerpt indices.
    true_lines: list[int] = []
    next_true = 1
    for raw_line in lines:
        marker = re.match(
            r"/\* \[TRUNCATED: lines (\d+)-(\d+) omitted from review context\] \*/",
            raw_line.strip(),
        )
        if marker:
            true_lines.append(next_true)
            next_true = int(marker.group(2)) + 1
        else:
            true_lines.append(next_true)
            next_true += 1
    for idx, line in enumerate(lines):
        match = _REPLACE_RE.search(line) or _SLICE_RE.search(line)
        if not match:
            continue
        var = match.group("var")
        raw = match.group("raw")
        canon = match.groupdict().get("canon") or match.group("prefix")
        if raw.replace("-", "").replace("_", "") != canon.replace("-", "").replace("_", "") and _REPLACE_RE.search(line):
            # Not a pure separator canonicalization (e.g. sha-256 ->
            # sha512 is an algorithm change, a different defect class).
            continue
        window = "\n".join(lines[idx + 1 : idx + 41])
        if not _lookup_re(var).search(window):
            continue
        before = "\n".join(lines[:idx])
        if _store_re(var).search(before):
            continue
        findings.append(
            {
                "severity": "medium",
                "file": path,
                "line": true_lines[idx],
                "title": _TITLE.format(raw=raw, canon=canon),
                "evidence": line.strip(),
                "validated": False,
            }
        )
    return findings


def merge_normalize_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not isinstance(findings, list):
        return findings
    merged = list(findings)
    seen = {
        (f.get("file"), f.get("line"))
        for f in merged
        if isinstance(f, Mapping)
    }
    for item in job.get("contents") or []:
        if not (
            isinstance(item, Mapping)
            and isinstance(item.get("path"), str)
            and isinstance(item.get("content"), str)
        ):
            continue
        for candidate in analyze_file(item["path"], item["content"]):
            if (candidate["file"], candidate["line"]) in seen:
                continue
            seen.add((candidate["file"], candidate["line"]))
            merged.append(candidate)
    return merged

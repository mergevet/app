"""Deterministic postfinders for document-extraction script defects.

Two mechanically decidable classes:

* provenance mismatch: the script records a git commit (for example
  ``git rev-parse HEAD``) in the provenance URL but reads the documents
  from the working tree (``read_text``/``readFile``/``open``), so
  uncommitted edits produce a provenance URL/content mismatch; reading
  committed blobs (``git show commit:path``, contents API ``?ref=``) or
  not recording a commit stays quiet;
* CommonMark fence parsing: extraction matches only literal three
  backticks (``/^```/``, ``split("```")``) instead of an opening fence
  of three or more backticks or tildes with a closing delimiter of at
  least the same length, so four-backtick fences close early on an inner
  triple-backtick line and tilde fences are ignored; length-aware or
  tilde-aware parsing and real Markdown parsers stay quiet.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

_SOURCE_PATH = re.compile(r"\.(?:[cm]?[jt]sx?|py)$", re.IGNORECASE)
_CHUNK_ALIAS = re.compile(r"(?:-dup\d+)?#chunk\d+-seg\d+-L\d+-\d+$")
_COMMIT_RECORD = re.compile(
    r"rev-parse"
    r"|git\s+log[^\n]*(?:-1|%H|--format)"
    r"|['\"]git['\"]\s*,\s*['\"]log['\"][^\n]*(?:-1|%H|--format)"
    r"|git\s+show\s+(?:-s|--no-patch)"
    r"|commits?/(?:HEAD|[0-9a-f]{7,40})",
    re.IGNORECASE,
)
_COMMIT_TEMPLATE = re.compile(
    r"\$\{[^{}\n]*\b(?:commit|commit_?sha|commit_?id|sha|sha1|rev|revision|head_?sha|head|git_?rev|tag)\b[^{}\n]*\}"
    r"|\{[^{}\n]*\b(?:commit|commit_?sha|commit_?id|sha|sha1|rev|revision|head_?sha|head|git_?rev|tag)\b[^{}\n]*\}"
    r"|%\([^)\n]*\b(?:commit|sha|rev|revision)\b[^)\n]*\)[sd]",
    re.IGNORECASE,
)
_PROVENANCE_CONTEXT = re.compile(
    r"\b(?:source_?url|sourceUrl|provenance|raw\.githubusercontent|github\.com/|blob/|"
    r"url|ref=|content|text|body|doc(?:ument)?s?)\b",
    re.IGNORECASE,
)
_READ_API = re.compile(
    r"\b(?:fs\.)?(?:promises\.)?readFile(?:Sync)?\s*\("
    r"|\.read_text\s*\(|\.read_bytes\s*\("
    r"|\b(?:os|ioutil)\.ReadFile\s*\("
)
_OPEN_CALL = re.compile(r"\bopen\s*\(")
_MD_CONTEXT = re.compile(r"\.mdx?\b|['\"]docs?/|\bmarkdown\b|\bdocs\b", re.IGNORECASE)
_COMMITTED_READ = re.compile(
    r"git\s+(?:cat-file|archive|ls-tree)\b"
    r"|git\s+show\b(?![^\n]*\s(?:-s|--no-patch)\b)"
    r"|\bgit['\"]\s*,\s*['\"](?:cat-file|archive|ls-tree)['\"]"
    r"|\bgit['\"]\s*,\s*['\"]show['\"](?![^\n]*['\"](?:-s|--no-patch)['\"])"
    r"|\b(?:cat-file|ls-tree)\b"
    r"|\?ref=|\bref\s*[:=]\s*(?:commit|sha|rev)\b|\"ref\"\s*:"
    r"|contents\.get\s*\([^)]*ref",
    re.IGNORECASE,
)
_FENCE_CALL = re.compile(
    r"\.?split\s*\(\s*(?:r?['\"]`{3}|/\^?`{3})"
    r"|\.?\b(?:match|matchAll|exec|replace|replaceAll)\s*\(\s*(?:r?['\"]`{3}|/\^?`{3})"
    r"|\bre\.(?:findall|finditer|search|match|compile|split)\s*\(\s*"
    r"(?:r?['\"][^'\"\n]*`{3}|/\^?`{3})"
)
_REGEX_LITERAL_FENCE = re.compile(r"/\^?`{3}")
_LENGTH_AWARE_FENCE = re.compile(
    r"~~~|~\{3|\{3,\}|fence(?:Char|Length|Delimiter|Marker|Run)"
    r"|delimiter\.length|marker\.length|run\.length|openLen|isClosingFence",
    re.IGNORECASE,
)
_PARSER_LIBRARY = re.compile(
    r"markdown_it|markdown-it|remark-parse|remarkParse|\bmarked\b|markdown2|mistune|commonmark",
    re.IGNORECASE,
)
_PARSER_IMPORT = re.compile(
    r"^\s*(?:import\b|from\s+\S+\s+import\b|(?:const|let|var)\s+\w+\s*=\s*require\s*\()",
    re.IGNORECASE,
)
_PROVENANCE_TITLE = (
    "Provenance records a git commit but documents are read from the working "
    "tree, so uncommitted edits mismatch the recorded provenance URL and content"
)
_FENCE_TITLE = (
    "Fenced code extraction matches only exactly three backticks, so longer "
    "fences close early on an inner backtick line and tilde fences are ignored "
    "(CommonMark fence rules)"
)
_PROVENANCE_SIBLING = re.compile(
    r"provenance|worktree|working tree|committed content|uncommitted|working copy",
    re.IGNORECASE,
)
_FENCE_SIBLING = re.compile(r"\bfence\w*\b|backtick|tilde|commonmark|```", re.IGNORECASE)

# Self-exclusion: this detector's own source defines the fence patterns it
# searches for, so reviewing it (whole or chunked) must not flag its own
# pattern definitions as a fence-extraction bug. Narrow by provenance:
# only this module's filename plus its detector markers in the content.
_OWN_DETECTOR_SUFFIX = "services/ai-python/extractor_postfinder.py"
_OWN_DETECTOR_MARKERS = ("_FENCE_CALL", "merge_extractor_findings", "_FENCE_TITLE")
_OWN_PATTERN_LINE = re.compile(
    r"^\s*_(?:FENCE_CALL|REGEX_LITERAL_FENCE|FENCE_TITLE|FENCE_SIBLING)\b"
)


def _is_own_detector_source(path: str, content: str) -> bool:
    clean = _CHUNK_ALIAS.sub("", path).replace("\\", "/")
    if not (clean == _OWN_DETECTOR_SUFFIX or clean.endswith("/" + _OWN_DETECTOR_SUFFIX)):
        return False
    return all(marker in content for marker in _OWN_DETECTOR_MARKERS)


def _anchors_own_pattern_definition(
    finding: Mapping[str, Any], content: str
) -> bool:
    """True only when the finding anchors on a detector pattern definition
    line, so findings about defects in the detector itself are preserved."""
    line = finding.get("line")
    lines = content.split("\n")
    if isinstance(line, int) and 1 <= line <= len(lines):
        # Chunked contents may offset lines; also accept evidence match.
        if _OWN_PATTERN_LINE.search(lines[line - 1]):
            return True
    evidence = str(finding.get("evidence") or "")
    return bool(evidence and _OWN_PATTERN_LINE.search(evidence))


def _strip(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


_REGEX_PREFIX_PUNCT = set("=(:[,!&|?{};+-*%^~<>")
_REGEX_PREFIX_WORDS = {
    "return",
    "case",
    "typeof",
    "instanceof",
    "delete",
    "void",
    "in",
    "of",
    "yield",
    "await",
}


def _regex_literal_start(content: str, idx: int) -> bool:
    prev_idx = idx - 1
    while prev_idx >= 0 and content[prev_idx] in " \t\r\n":
        prev_idx -= 1
    if prev_idx < 0:
        return True
    prev = content[prev_idx]
    if prev in _REGEX_PREFIX_PUNCT:
        return True
    if prev.isalnum() or prev in "_$":
        start = prev_idx
        while start > 0 and (content[start - 1].isalnum() or content[start - 1] in "_$"):
            start -= 1
        return content[start : prev_idx + 1] in _REGEX_PREFIX_WORDS
    return False


def _scan_code(content: str, mask_strings: bool) -> str:
    out = list(content)
    length = len(content)
    idx = 0
    quote = ""
    while idx < length:
        ch = content[idx]
        if quote:
            if ch == "\\":
                if mask_strings:
                    out[idx] = " "
                    if idx + 1 < length and content[idx + 1] != "\n":
                        out[idx + 1] = " "
                idx += 2
                continue
            if ch == quote:
                quote = ""
                idx += 1
                continue
            if mask_strings and ch != "\n":
                out[idx] = " "
            idx += 1
            continue
        if ch == "#":
            while idx < length and content[idx] != "\n":
                out[idx] = " "
                idx += 1
            continue
        if content.startswith("//", idx):
            while idx < length and content[idx] != "\n":
                out[idx] = " "
                idx += 1
            continue
        if content.startswith("/*", idx):
            out[idx] = out[idx + 1] = " "
            idx += 2
            while idx < length:
                if content.startswith("*/", idx):
                    out[idx] = out[idx + 1] = " "
                    idx += 2
                    break
                if content[idx] != "\n":
                    out[idx] = " "
                idx += 1
            continue
        if ch == "/" and _regex_literal_start(content, idx):
            idx += 1
            in_class = False
            while idx < length:
                current = content[idx]
                if current == "\\":
                    idx += 2
                    continue
                if current == "[":
                    in_class = True
                elif current == "]":
                    in_class = False
                elif current == "/" and not in_class:
                    idx += 1
                    break
                elif current == "\n":
                    break
                idx += 1
            continue
        if ch in "\"'`":
            if content.startswith(ch * 3, idx):
                triple = ch * 3
                if mask_strings:
                    for offset in range(3):
                        out[idx + offset] = " "
                idx += 3
                while idx < length:
                    if content.startswith(triple, idx):
                        if mask_strings:
                            for offset in range(3):
                                out[idx + offset] = " "
                        idx += 3
                        break
                    if content[idx] == "\\":
                        if mask_strings:
                            out[idx] = " " if content[idx] != "\n" else "\n"
                            if idx + 1 < length and content[idx + 1] != "\n":
                                out[idx + 1] = " "
                        idx += 2
                        continue
                    if mask_strings and content[idx] != "\n":
                        out[idx] = " "
                    idx += 1
                continue
            quote = ch
            idx += 1
            continue
        idx += 1
    return "".join(out)


def _fence_extract_line(content: str) -> int | None:
    calls = _scan_code(content, mask_strings=False)
    masked = _scan_code(content, mask_strings=True)
    for match in _FENCE_CALL.finditer(calls):
        if calls[match.start()] != masked[match.start()]:
            continue
        if re.match(r"['\"]?\s*\)\s*\.\s*length\b", content[match.end():]):
            continue
        return content.count("\n", 0, match.start()) + 1
    match = _REGEX_LITERAL_FENCE.search(masked)
    if match:
        return content.count("\n", 0, match.start()) + 1
    return None


def _imported_symbols(line: str) -> set[str]:
    symbols: set[str] = set()
    brace = re.search(r"\{([^}]*)\}", line)
    if brace:
        for part in brace.group(1).split(","):
            pieces = part.strip().split()
            if pieces:
                symbols.add(
                    pieces[-1]
                    if len(pieces) >= 3 and pieces[-2] == "as"
                    else pieces[0]
                )
    assign = re.search(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require", line)
    if assign:
        symbols.add(assign.group(1))
    py_from = re.search(r"\bfrom\s+[^\n]+\bimport\s+(.+)$", line)
    if py_from:
        for part in py_from.group(1).split(","):
            pieces = part.strip().split()
            if pieces:
                symbols.add(
                    pieces[-1]
                    if len(pieces) >= 3 and pieces[-2] == "as"
                    else pieces[0]
                )
    default_import = re.match(r"\s*import\s+([A-Za-z_$][\w$]*)\b", line)
    if default_import and default_import.group(1) not in {"from", "as"}:
        symbols.add(default_import.group(1))
    py_import = re.match(r"\s*import\s+([A-Za-z_][\w.]*)", line)
    if py_import:
        symbols.add(py_import.group(1))
        alias = re.search(r"\bas\s+([A-Za-z_]\w*)", line)
        if alias:
            symbols.add(alias.group(1))
    return {s for s in symbols if s and s not in {"type", "as", "from", "import"}}


def _uses_length_aware_parser(content: str) -> bool:
    code = _scan_code(content, mask_strings=True)
    original_lines = content.split("\n")
    imported: set[str] = set()
    remaining_lines: list[str] = []
    for index, line in enumerate(code.split("\n")):
        original = original_lines[index] if index < len(original_lines) else line
        if _PARSER_IMPORT.match(line):
            if _PARSER_LIBRARY.search(original):
                imported |= _imported_symbols(original)
            continue
        remaining_lines.append(line)
    remaining = "\n".join(remaining_lines)
    call = re.compile(
        r"(?:\bnew\s+)?\b([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\("
    )
    for match in call.finditer(remaining):
        parts = [part.strip() for part in match.group(1).split(".")]
        if any(part in imported for part in parts):
            return True
        if parts and _PARSER_LIBRARY.search(parts[0]):
            return True
    return False


def _duplicate(
    findings: list[Mapping[str, Any]], path: str, anchor: int, sibling: re.Pattern[str]
) -> bool:
    for existing in findings:
        if not isinstance(existing, Mapping):
            continue
        if str(existing.get("file") or "") != path:
            continue
        if not sibling.search(str(existing.get("title") or "")):
            continue
        line = existing.get("line")
        if isinstance(line, int) and abs(line - anchor) <= 8:
            return True
    return False


def _finding(title: str, path: str, line: int, lines: list[str]) -> dict[str, Any]:
    return {
        "title": title,
        "file": path,
        "line": line,
        "severity": "medium",
        "evidence": _strip(lines[line - 1])[:240],
        "validated": False,
    }


def _provenance_output(content: str) -> bool:
    for line in content.split("\n"):
        if _COMMIT_TEMPLATE.search(line) and _PROVENANCE_CONTEXT.search(line):
            return True
    return False


def _call_arguments(content: str, open_paren: int, limit: int = 400) -> str:
    depth = 0
    end = min(len(content), open_paren + limit)
    start = open_paren + 1
    for idx in range(open_paren, end):
        ch = content[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return content[start:idx]
    return content[start:end]


def _split_call_args(args: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = ""
    current: list[str] = []
    for ch in args:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(ch)
    parts.append("".join(current))
    return parts


def _open_call_reads(args: str) -> bool:
    parts = _split_call_args(args)
    mode = None
    if len(parts) >= 2:
        second = parts[1].strip()
        if not re.match(r"[A-Za-z_]\w*\s*=", second):
            mode = second
    for part in parts:
        keyword = re.match(r"mode\s*=\s*(.+)$", part.strip(), re.DOTALL)
        if keyword:
            mode = keyword.group(1).strip()
            break
    if mode is None:
        return True
    match = re.fullmatch(r"[rRuUtb]*['\"]([^'\"]*)['\"]", mode)
    if match is None:
        return True
    return not any(flag in match.group(1) for flag in "wax")


def _worktree_read_offsets(content: str) -> list[int]:
    code = _scan_code(content, mask_strings=True)
    offsets = [match.start() for match in _READ_API.finditer(code)]
    for match in _OPEN_CALL.finditer(code):
        paren = content.find("(", match.start())
        if paren < 0:
            continue
        if _open_call_reads(_call_arguments(content, paren)):
            offsets.append(match.start())
    offsets.sort()
    return offsets


_FENCE_CONTEXT_EVIDENCE = re.compile(
    r"\.mdx?\b|\bmarkdown\b|\bmarked\b|markdown_it|markdown-it|remark-parse|remarkParse|"
    r"markdown2|mistune|commonmark|\b\w*fence\w*\b|\b(?:extract|parse)\w*\s*\(",
    re.IGNORECASE,
)
_ASSIGNMENT_LHS = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=(?!=)")


def _assigned_names(content: str, line_start: int, offset: int) -> set[str]:
    names = _ASSIGNMENT_LHS.findall(content[line_start:offset])
    if names:
        return {names[-1]}
    line_end = content.find("\n", offset)
    after = content[offset : len(content) if line_end < 0 else line_end]
    bound = re.search(r"\)\s*as\s+([A-Za-z_$][A-Za-z0-9_$]*)\b", after)
    return {bound.group(1)} if bound else set()


_CONTENT_FIELD_LABELS = {"content", "body", "text", "document"}
_FIELD_VALUE_BEFORE = re.compile(
    r"""(?i)['"]?([A-Za-z_$][\w$-]*)['"]?\s*[:=]\s*$"""
)
_FIELD_LABEL = re.compile(r"""(?i)['"]?([A-Za-z_$][\w$-]*)['"]?\s*:""")


def _direct_content_field_before(
    content: str, line_start: int, offset: int
) -> bool:
    matches = list(_FIELD_LABEL.finditer(content[line_start:offset]))
    return bool(
        matches and matches[-1].group(1).lower() in _CONTENT_FIELD_LABELS
    )


def _name_content_output_lines(
    name: str, lines: list[str], skip_line: int | None = None
) -> set[int]:
    pattern = re.compile(
        r"""(?i)['"]?(?:content|body|text|document)['"]?\s*[:=]\s*[^,\n}\]\)]*"""
        + r"\b"
        + re.escape(name)
        + r"\b"
    )
    word = re.compile(r"\b" + re.escape(name) + r"\b")
    found: set[int] = set()
    for index, line in enumerate(lines):
        if skip_line is not None and index == skip_line:
            continue
        if pattern.search(line):
            found.add(index)
            continue
        if not _PROVENANCE_CONTEXT.search(line):
            continue
        for match in word.finditer(line):
            if re.match(r"\s*=(?!=)", line[match.end() :]):
                continue
            field = _FIELD_VALUE_BEFORE.search(line[: match.start()])
            if field and field.group(1).lower() not in _CONTENT_FIELD_LABELS:
                continue
            found.add(index)
            break
    return found


def _read_name_feeds_content_output(
    name: str, lines: list[str], skip_line: int | None = None
) -> bool:
    return bool(_name_content_output_lines(name, lines, skip_line))


def _name_reassigned_between(
    lines: list[str], name: str, start: int, end: int
) -> bool:
    pattern = re.compile(
        r"(?:^|[;{}]\s*)(?:(?:let|const|var)\s+)?"
        + re.escape(name)
        + r"\s*(?::\s*[^=;\n]+)?(?:[+\-*/]?=)(?!=)"
    )
    for index in range(start + 1, min(end + 1, len(lines))):
        if pattern.search(lines[index]):
            return True
    return False


def _read_output_lines(
    content: str, lines: list[str], offset: int
) -> set[int]:
    line_start = content.rfind("\n", 0, offset) + 1
    line_index = content.count("\n", 0, line_start)
    if _direct_content_field_before(content, line_start, offset):
        return {line_index}
    outputs: set[int] = set()
    for name in _assigned_names(content, line_start, offset):
        for candidate in _name_content_output_lines(name, lines, skip_line=line_index):
            if not _name_reassigned_between(lines, name, line_index, candidate):
                outputs.add(candidate)
    return outputs


def _worktree_read_supplies_document(
    content: str, read_offsets: list[int], exempt_lines: set[int] | None = None
) -> int | None:
    lines = content.split("\n")
    per_read = [_read_output_lines(content, lines, offset) for offset in read_offsets]
    worktree_outputs: set[int] = set()
    for outputs in per_read:
        worktree_outputs |= outputs
    exempt = (exempt_lines or set()) - worktree_outputs
    for offset, outputs in zip(read_offsets, per_read):
        if not outputs or outputs <= exempt:
            continue
        return offset
    return None


def _committed_content_output_lines(content: str) -> set[int]:
    code = _scan_code(content, mask_strings=False)
    lines = content.split("\n")
    outputs: set[int] = set()
    for match in _COMMITTED_READ.finditer(code):
        offset = match.start()
        line_start = content.rfind("\n", 0, offset) + 1
        line_index = content.count("\n", 0, line_start)
        if _direct_content_field_before(content, line_start, offset):
            outputs.add(line_index)
            continue
        names = _assigned_names(content, line_start, offset)
        for name in names:
            for candidate in _name_content_output_lines(name, lines, skip_line=line_index):
                if not _name_reassigned_between(lines, name, line_index, candidate):
                    outputs.add(candidate)
    return outputs


def analyze_file(path: str, content: str) -> list[dict[str, Any]]:
    if not _SOURCE_PATH.search(_CHUNK_ALIAS.sub("", path)):
        return []
    lines = content.split("\n")
    findings: list[dict[str, Any]] = []
    read_offsets = _worktree_read_offsets(content)
    code = _scan_code(content, mask_strings=False)
    matched_read: int | None = None
    if (
        _COMMIT_RECORD.search(code)
        and read_offsets
        and _MD_CONTEXT.search(code)
        and _provenance_output(code)
    ):
        matched_read = _worktree_read_supplies_document(
            content, read_offsets, _committed_content_output_lines(content)
        )
    if matched_read is not None:
        anchor = content.count("\n", 0, matched_read) + 1
        findings.append(_finding(_PROVENANCE_TITLE, path, anchor, lines))
    if (
        not _is_own_detector_source(path, content)
        and _FENCE_CONTEXT_EVIDENCE.search(content)
        and not _LENGTH_AWARE_FENCE.search(code)
        and not _uses_length_aware_parser(content)
    ):
        anchor = _fence_extract_line(content)
        if anchor is not None:
            findings.append(_finding(_FENCE_TITLE, path, anchor, lines))
    return findings


def analyze_items(job: Mapping[str, Any]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for item in job.get("contents") or []:
        if not (
            isinstance(item, Mapping)
            and isinstance(item.get("path"), str)
            and isinstance(item.get("content"), str)
        ):
            continue
        candidates.extend(analyze_file(item["path"], item["content"]))
    return candidates


def merge_extractor_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not isinstance(findings, list):
        return findings
    own_contents = {
        item["path"]: item["content"]
        for item in job.get("contents") or []
        if isinstance(item, Mapping)
        and isinstance(item.get("path"), str)
        and isinstance(item.get("content"), str)
        and _is_own_detector_source(item["path"], item["content"])
    }
    merged = [
        finding
        for finding in findings
        if not (
            isinstance(finding, Mapping)
            and str(finding.get("file") or "") in own_contents
            and _FENCE_SIBLING.search(str(finding.get("title") or ""))
            and _anchors_own_pattern_definition(
                finding, own_contents[str(finding.get("file") or "")]
            )
        )
    ]
    for candidate in analyze_items(job):
        sibling = (
            _PROVENANCE_SIBLING
            if candidate["title"] == _PROVENANCE_TITLE
            else _FENCE_SIBLING
        )
        if _duplicate(merged, candidate["file"], candidate["line"], sibling):
            continue
        merged.append(candidate)
    return merged

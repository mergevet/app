"""Post-filter for speculative findings without a reachable trigger and harm.

A review finding should name a reachable trigger condition and a concrete
harm that the cited code does not already handle. Model output sometimes
instead restates a condition the code already handles (a failure counted as
dropped by an enclosing try/catch, an idempotent repeated cleanup, an index
access guarded by an earlier empty/nil bail-out), reports check ordering with
no stated impact, or adds a low-severity robustness note with no concrete
harm or security mechanism. Those findings are suppressed here, after the
bug-bank gate and before deterministic postfinders merge their own findings.

Severity policy:
* already-handled claims, idempotent cleanup repeats and ordering-only notes
  are suppressed for info, low and medium findings;
* failure claims inside a handled try/catch and guarded bounds/nil claims are
  suppressed for info and low findings;
* the no-harm fallback applies to info and low findings only;
* high and critical findings are never touched.

The rules are wording- and code-shape based and never keyed to a specific
file name, line number or benchmark case.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Any

_LOW_SEVERITIES = {"info", "low"}
_MEDIUM_AND_BELOW = {"info", "low", "medium"}

# --- wording rules ---------------------------------------------------------

# The title itself says the condition is already handled / counted / benign.
_HANDLED_CLAIM = re.compile(
    r"\b(?:"
    r"(?:is|are|gets?|be|being|will\s+be|would\s+be|simply|just)\s+(?:already\s+)?"
    r"(?:caught|handled|suppressed|absorbed|tolerated|accounted(?:\s+for)?)\b"
    r"|(?:counted|caught|handled|treated|recorded|accounted|reported)\s+as\s+"
    r"(?:a\s+|an\s+|the\s+)?(?:drop\w*|skip\w*|reject\w*|error\w*|invalid\w*|ignored|no[- ]?op\w*|"
    r"fail\w*|unparse\w*|malformed\w*|expected\w*)"
    r"|already\s+(?:handled|counted|caught|guarded|checked|validated|rejected|ignored|accounted|"
    r"dropped|skipped|sanitized|covered)"
    r"|by\s+design|as\s+designed|intended\s+behaviou?r|expected\s+behaviou?r|"
    r"working\s+as\s+intended|harmless|benign|intentional(?:ly)?"
    r")"
)

# Concrete harm that the code does not already handle. A title naming any of
# these is never treated as a handled claim or an idempotent cleanup note.
_CONCRETE_HARM = re.compile(
    r"\b(?:"
    r"silently|silent|wrong\w*|incorrect\w*|inaccurate|loss|loses?|losing|lost|corrupt\w*|"
    r"truncat\w*|leak\w*|disclos\w*|expos\w*|reveal\w*|bypass\w*|unauthori[sz]ed|escalat\w*|"
    r"inject\w*|spoof\w*|escape\w*|race\w*|deadlock\w*|hang\w*|infinite\w*|unbounded|denial|"
    r"exhaust\w*|overflow\w*|underflow\w*|use-after-free|double-free|stale|missing|"
    r"omit\w*|unhandled|never|drops|skips?|discard\w*|ignor(?:e|es|ed|ing)|over-?broad|overbroad|"
    r"excess\w*|beyond|partial\w*|unmarked|leaving|unchecked|unsafe|broken|unverified|"
    r"unvalidated|fail\w*|unreachable|insecure\w*|plaintext|cleartext|hardcod\w*|"
    r"not\s+(?:closed|checked|handled|released|validated|guarded|reported|cancelled|canceled|"
    r"verified|enforced|restored|preserved|cleared|updated|recorded|propagated|accounted)"
    r")\b"
)

# Cleanup verb plus repeat phrasing describes an idempotent second call.
_CLEANUP_VERB = re.compile(
    r"\b(?:clos(?:e|es|ed|ing)|clean(?:up|s|ed|ing|-up)?|releas(?:e|es|ed|ing)|"
    r"unlock(?:s|ed|ing)?|cancel(?:s|l?ed|ing)?|remov(?:e|es|ed|ing)|"
    r"delet(?:e|es|ed|ing)|dispos(?:e|es|ed|ing)|shut(?:s|ting)?\s*down|stop(?:s|ped|ping)?|"
    r"free(?:s|d|ing)?|destroy(?:s|ed|ing)?|unlink(?:s|ed|ing)?|rollback|revert(?:s|ed|ing)?|"
    r"drop(?:s|ped|ping)?)\b"
)
_REPEAT_PHRASE = re.compile(
    r"\b(?:twice|a\s+second\s+time|second\s+time|again|repeatedly|duplicated?|"
    r"already\s+(?:closed|removed|released|unlocked|cancell?ed|deleted|disposed|freed|cleaned)|"
    r"idempotent\w*|redundant\w*)\b"
)
# Veto for the idempotent cleanup rule: a repeated cleanup with a stated harm
# (reused descriptor, double free, leak) is a real finding.
_IDEMPOTENT_VETO = re.compile(
    r"\b(?:reus\w*|double[- ]?(?:close|free|cleanup|clean-up|release|unlock|cancel|dispose|remove)|"
    r"file\s+descriptor|descriptor|fd\b|handle\b|socket|connection|channel|errno)\b"
)

# Failure-mode wording that may be inside a handled try/catch block.
_FAILURE_CLAIM = re.compile(
    r"\b(?:throw\w*|rais(?:e|es|ed|ing)|panic\w*|crash\w*|exception\w*|dereferenc\w*|"
    r"segfault\w*|type\s*error\w*|runtime\s+error\w*|abort\w*|nil\s+pointer|null\s+pointer)\b"
)
# Veto for the try/catch rule: the finding says the handler itself is broken.
_FAILURE_VETO = re.compile(
    r"\b(?:swallow\w*|silently|ignor(?:e|es|ed|ing)|suppress\w*|lost|loses?|missing|wrong|"
    r"incorrect|unhandled|partial|leak\w*|corrupt\w*|mask\w*|hides?|hidden|discard\w*|never)\b"
)

# Index / bounds / nil claims that an earlier guard can already exclude.
_BOUNDS_CLAIM = re.compile(
    r"\bindex out of (?:range|bounds)\b|\bout[- ]of[- ]bounds\b|\bslice bounds\b|"
    r"\b(?:nil|null|undefined)\s+(?:pointer\s+|record\s+|value\s+|object\s+)?dereferenc\w*|"
    r"\bnil map\b|\bempty (?:value|slice|string|list|array|map|input|buffer)\b|"
    r"\b(?:panic|crash)\w*\s+on\s+(?:empty|nil|null|zero)\b|\bzero[- ]length\b|"
    r"\bdivi(?:de|ding)\s+by\s+zero\b"
)
_GUARD_VETO = re.compile(
    r"\b(?:untrusted|attacker\w*|external(?:ly)?|user[- ]controlled|"
    r"without\s+(?:a\s+)?(?:bounds|guard|check|validation)|no\s+(?:bounds|guard|check)|"
    r"unchecked|bypass\w*|escape\w*|smuggl\w*)\b"
)

# Ordering-only note: says some step runs before a validation without naming
# an impact. A title naming a concrete harm is vetoed below.
_ORDERING_ONLY_CLAIM = re.compile(
    r"\b(?:handled|processed|checked|consumed|cleared|resolved|validated|evaluated|performed|"
    r"returned|redirected|rejected)\s+before\s+(?:the\s+|any\s+|its\s+)?(?:\w+\s+){0,2}"
    r"(?:validation|check|verification|authentication|authorization)\b"
)
_ORDERING_VETO = re.compile(
    r"\b(?:bypass\w*|skip\w*|without|unvalidated|missing|wrong|incorrect|unauthori[sz]ed|"
    r"csrf|fixation|hijack\w*|account\w*|session\w*|login\w*|grant\w*|access|privilege\w*|"
    r"escalat\w*|inject\w*|spoof\w*|takeover|impersonat\w*|silently|never|lost|loses?|"
    r"accept\w*|allow\w*)\b"
)

# Bookkeeping-only hygiene note: an entry is called unreferenced or an id
# unaccounted with no stated leak, corruption, loss or other concrete harm.
_BOOKKEEPING_ONLY_CLAIM = re.compile(r"\b(?:unreferenced|unaccounted|unclaimed)\b")

# Security mechanism terms that keep a low finding alive even when the title
# names no separate harm word (for example an over-broad scope constant).
_SECURITY_TERM = re.compile(
    r"\b(?:oauth|scope|scopes|permission\w*|privilege\w*|auth\w*|token\w*|secret\w*|"
    r"credential\w*|signature|encrypt\w*|decrypt\w*|csrf|ssrf|xss|traversal|access|"
    r"allowlist|allow-list|identity|identities|certificate|tls|ssl|hash\w*|password\w*|"
    r"session\w*|cookie\w*|admin\w*|sandbox\w*|policy|policies|sanitiz\w*|inject\w*|"
    r"spoof\w*|impersonat\w*|escap\w*|bypass\w*|unauthori[sz]ed|escalat\w*|leak\w*|"
    r"disclos\w*|expos\w*|api[_-]?key)\b"
)

# --- code-shape helpers ----------------------------------------------------

_CODE_NOISE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`[^`]*`",
    re.DOTALL,
)
_TRY_PREFIX = re.compile(r"\btry\s*$")
_HANDLER_HEAD = re.compile(r"\s*(catch|finally)\b")
_RETHROW = re.compile(r"\b(?:throw|rethrow|raise|panic)\b")
_IF_RE = re.compile(r"\b(?:if|elseif|elif)\b")
_BAIL_RE = re.compile(
    r"\b(?:continue|break|return|throw|panic|fatal|raise|goto|exit|abort|reject)\b"
)
_COMMENT_PREFIXES = ("//", "#", "/*", "*")

_STOP_IDENTIFIERS = {
    "strings", "len", "cap", "make", "new", "fmt", "os", "err", "errors", "strconv", "time",
    "bytes", "json", "filepath", "path", "sort", "math", "context", "sync", "atomic", "http",
    "net", "url", "regexp", "log", "io", "bufio", "utf8", "unicode", "slices", "maps",
    "reflect", "unsafe", "syscall", "runtime", "int", "string", "bool", "byte", "rune", "nil",
    "true", "false", "this", "self", "document", "window", "console", "Object", "Array",
    "String", "Number", "Boolean", "JSON", "Math", "Date", "Error", "TypeError", "Promise",
    "Set", "Map", "parseInt", "parseFloat", "isNaN", "undefined", "null", "None", "if",
    "return", "else", "for", "range", "in", "of", "is", "not", "and", "or", "typeof",
}


def _title(finding: Mapping[str, Any]) -> str:
    return str(finding.get("title") or "").strip()


def _severity(finding: Mapping[str, Any]) -> str:
    return str(finding.get("severity") or "").strip().lower()


def _evidence(finding: Mapping[str, Any]) -> str:
    return str(finding.get("evidence") or "")


def _line_number(finding: Mapping[str, Any]) -> int | None:
    value = finding.get("line")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 1 else None
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 1 else None


def _content_map(job: Mapping[str, Any]) -> dict[str, str]:
    contents: dict[str, str] = {}
    for key in ("contents", "original_contents"):
        raw = job.get(key)
        if not isinstance(raw, list):
            continue
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            path = str(item.get("path") or "").strip()
            content = item.get("content")
            if path and isinstance(content, str) and path not in contents:
                contents[path] = content
    return contents


def _resolve_content(name: str, contents: Mapping[str, str]) -> str | None:
    normalized = name.strip().replace("\\", "/")
    if not normalized:
        return None
    if normalized in contents:
        return contents[normalized]
    base = os.path.basename(normalized)
    for path, content in contents.items():
        clean = path.replace("\\", "/")
        if clean == normalized or clean.endswith("/" + normalized) or os.path.basename(clean) == base:
            return content
    return None


def _finding_content(job: Mapping[str, Any], finding: Mapping[str, Any]) -> str | None:
    name = str(finding.get("file") or "").strip()
    if not name:
        return None
    return _resolve_content(name, _content_map(job))


def _mask(line: str) -> str:
    return _CODE_NOISE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), line)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


# --- try/catch shape -------------------------------------------------------


def _try_block_ranges(masked: str) -> list[tuple[int, int]]:
    """Return (open, close) brace offsets of every `try {` block, inner first."""
    stack: list[tuple[int, bool]] = []
    ranges: list[tuple[int, int]] = []
    for index, char in enumerate(masked):
        if char == "{":
            line_start = masked.rfind("\n", 0, index) + 1
            is_try = bool(_TRY_PREFIX.search(masked[line_start:index]))
            stack.append((index, is_try))
        elif char == "}" and stack:
            open_index, is_try = stack.pop()
            if is_try:
                ranges.append((open_index, index))
    return ranges


def _matching_brace(masked: str, open_index: int) -> int | None:
    depth = 0
    for index in range(open_index, len(masked)):
        char = masked[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def _brace_try_handles(masked: str, ranges: list[tuple[int, int]], start: int, end: int) -> bool:
    for open_index, close_index in ranges:
        if not (open_index < start and end <= close_index):
            continue
        rest_start = close_index + 1
        match = _HANDLER_HEAD.match(masked, rest_start)
        if not match or match.group(1) == "finally":
            continue
        brace = masked.find("{", match.end())
        if brace < 0:
            continue
        handler_close = _matching_brace(masked, brace)
        if handler_close is None:
            continue
        handler = masked[brace + 1:handler_close]
        if _RETHROW.search(handler):
            continue
        return True
    return False


def _python_handled_try(lines: list[str], index: int) -> bool:
    cited_indent = _indent(lines[index])
    block_indent = cited_indent
    try_index = None
    for j in range(index - 1, -1, -1):
        stripped = lines[j].strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _indent(lines[j])
        if indent > block_indent:
            continue
        if indent < block_indent:
            block_indent = indent
        if re.match(r"try\s*:", stripped):
            try_index = j
            break
        if re.match(r"(?:async\s+)?(?:def|class)\s", stripped):
            return False
    if try_index is None:
        return False
    try_indent = _indent(lines[try_index])
    handler_index = None
    for j in range(try_index + 1, len(lines)):
        stripped = lines[j].strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _indent(lines[j]) <= try_indent:
            handler_index = j
            break
    if handler_index is None or index >= handler_index:
        return False
    has_except = False
    j = handler_index
    while j < len(lines):
        stripped = lines[j].strip()
        if not stripped or stripped.startswith("#"):
            j += 1
            continue
        indent = _indent(lines[j])
        if indent < try_indent:
            break
        if indent > try_indent:
            j += 1
            continue
        if re.match(r"(?:except\b|else\s*:)", stripped):
            has_except = has_except or stripped.startswith("except")
            if "raise" in _strip_after_colon(stripped) or re.search(r":\s*raise\b", stripped):
                return False
            j += 1
            while j < len(lines):
                body = lines[j]
                body_stripped = body.strip()
                if body_stripped and _indent(body) <= try_indent:
                    break
                if re.search(r"\braise\b", _mask(body)):
                    return False
                j += 1
            continue
        if re.match(r"finally\s*:", stripped):
            break
        j += 1
    return has_except


def _strip_after_colon(text: str) -> str:
    position = text.find(":")
    return text[position + 1:] if position >= 0 else text


# --- guarded bounds shape --------------------------------------------------


def _candidate_identifiers(evidence: str, cited: str) -> list[str]:
    identifiers: list[str] = []

    def add(name: str) -> None:
        if name and name not in _STOP_IDENTIFIERS and name not in identifiers:
            identifiers.append(name)

    for text in (evidence, cited):
        for match in re.finditer(
            r"([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*\[", text
        ):
            add(match.group(1))
            for arg in re.findall(r"[A-Za-z_$][\w$]*", match.group(3)):
                add(arg)
        for match in re.finditer(r"[A-Za-z_$][\w$]*\s*\(([^()]*)\)\s*\[", text):
            for arg in re.findall(r"[A-Za-z_$][\w$]*", match.group(1)):
                add(arg)
        for match in re.finditer(r"([A-Za-z_$][\w$]*)\s*(?:\?\.)?\[", text):
            add(match.group(1))
        for match in re.finditer(r"([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*[A-Za-z_$]", text):
            add(match.group(1))
        for match in re.finditer(r"([A-Za-z_$][\w$]*)\s*\.\s*(?:length|size|Length)\b", text):
            add(match.group(1))
    return identifiers


def _guard_patterns(ident: str) -> list[tuple[re.Pattern[str], str]]:
    q = re.escape(ident)
    return [
        (re.compile(rf"(?<![\w$]){q}\s*===?\s*(?:\"\"|''|``|nil|null|undefined|None)(?![\w$])"), "bail"),
        (re.compile(rf"\blen\s*\(\s*{q}\s*\)\s*(?:==|<=|<)\s*(?:0|1)\b"), "bail"),
        (re.compile(rf"(?<![\w$]){q}\s*\.\s*(?:length|size|Length)\s*(?:===?|<=?)\s*(?:0|1)\b"), "bail"),
        (re.compile(rf"!\s*{q}(?:\s*\.\s*(?:length|size)\b|\b)"), "bail"),
        (re.compile(rf"\bnot\s+{q}\b"), "bail"),
        (re.compile(rf"(?<![\w$]){q}\s+is\s+(?:None|nil)\b"), "bail"),
        (re.compile(rf"(?<![\w$]){q}\s*\.\s*isempty\s*\("), "bail"),
        (re.compile(rf"\bis_?empty\s*\(\s*{q}\s*\)", re.IGNORECASE), "bail"),
        (re.compile(rf"(?<![\w$]){q}\s*!==?\s*(?:\"\"|''|nil|null|undefined|None)(?![\w$])"), "wrap"),
        (re.compile(rf"(?<![\w$]){q}\s+is\s+not\s+(?:None|nil)\b"), "wrap"),
        (re.compile(rf"\blen\s*\(\s*{q}\s*\)\s*(?:>|>=)\s*(?:0|1)\b"), "wrap"),
        (re.compile(rf"(?<![\w$]){q}\s*\.\s*(?:length|size|Length)\s*(?:>|>=)\s*(?:0|1)\b"), "wrap"),
    ]


def _function_start(lines: list[str], index: int) -> int:
    for j in range(index - 1, -1, -1):
        stripped = lines[j].strip()
        if not stripped or stripped.startswith(_COMMENT_PREFIXES):
            continue
        if _indent(lines[j]) == 0:
            return j
    return 0


def _reassigned_between(lines: list[str], start: int, stop: int, ident: str) -> bool:
    pattern = re.compile(
        rf"(?<![\w$]){re.escape(ident)}\s*(?:,\s*[A-Za-z_$][\w$]*\s*)*:?=(?!=)"
    )
    for j in range(start + 1, stop):
        if pattern.search(_mask(lines[j])):
            return True
    return False


def _block_end_brace(lines: list[str], start: int) -> int:
    depth = 0
    seen_open = False
    for j in range(start, min(len(lines), start + 80)):
        code = _mask(lines[j])
        if "{" in code:
            seen_open = True
        depth += code.count("{") - code.count("}")
        if seen_open and depth <= 0:
            return j
    return min(len(lines) - 1, start + 80)


def _block_bails(lines: list[str], start: int) -> bool:
    line = lines[start]
    code = _mask(line)
    if "{" in code:
        end = _block_end_brace(lines, start)
        block = "\n".join(_mask(lines[k]) for k in range(start, end + 1))
        return bool(_BAIL_RE.search(block))
    if line.rstrip().endswith(":"):
        base_indent = _indent(line)
        for k in range(start + 1, min(len(lines), start + 40)):
            stripped = lines[k].strip()
            if not stripped or stripped.startswith("#"):
                continue
            if _indent(lines[k]) <= base_indent:
                break
            if _BAIL_RE.search(_mask(lines[k])):
                return True
        return False
    single = code.split(")", 1)[1] if ")" in code else code
    return bool(_BAIL_RE.search(single))


def _block_contains(lines: list[str], start: int, index: int) -> bool:
    line = lines[start]
    if line.rstrip().endswith(":") or "{" not in line:
        if "{" not in line:
            base_indent = _indent(line)
            if _indent(lines[index]) <= base_indent:
                return False
            for k in range(start + 1, index):
                stripped = lines[k].strip()
                if stripped and not stripped.startswith("#") and _indent(lines[k]) <= base_indent:
                    return False
            return True
    end = _block_end_brace(lines, start)
    return start < index <= end


def _guarded_bounds_claim(finding: Mapping[str, Any], content: str) -> bool:
    title = _title(finding)
    if not _BOUNDS_CLAIM.search(title) or _GUARD_VETO.search(title):
        return False
    line_no = _line_number(finding)
    if line_no is None:
        return False
    lines = content.splitlines()
    if not (1 <= line_no <= len(lines)):
        return False
    index = line_no - 1
    evidence = _evidence(finding)
    candidates = _candidate_identifiers(evidence, lines[index])
    if not candidates:
        return False
    cited_indent = _indent(lines[index])
    start = _function_start(lines, index)
    for ident in candidates:
        patterns = _guard_patterns(ident)
        for j in range(index - 1, start - 1, -1):
            line = lines[j]
            stripped = line.strip()
            if not stripped or stripped.startswith(_COMMENT_PREFIXES):
                continue
            if not _IF_RE.search(line) or _indent(line) > cited_indent:
                continue
            kind = None
            for pattern, candidate_kind in patterns:
                if pattern.search(line):
                    kind = candidate_kind
                    break
            if kind is None:
                continue
            if _reassigned_between(lines, j, index, ident):
                continue
            if kind == "bail" and _block_bails(lines, j):
                return True
            if kind == "wrap" and _block_contains(lines, j, index):
                return True
    return False


# --- main filter -----------------------------------------------------------


def is_speculative_finding(finding: Mapping[str, Any], content: str | None = None) -> bool:
    """Return True when *finding* names no reachable trigger plus concrete harm."""
    title = _title(finding).lower()
    if not title:
        return False
    severity = _severity(finding)
    if severity not in _MEDIUM_AND_BELOW:
        return False
    low = severity in _LOW_SEVERITIES
    harm = bool(_CONCRETE_HARM.search(title))

    if _HANDLED_CLAIM.search(title) and not harm:
        return True

    if _CLEANUP_VERB.search(title) and _REPEAT_PHRASE.search(title):
        if not harm and not _IDEMPOTENT_VETO.search(title):
            return True

    if _ORDERING_ONLY_CLAIM.search(title) and not _ORDERING_VETO.search(title) and not harm:
        return True

    if (
        _BOOKKEEPING_ONLY_CLAIM.search(title)
        and not harm
        and not _FAILURE_CLAIM.search(title)
        and not _SECURITY_TERM.search(title)
    ):
        return True

    if low and _FAILURE_CLAIM.search(title) and not _FAILURE_VETO.search(title) and content:
        line_no = _line_number(finding)
        if line_no is not None:
            lines = content.splitlines()
            if 1 <= line_no <= len(lines):
                masked = _mask(content)
                offsets = [0] + [match.end() for match in re.finditer("\n", content)]
                start = offsets[line_no - 1] if line_no - 1 < len(offsets) else len(content)
                end = offsets[line_no] - 1 if line_no < len(offsets) else len(content)
                ranges = _try_block_ranges(masked)
                if _brace_try_handles(masked, ranges, start, end):
                    return True
                if "\n" in content and _python_handled_try(lines, line_no - 1):
                    return True

    if low and _BOUNDS_CLAIM.search(title) and content and _guarded_bounds_claim(finding, content):
        return True

    if low:
        located = bool(str(finding.get("file") or "").strip()) or _line_number(finding) is not None
        has_impact = (
            harm
            or bool(_FAILURE_CLAIM.search(title))
            or bool(_BOUNDS_CLAIM.search(title))
            or bool(_SECURITY_TERM.search(title))
        )
        if located and not has_impact:
            return True
    return False


def suppress_speculative_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Drop speculative findings from *findings* while keeping everything else."""
    if not isinstance(findings, list):
        return findings
    content_cache: dict[str, str | None] = {}
    kept: list[dict[str, Any]] = []
    for raw in findings:
        if not isinstance(raw, Mapping):
            kept.append(raw)
            continue
        name = str(raw.get("file") or "").strip()
        if name not in content_cache:
            content_cache[name] = _finding_content(job, raw) if name else None
        try:
            speculative = is_speculative_finding(raw, content_cache[name])
        except Exception:  # noqa: BLE001 - a filter bug must never drop a review
            speculative = False
        if not speculative:
            kept.append(raw)
    return kept

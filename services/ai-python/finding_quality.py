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
* a bounds/nil claim at medium severity is suppressed only when the cited
  expression is itself short-circuit guarded;
* the no-impact wording fallback applies to info and low findings only;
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

# A negated wording ("no parse errors are caught", "not handled") reports
# missing handling, so the handled-claim pattern must not apply to it.
_NEGATED_CLAIM = re.compile(
    r"\b(?:not|never|without|missing|none|nothing|lacks?|lacking|fails?\s+to|"
    r"doesn'?t|don'?t|isn'?t|aren'?t|won'?t|cannot|can'?t)\b|"
    r"\bno\b(?![- ]?op\b)"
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
    r"unvalidated|valid|legitimate|supported|fail\w*|unreachable|insecure\w*|plaintext|cleartext|hardcod\w*|"
    r"not\s+(?:closed|checked|handled|released|validated|guarded|reported|cancelled|canceled|"
    r"verified|enforced|restored|preserved|cleared|updated|recorded|propagated|accounted)"
    r")\b"
)

# Cleanup verb plus repeat phrasing describes an idempotent second call. Only
# operations that are conventionally idempotent on repeat qualify: close and
# cleanup. Release/unlock (a second lock release raises or panics), cancel,
# stop, disconnect, rollback and detach are not idempotent in general.
_CLEANUP_VERB = re.compile(
    r"\b(?:clos(?:e|es|ed|ing)|clean(?:up|s|ed|ing|-up)?)\b"
)
# A failure word that names the trigger ("after failed Close", "on error") is
# not evidence of harm from the repeated cleanup itself.
_FAILED_TRIGGER = re.compile(
    r"\b(?:after|on|when|if)\s+(?:a\s+|the\s+)?(?:failed|failing|error(?:ed)?|failure)"
    r"(?:\s+[A-Za-z_$][\w$]*)?"
)


def _cleanup_harm(title: str) -> bool:
    return bool(_CONCRETE_HARM.search(_FAILED_TRIGGER.sub(" ", title)))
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

# Index / bounds claims that an earlier emptiness guard can already exclude.
_INDEX_CLAIM = re.compile(
    r"\bindex out of (?:range|bounds)\b|\bout[- ]of[- ]bounds\b|\bout[- ]of[- ]range\b|"
    r"\bslice bounds\b|\boff[- ]by[- ]one\b|\bzero[- ]length\b|"
    r"\bempty (?:value|slice|string|list|array|map|input|buffer)\b|"
    r"\b(?:panic|crash)\w*\s+on\s+(?:empty|nil|null|zero)\b"
)
# Nil / null dereference claims that an earlier nil check can already exclude.
_NIL_CLAIM = re.compile(
    r"\b(?:nil|null|undefined)\b[^.;]{0,48}\bdereferenc\w*|"
    r"\b(?:nil|null|undefined)\s+(?:pointer|map)\b"
)
_BOUNDS_CLAIM = re.compile(
    _INDEX_CLAIM.pattern + "|" + _NIL_CLAIM.pattern + r"|\bdivi(?:de|ding)\s+by\s+zero\b"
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

# Behavior-changing wording that keeps a low finding alive even when none of
# the narrower harm terms above match ("rejects the supported maximum size").
_IMPACT_WORD = re.compile(
    r"\b(?:reject\w*|refus\w*|den(?:y|ies|ied|ial)|block\w*|prevent\w*|disallow\w*|forbid\w*|"
    r"invalidat\w*|mismatch\w*|mis-?handl\w*|mis-?report\w*|mis-?count\w*|mis-?calculat\w*|"
    r"mis-?classif\w*|under-?count\w*|over-?count\w*|returns?\b|yields?\b|"
    r"terminat\w*|halt\w*|stall\w*|timeout\w*|off[- ]by[- ]one|fencepost|boundary|"
    r"inclusive|exclusive|unexpected\w*|violat\w*|breaks?\b)\b"
)

# Positive evidence that a low note is a consistency/style remark with no
# behavioral claim. Unfamiliar wording is kept rather than dropped, so the
# no-impact fallback only applies when this pattern matches.
_LOW_VALUE_NOTE = re.compile(
    r"\b(?:instead\s+of|rather\s+than|redundant\w*|unnecessary|duplicat\w*|"
    r"fresh\s+(?:value|instance|copy|object|slice|map)|overwrit(?:e|es|ing|ten)|"
    r"reus(?:e|es|ing|ed)\s+(?:an?\s+|the\s+|its\s+)?(?:existing|same|previous|old|shared)|"
    r"inconsistent\w*|convention\w*|style|naming|readability|simplif\w*|prefer\w*|"
    r"unused|unread|no-op\w*|harmless|benign)\b"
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
_COMMENT_PREFIXES = ("//", "#", "/*", "*")
# Unconditional exit that must start the guard block for the guard to count.
_BAIL_START = re.compile(
    r"^(?:return|throw|raise|panic|continue|break|goto|exit|abort|fatal|os\.Exit|sys\.exit)\b"
)
# Exception class names mentioned in a finding title or evidence.
_EXCEPTION_NAME = re.compile(r"\b([A-Za-z_][\w.]*(?:Error|Exception|Warning|Interrupt|Exit))\b")
_BROAD_HANDLERS = {"exception", "baseexception", "throwable"}
# Callbacks and deferred bodies run after the surrounding try block has exited.
_DEFERRED_CALLBACK = re.compile(
    r"=>|\bfunction\b|\bsetTimeout\s*\(|\bsetInterval\s*\(|\bsetImmediate\s*\(|"
    r"\bnextTick\s*\(|\bqueueMicrotask\s*\(|\bnew\s+Promise\b|\.then\s*\(|"
    r"\bgo\s+func\b|\bdefer\s+func\b"
)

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
    lookup = {
        str(path).strip().replace("\\", "/"): content
        for path, content in contents.items()
    }
    if normalized in lookup:
        return lookup[normalized]
    suffix = normalized.lstrip("/")
    suffix_matches = [
        content for path, content in lookup.items() if path.endswith("/" + suffix)
    ]
    if len(suffix_matches) == 1:
        return suffix_matches[0]
    base = os.path.basename(suffix)
    base_matches = [
        content for path, content in lookup.items() if os.path.basename(path) == base
    ]
    if len(base_matches) == 1:
        return base_matches[0]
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


def _named_exceptions(title: str, evidence: str) -> set[str]:
    names = set()
    for match in _EXCEPTION_NAME.finditer(f"{title} {evidence}"):
        names.add(match.group(1).split(".")[-1].lower())
    return names


def _catch_param_matches(param: str, named: set[str]) -> bool:
    param = param.strip()
    if not param or ":" in param:
        return True
    tokens = [
        token
        for token in re.findall(r"[A-Za-z_$][\w$]*", param)
        if token not in ("final", "const")
    ]
    types = [
        token for token in tokens
        if re.match(r"[A-Z]", token) and re.search(r"(?:Error|Exception|Throwable|Fault|Failure)$", token)
    ]
    if not types:
        if len(tokens) >= 2 or (tokens and tokens[0][:1].isupper()):
            types = [tokens[0]]
        else:
            return True
    return any(kind.lower() in named for kind in types)


def _deferred_body_span(masked: str, pos: int) -> tuple[int, int]:
    """Return the span of the callback body that starts at *pos*."""
    n = len(masked)
    k = pos
    while k < n and masked[k] in " \t\r\n":
        k += 1
    if k < n and masked[k] == "{":
        close = _matching_brace(masked, k)
        return k, (n - 1 if close is None else close)
    name = re.match(r"[A-Za-z_$][\w$]*\s*", masked[k:k + 120])
    if name and name.group(0).strip():
        after = k + name.end()
        if after < n and masked[after] == "(":
            k = after
    if k < n and masked[k] == "(":
        depth = 0
        for j in range(k, n):
            char = masked[j]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    k = j + 1
                    break
        while k < n and masked[k] in " \t\r\n":
            k += 1
        if k < n and masked[k] == "{":
            close = _matching_brace(masked, k)
            return k, (n - 1 if close is None else close)
    depth = 0
    j = k
    while j < n:
        char = masked[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return k, j - 1
            depth -= 1
        elif char in ",;\n" and depth == 0:
            return k, j - 1
        j += 1
    return k, n - 1


def _deferred_after(masked: str, open_index: int, start: int, end: int) -> bool:
    for match in _DEFERRED_CALLBACK.finditer(masked, open_index + 1, end + 1):
        body_start, body_end = _deferred_body_span(masked, match.end())
        if body_start <= end and body_end >= start:
            return True
    return False


def _brace_try_handles(
    masked: str, ranges: list[tuple[int, int]], start: int, end: int, named: set[str]
) -> bool:
    for open_index, close_index in ranges:
        if not (open_index < start and end <= close_index):
            continue
        if _deferred_after(masked, open_index, start, end):
            continue
        rest_start = close_index + 1
        match = _HANDLER_HEAD.match(masked, rest_start)
        if not match or match.group(1) == "finally":
            continue
        brace_from = match.end()
        paren = masked.find("(", brace_from)
        brace = masked.find("{", brace_from)
        if 0 <= paren and (brace < 0 or paren < brace):
            close_paren = masked.find(")", paren)
            if close_paren >= 0:
                if not _catch_param_matches(masked[paren + 1:close_paren], named):
                    continue
                brace = masked.find("{", close_paren)
                if brace >= 0:
                    qualifier = masked[close_paren + 1:brace].strip()
                    if qualifier and not re.fullmatch(
                        r"when\s*\(\s*true\s*\)", qualifier, re.IGNORECASE
                    ):
                        continue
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


def _python_except_handles(clause: str, named: set[str]) -> bool:
    head = clause.split(":", 1)[0]
    rest = head[len("except"):].strip()
    rest = rest.split(" as ")[0].strip()
    rest = rest.lstrip("*").strip()
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1]
    kinds = [kind.strip() for kind in rest.split(",") if kind.strip()]
    if not kinds:
        return True
    base_exceptions = {"systemexit", "keyboardinterrupt", "generatorexit"}
    for kind in kinds:
        last = kind.split(".")[-1].lower()
        if last == "exception" and named & base_exceptions:
            continue
        if last in _BROAD_HANDLERS or last in named:
            return True
    return False


def _python_handled_try(lines: list[str], index: int, named: set[str]) -> bool:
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
            if stripped.startswith("except") and _python_except_handles(stripped, named):
                has_except = True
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
        break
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


_TRIM_RHS = re.compile(r"(?:\bTrim\w*|\b(?:strip|lstrip|rstrip|trim)\w*)\s*\(")


def _trimmed_before(lines: list[str], index: int, ident: str) -> bool:
    start = _function_start(lines, index)
    q = re.escape(ident)
    pattern = re.compile(rf"(?<![=\w$]){q}\s*:?=(?!=)\s*(.+)$")
    for j in range(index, start - 1, -1):
        match = pattern.search(lines[j])
        if match:
            return bool(_TRIM_RHS.search(match.group(1)))
    return False


def _call_result_bounds_safe(text: str, ident: str, lines: list[str], index: int) -> bool:
    for match in re.finditer(
        r"(?<![\w$])(?:[A-Za-z_$][\w$]*\s*\.\s*)*([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*\[", text
    ):
        args = re.findall(r"[A-Za-z_$][\w$]*", match.group(2))
        if ident not in args:
            continue
        if match.group(1) not in ("Fields", "fields"):
            return False
        if not _trimmed_before(lines, index, ident):
            return False
    q = re.escape(ident)
    for match in re.finditer(
        rf"(?<![\w$]){q}\s*\.\s*([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*\[", text
    ):
        method = match.group(1)
        if method == "split":
            if not match.group(2).strip() and not _trimmed_before(lines, index, ident):
                return False
        else:
            return False
    return True


def _guard_patterns(ident: str) -> list[tuple[re.Pattern[str], str, str]]:
    q = re.escape(ident)
    nil_literal = r"(?:nil|None)"
    return [
        (re.compile(rf"(?<![\w$]){q}\s*===?\s*(?:\"\"|''|``)(?![\w$])"), "bail", "empty"),
        (re.compile(rf"(?<![\w$]){q}\s*===?\s*{nil_literal}(?![\w$])"), "bail", "nil"),
        (re.compile(rf"(?<![\w$]){q}\s*===?\s*null(?![\w$])"), "bail", "null"),
        (re.compile(rf"(?<![\w$]){q}\s*===?\s*undefined(?![\w$])"), "bail", "undefined"),
        (re.compile(rf"\blen\s*\(\s*{q}\s*\)\s*(?:===?\s*0|<=?\s*0|<\s*1)(?![\w$])"), "bail", "empty"),
        (re.compile(rf"(?<![\w$]){q}\s*\.\s*(?:length|size|Length)\s*(?:===?\s*0|<=?\s*0|<\s*1)(?![\w$])"), "bail", "empty"),
        (re.compile(rf"!\s*{q}\s*\.\s*(?:length|size)\b"), "bail", "empty"),
        (re.compile(rf"!\s*{q}(?![\w$])"), "bail", "any"),
        (re.compile(rf"\bnot\s+{q}\b"), "bail", "any"),
        (re.compile(rf"(?<![\w$]){q}\s+is\s+(?:None|nil)\b"), "bail", "nil"),
        (re.compile(rf"(?<![\w$]){q}\s*\.\s*isempty\s*\("), "bail", "empty"),
        (re.compile(rf"\bis_?empty\s*\(\s*{q}\s*\)", re.IGNORECASE), "bail", "empty"),
        (re.compile(rf"(?<![\w$]){q}\s*!==?\s*(?:\"\"|'')(?![\w$])"), "wrap", "empty"),
        (re.compile(rf"(?<![\w$]){q}\s*!==?\s*{nil_literal}(?![\w$])"), "wrap", "nil"),
        (re.compile(rf"(?<![\w$]){q}\s*!==?\s*null(?![\w$])"), "wrap", "null"),
        (re.compile(rf"(?<![\w$]){q}\s*!==?\s*undefined(?![\w$])"), "wrap", "undefined"),
        (re.compile(rf"(?<![\w$]){q}\s+is\s+not\s+(?:None|nil)\b"), "wrap", "nil"),
        (re.compile(rf"\blen\s*\(\s*{q}\s*\)\s*(?:>\s*0|>=\s*1)(?![\w$])"), "wrap", "empty"),
        (re.compile(rf"(?<![\w$]){q}\s*\.\s*(?:length|size|Length)\s*(?:>\s*0|>=\s*1)(?![\w$])"), "wrap", "empty"),
    ]


def _guard_fits(
    guard_class: str, index_claim: bool, nil_claim: bool, nil_kind: str = ""
) -> bool:
    if guard_class == "any":
        return True
    if index_claim and not nil_claim:
        return guard_class == "empty"
    if nil_claim and not index_claim:
        if nil_kind == "undefined":
            return guard_class == "undefined"
        if nil_kind == "null":
            return guard_class in ("null", "nil")
        return guard_class in ("nil", "null", "undefined")
    return True


def _split_top(text: str, operators: tuple[str, ...]) -> list[str]:
    """Split *text* on *operators* that sit at bracket depth zero."""
    parts: list[str] = []
    start = 0
    depth = 0
    quote = ""
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'`":
            quote = ch
            i += 1
            continue
        if ch in "([{":
            depth += 1
            i += 1
            continue
        if ch in ")]}":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0:
            matched = None
            for op in operators:
                if not text.startswith(op, i):
                    continue
                if op[0].isalpha() or op[-1].isalpha():
                    before = text[i - 1] if i > 0 else " "
                    after = text[i + len(op)] if i + len(op) < n else " "
                    if before.isalnum() or before in "_$" or after.isalnum() or after in "_$":
                        continue
                matched = op
                break
            if matched:
                parts.append(text[start:i].strip())
                i += len(matched)
                start = i
                continue
        i += 1
    parts.append(text[start:].strip())
    return parts


def _if_condition(line: str) -> str | None:
    match = _IF_RE.search(line)
    if not match:
        return None
    rest = line[match.end():]
    for marker in ("//", "#"):
        index = rest.find(marker)
        if index >= 0:
            rest = rest[:index]
    rest = rest.strip()
    if "{" in rest:
        rest = rest.split("{", 1)[0].strip()
    if rest.endswith(":"):
        rest = rest[:-1].strip()
    colon = _split_top(rest, (":",))
    if len(colon) > 1 and "?" not in colon[0]:
        rest = colon[0].strip()
    semicolon = _split_top(rest, (";",))
    if len(semicolon) > 1:
        rest = semicolon[-1].strip()
    while rest.startswith("(") and rest.endswith(")"):
        inner = rest[1:-1]
        depth = 0
        balanced = True
        for char in inner:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth < 0:
                    balanced = False
                    break
        if not balanced or depth != 0:
            break
        rest = inner.strip()
    return rest or None


def _guard_match(
    term: str, patterns: list[tuple[re.Pattern[str], str, str]]
) -> tuple[str | None, str | None]:
    for pattern, kind, guard_class in patterns:
        if pattern.search(term):
            return kind, guard_class
    return None, None


def _has_boolean_operator(term: str) -> bool:
    return bool(re.search(r"(?:&&|\|\||\b(?:and|or)\b)", term))


def _classify_guard(
    condition: str,
    patterns: list[tuple[re.Pattern[str], str, str]],
    index_claim: bool,
    nil_claim: bool,
    nil_kind: str = "",
) -> tuple[str | None, str | None]:
    """Classify a complete guard condition; the needed state must be implied.

    An OR bail-out (`bad || other { return }`) implies the guard holds after
    the block as long as no term asserts the opposite; an AND wrapper
    (`other && good { ... }`) implies it inside the block the same way.
    """
    or_terms = _split_top(condition, ("||", "or"))
    if len(or_terms) > 1:
        if any(_has_boolean_operator(term) for term in or_terms):
            return None, None
        classes: list[str] = []
        for term in or_terms:
            kind, guard_class = _guard_match(term, patterns)
            if kind == "wrap":
                return None, None
            if kind == "bail" and guard_class is not None:
                classes.append(guard_class)
        if not classes or not any(
            _guard_fits(c, index_claim, nil_claim, nil_kind) for c in classes
        ):
            return None, None
        return "bail", classes[0]
    and_terms = _split_top(condition, ("&&", "and"))
    if len(and_terms) > 1:
        classes = []
        for term in and_terms:
            if _has_boolean_operator(term):
                return None, None
            kind, guard_class = _guard_match(term, patterns)
            if kind == "bail":
                return None, None
            if kind == "wrap" and guard_class is not None:
                classes.append(guard_class)
        if not classes or not any(
            _guard_fits(c, index_claim, nil_claim, nil_kind) for c in classes
        ):
            return None, None
        return "wrap", classes[0]
    if _has_boolean_operator(condition):
        return None, None
    kind, guard_class = _guard_match(condition, patterns)
    if kind is None or guard_class is None or not _guard_fits(
        guard_class, index_claim, nil_claim, nil_kind
    ):
        return None, None
    return kind, guard_class


def _function_start(lines: list[str], index: int) -> int:
    for j in range(index - 1, -1, -1):
        stripped = lines[j].strip()
        if not stripped or stripped.startswith(_COMMENT_PREFIXES):
            continue
        if _indent(lines[j]) == 0:
            return j
    return 0


_MUTATING_METHODS = (
    "clear|pop|pop_back|pop_front|push|push_back|push_front|splice|shift|unshift|sort|reverse|"
    "append|extend|insert|remove|erase|resize|truncate|fill|add|delete|discard|update|replace|"
    "swap|assign|emplace|emplace_back|prepend"
)


def _line_mutates(code: str, ident: str) -> bool:
    q = re.escape(ident)
    reassigned = re.compile(
        rf"(?<![\w$]){q}\s*(?:,\s*[A-Za-z_$][\w$]*\s*)*"
        rf"(?:[+\-*/%&|^]|<<|>>|\?\?)?:?=(?!=)"
    )
    mutated = re.compile(rf"(?<![\w$]){q}\s*\.\s*(?:{_MUTATING_METHODS})\s*\(")
    indexed_write = re.compile(rf"(?<![\w$]){q}\s*\[[^\]]*\]\s*(?:=(?!=)|\+=|-=|\*=|/=)")
    property_write = re.compile(rf"(?<![\w$]){q}\s*\.\s*[\w$]+\s*=(?!=)")
    helper = re.compile(rf"\b(?:delete|clear|slices\.Sort|slices\.Reverse|sort\.\w+|copy)\s*\(\s*{q}\b")
    return bool(
        reassigned.search(code)
        or mutated.search(code)
        or indexed_write.search(code)
        or property_write.search(code)
        or helper.search(code)
    )


def _alias_names(lines: list[str], scope_start: int, stop: int, ident: str) -> list[str]:
    q = re.escape(ident)
    pattern = re.compile(rf"(?<![.\w$])([A-Za-z_$][\w$]*)\s*:?=\s*{q}\s*(?=[;,\)]|$)")
    aliases: list[str] = []
    for j in range(scope_start, stop):
        for match in pattern.finditer(_mask(lines[j])):
            name = match.group(1)
            if name != ident and name not in aliases:
                aliases.append(name)
    return aliases


def _invalidated_between(
    lines: list[str], start: int, stop: int, ident: str, aliases: tuple[str, ...] = ()
) -> bool:
    names = (ident, *aliases)
    return any(
        _line_mutates(_mask(lines[j]), name)
        for j in range(start + 1, stop)
        for name in names
    )


def _guard_scope_reaches(lines: list[str], guard_index: int, cited_index: int) -> bool:
    guard_indent = _indent(lines[guard_index])
    for k in range(guard_index + 1, cited_index):
        stripped = lines[k].strip()
        if not stripped or stripped.startswith(_COMMENT_PREFIXES):
            continue
        if _indent(lines[k]) < guard_indent:
            return False
    return True


_CHAIN_STEP = re.compile(r"[ \t]*(?:\?\.|\.)[ \t]*[A-Za-z_$][\w$]*")


def _access_chain_depth(text: str, ident: str) -> int:
    """Return the longest member/index chain rooted at *ident* in *text*."""
    depth = 0
    pattern = re.compile(rf"(?<![\w$]){re.escape(ident)}(?![\w$])")
    for match in pattern.finditer(text):
        pos = match.end()
        steps = 0
        while True:
            step = _CHAIN_STEP.match(text, pos)
            if step:
                pos = step.end()
                steps += 1
                continue
            probe = pos
            while probe < len(text) and text[probe] in " \t":
                probe += 1
            if probe < len(text) and text[probe] == "[":
                level = 0
                close = -1
                for j in range(probe, len(text)):
                    if text[j] == "[":
                        level += 1
                    elif text[j] == "]":
                        level -= 1
                        if level == 0:
                            close = j
                            break
                if close < 0:
                    break
                pos = close + 1
                steps += 1
                continue
            break
        depth = max(depth, steps)
    return depth


def _short_circuit_prefix(rest: str, cut_or: bool) -> str:
    """Return the operand prefix protected by the guard; stop at top-level boundaries."""
    depth = 0
    quote = ""
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'`":
            quote = ch
            i += 1
            continue
        if ch in "([{":
            depth += 1
            i += 1
            continue
        if ch in ")]}":
            if depth == 0:
                return rest[:i]
            depth -= 1
            i += 1
            continue
        if depth == 0:
            if ch in ";,":
                return rest[:i]
            if ch == "?" and not rest.startswith("?.", i):
                return rest[:i]
            if cut_or:
                if rest.startswith("||", i):
                    return rest[:i]
                if rest.startswith("or", i):
                    before = rest[i - 1] if i > 0 else " "
                    after = rest[i + 2] if i + 2 < n else " "
                    if not (before.isalnum() or before in "_$") and not (after.isalnum() or after in "_$"):
                        return rest[:i]
        i += 1
    return rest


def _nil_claim_kind(title: str) -> str:
    if re.search(r"\bundefined\b", title):
        return "undefined"
    if re.search(r"\bnull\b", title):
        return "null"
    if re.search(r"\bnil\b", title):
        return "nil"
    return ""


def _short_circuit_guarded(
    text: str,
    ident: str,
    index_claim: bool = False,
    nil_claim: bool = False,
    nil_kind: str = "",
) -> bool:
    q = re.escape(ident)
    nil = r"(?:nil|None)"
    guards = [
        (re.compile(rf"(?<![\w$]){q}\s*(?:===?|is)\s*{nil}\s*(?:\|\||\bor\b)"), False, "nil"),
        (re.compile(rf"(?<![\w$]){q}\s*(?:===?|is)\s*null\s*(?:\|\||\bor\b)"), False, "null"),
        (re.compile(rf"(?<![\w$]){q}\s*(?:===?|is)\s*undefined\s*(?:\|\||\bor\b)"), False, "undefined"),
        (re.compile(rf"(?<![\w$]){q}\s*(?:!==?|is\s+not)\s*{nil}\s*(?:&&|\band\b)"), True, "nil"),
        (re.compile(rf"(?<![\w$]){q}\s*(?:!==?|is\s+not)\s*null\s*(?:&&|\band\b)"), True, "null"),
        (re.compile(rf"(?<![\w$]){q}\s*(?:!==?|is\s+not)\s*undefined\s*(?:&&|\band\b)"), True, "undefined"),
        (re.compile(rf"!\s*{q}(?![\w$])\s*(?:\|\||\bor\b)"), False, "any"),
        (re.compile(rf"(?<![\w$]){q}\s*(?:&&|\band\b)"), True, "any"),
    ]
    access = re.compile(rf"(?<![\w$]){q}\s*(?:\?\.|\.|\[)")
    ranges: list[tuple[int, int]] = []
    for pattern, cut_or, guard_class in guards:
        if not _guard_fits(guard_class, index_claim, nil_claim, nil_kind):
            continue
        for match in pattern.finditer(text):
            prefix = _short_circuit_prefix(text[match.end():], cut_or)
            if prefix:
                ranges.append((match.end(), match.end() + len(prefix)))
    if not ranges:
        return False
    accesses = list(access.finditer(text))
    if not accesses:
        return False
    return all(
        any(start <= item.start() < end for start, end in ranges)
        for item in accesses
    )


def _first_element_access(text: str) -> bool:
    literals = [part.strip() for part in re.findall(r"\[\s*([^\[\]\n]*?)\s*\]", text)]
    literals = [part for part in literals if part]
    if literals:
        return all(part in ("0", "+0") for part in literals)
    return bool(re.search(r"\.(?:first|front|head|peek|begin)\b|\bhead\s*\(", text, re.IGNORECASE))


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
        joined = "\n".join(_mask(lines[k]) for k in range(start, min(len(lines), start + 80)))
        open_index = joined.find("{")
        close_index = _matching_brace(joined, open_index) if open_index >= 0 else None
        if close_index is None:
            return False
        body = joined[open_index + 1:close_index].strip()
        return bool(_BAIL_START.match(body))
    if line.rstrip().endswith(":"):
        base_indent = _indent(line)
        for k in range(start + 1, min(len(lines), start + 40)):
            stripped = lines[k].strip()
            if not stripped or stripped.startswith("#"):
                continue
            if _indent(lines[k]) <= base_indent:
                return False
            return bool(_BAIL_START.match(_mask(lines[k]).strip()))
        return False
    if ":" in code:
        single = code.split(":", 1)[1]
    elif ")" in code:
        single = code.split(")", 1)[1]
    else:
        single = code
    return bool(_BAIL_START.match(single.strip().lstrip("{").strip()))


def _block_contains(lines: list[str], start: int, index: int) -> bool:
    line = lines[start]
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


def _guarded_bounds_claim(
    finding: Mapping[str, Any], content: str, line_local_only: bool = False
) -> bool:
    title = _title(finding).lower()
    if not _BOUNDS_CLAIM.search(title) or _GUARD_VETO.search(title):
        return False
    index_claim = bool(_INDEX_CLAIM.search(title))
    nil_claim = bool(_NIL_CLAIM.search(title))
    if not index_claim and not nil_claim:
        return False
    line_no = _line_number(finding)
    if line_no is None:
        return False
    lines = content.splitlines()
    if not (1 <= line_no <= len(lines)):
        return False
    index = line_no - 1
    evidence = _evidence(finding)
    cited = lines[index]
    candidates = _candidate_identifiers(evidence, cited)
    if not candidates:
        return False
    claim_text = f"{evidence}\n{cited}"
    candidates = [
        ident
        for ident in candidates
        if _call_result_bounds_safe(claim_text, ident, lines, index)
    ]
    if not candidates:
        return False
    if index_claim and not _first_element_access(claim_text):
        return False
    nil_kind = _nil_claim_kind(title)
    masked_cited = _mask(cited)
    masked_evidence = _mask(evidence)
    if nil_claim and not index_claim:
        # A guard on `dto` proves `dto` is non-null, not that a nested
        # receiver such as `dto.Job` is non-null.
        candidates = [
            ident
            for ident in candidates
            if max(
                _access_chain_depth(masked_cited, ident),
                _access_chain_depth(masked_evidence, ident),
            )
            <= 1
        ]
        if not candidates:
            return False
    for ident in candidates:
        if _short_circuit_guarded(
            masked_cited, ident, index_claim, nil_claim, nil_kind
        ) or _short_circuit_guarded(
            masked_evidence, ident, index_claim, nil_claim, nil_kind
        ):
            return True
    if line_local_only:
        return False
    cited_indent = _indent(cited)
    start = _function_start(lines, index)
    for ident in candidates:
        patterns = _guard_patterns(ident)
        aliases = tuple(_alias_names(lines, start, index, ident))
        if _line_mutates(masked_cited, ident):
            continue
        for j in range(index - 1, start - 1, -1):
            line = lines[j]
            stripped = line.strip()
            if not stripped or stripped.startswith(_COMMENT_PREFIXES):
                continue
            if not _IF_RE.search(line) or _indent(line) > cited_indent:
                continue
            condition = _if_condition(line)
            if not condition:
                continue
            kind, guard_class = _classify_guard(
                condition, patterns, index_claim, nil_claim, nil_kind
            )
            if kind is None:
                continue
            if _invalidated_between(lines, j, index, ident, aliases):
                continue
            if not _guard_scope_reaches(lines, j, index):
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

    if _HANDLED_CLAIM.search(title) and not harm and not _NEGATED_CLAIM.search(title):
        return True

    if _CLEANUP_VERB.search(title) and _REPEAT_PHRASE.search(title):
        if not _cleanup_harm(title) and not _IDEMPOTENT_VETO.search(title):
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
                named = _named_exceptions(_title(finding), _evidence(finding))
                if _brace_try_handles(masked, ranges, start, end, named):
                    return True
                if "\n" in content and _python_handled_try(lines, line_no - 1, named):
                    return True

    if content and _BOUNDS_CLAIM.search(title):
        line_local_only = severity not in _LOW_SEVERITIES
        if _guarded_bounds_claim(finding, content, line_local_only=line_local_only):
            return True

    if low:
        located = bool(str(finding.get("file") or "").strip()) or _line_number(finding) is not None
        has_impact = (
            harm
            or bool(_FAILURE_CLAIM.search(title))
            or bool(_BOUNDS_CLAIM.search(title))
            or bool(_SECURITY_TERM.search(title))
            or bool(_IMPACT_WORD.search(title))
        )
        if located and not has_impact and _LOW_VALUE_NOTE.search(title):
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

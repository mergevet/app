"""Deterministic postfinder for CWE-319 body leakage across a redirect
downgrade.

Redirect handling that strips origin-bound ``Authorization``/``Cookie``
headers when the origin changes is not safe when it still follows
``307``/``308`` responses across an HTTPS-to-HTTP downgrade: those
statuses retain the request method and body, so credentials that live in
the body (for example ``refresh_token=...`` in a form POST) cross
plaintext HTTP.  The check stays quiet when the code refuses an insecure
downgrade or drops the body for ``307``/``308`` as well.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

_JS_PATH = re.compile(r"\.(?:[cm]?[jt]sx?)$", re.IGNORECASE)
_CHUNK_ALIAS = re.compile(r"(?:-dup\d+)?#chunk\d+-seg\d+-L\d+-\d+$")
_LOCATION_READ = re.compile(
    r"(?i)headers(?:\.get\s*\(\s*['\"]location['\"]\s*\)|\[['\"]location['\"]\])"
    r"|\.headers\.location\b"
)
_REQUEST_CALL = re.compile(r"\b(?:fetch|axios(?:\.request)?|request|got|superagent)\s*\(")
_CREDENTIAL_STRIP = re.compile(
    r"(?i)(?:headers?\s*\.\s*delete\s*\(\s*['\"](?:authorization|cookie)['\"]"
    r"|delete\s+\w*\s*\.?\s*(?:authorization|cookie)\b"
    r"|\b(?:authorization|cookie)['\"]?\s*\]\s*=\s*(?:undefined|null|['\"]['\"]|false)"
    r"|\b(?:strip|drop|remove|delete|clear)(?:Auth|Credential|Secret|Sensitive)?Headers?\s*\()"
)
_STATUS_307_308 = re.compile(r"\b30[78]\b")
_GENERIC_REDIRECT = re.compile(
    r"status(?:Code)?\s*(?:>=?|>)\s*30[0-9]\b|status(?:Code)?\s*(?:<|<=)\s*40[0-9]\b"
)
_BODY_DROP = re.compile(
    r"(?i)\b(?:method|req(?:uest)?\.method)\s*=\s*['\"]?GET\b"
    r"|\bbody\s*=\s*(?:undefined|null)\b"
)
_NEGATED_307_308 = re.compile(r"!==?\s*30[78]\b|\b30[78]\s*!==?")
_POSITIVE_307_308 = re.compile(r"===?\s*30[78]\b|\b30[78]\s*===?|\b30[78]\b")
_CONDITIONAL = re.compile(r"\bif\s*\(|\?|case\s+")
_HTTPS_ONLY = re.compile(r"protocol\s*(?:!==|!=)\s*['\"]https:['\"]")
_HTTPS_EQUAL = re.compile(r"protocol\s*(?:===|==)\s*['\"]https:['\"]")
_HTTP_EQUAL = re.compile(r"protocol\s*(?:===|==)\s*['\"]http:['\"]")
_HTTP_ONLY_NEGATED = re.compile(r"protocol\s*(?:!==|!=)\s*['\"]http:['\"]")
_REJECT = re.compile(
    r"\bthrow\b|\breturn\s+(?:null|false|undefined|[A-Za-z_$][A-Za-z0-9_$]*)(?=\s*(?:;|$|\}))"
    r"|reject\(|abort\(|\bcontinue\b|\bbreak\b"
)
_TITLE = (
    "Redirect handling strips origin-bound credentials but follows 307/308 "
    "responses across an HTTPS to HTTP downgrade, replaying the request body "
    "over plaintext HTTP (CWE-319)"
)
_SIBLING = re.compile(r"downgrade|307|308|CWE-319|plaintext|replays? the request body", re.IGNORECASE)


def _strip(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def _duplicate(findings: list[Mapping[str, Any]], path: str, anchor: int) -> bool:
    for existing in findings:
        if not isinstance(existing, Mapping):
            continue
        if str(existing.get("file") or "") != path:
            continue
        if not _SIBLING.search(str(existing.get("title") or "")):
            continue
        line = existing.get("line")
        if isinstance(line, int) and abs(line - anchor) <= 8:
            return True
    return False


_BODY_ASSIGN = re.compile(r"(?i)\bbody\s*=(?!=)")
_BODY_DECL = re.compile(r"(?i)\b(?:let|const|var)\s+body\s*=(?!=)")
_LOOP = re.compile(r"\b(?:while|for)\s*\(|\bdo\s*\{")
_FOLLOW_CONT = re.compile(
    r"\bcontinue\b|\b(?:currentUrl|nextUrl|url|target)\s*=\s*(?:next|new URL|location|redirect)",
    re.IGNORECASE,
)
_NEW_URL = re.compile(r"\bnew\s+URL\s*\(")
_PROTOCOL_VAR = re.compile(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\.protocol\b")
_TARGET_VAR = re.compile(r"next|redirect|target|dest|location|resolved|follow", re.IGNORECASE)
_ASSIGNED_TARGET_VAR = re.compile(
    r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+URL\s*\([^)\n]*(?:location|redirect|next|dest|follow)",
    re.IGNORECASE,
)
_LOCATION_VAR_ASSIGN = re.compile(
    r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[^;\n]*"
    r"(?:headers(?:\.get\s*\(\s*['\"]location['\"]\s*\)|\[['\"]location['\"]\])"
    r"|\.headers\.location\b)",
    re.IGNORECASE,
)
_FOLLOW_KEYWORD = re.compile(r"\b(?:next\w*|redirect\w*)\b", re.IGNORECASE)
_TEMPLATE_INTERP = re.compile(r"\$\{([^}]*)\}")
_REQUEST_ARGS_LIMIT = 800


_CONDITIONAL_STATEMENT = re.compile(
    r"^(?:if|else|for|while|do|switch|try|catch|function|class)\b", re.IGNORECASE
)
_CONDITIONAL_EXPRESSION = re.compile(r"(?<!\?)\?(?![.?])|&&|\|\||=>")


def _matching_delimiter(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    quote = ""
    i = open_idx
    while i < len(text):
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
        if text.startswith("//", i):
            newline = text.find("\n", i)
            i = len(text) if newline < 0 else newline + 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _statement_end(text: str, start: int) -> int:
    depth = 0
    quote = ""
    i = start
    while i < len(text):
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
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif ch == ";" and depth == 0:
            return i + 1
        elif ch == "\n" and depth == 0:
            return i
        i += 1
    return i


def _branch_span(text: str, idx: int) -> tuple[int, int]:
    while idx < len(text) and text[idx].isspace():
        idx += 1
    if idx < len(text) and text[idx] == "{":
        end = _matching_delimiter(text, idx, "{", "}")
        if end < 0:
            return len(text), len(text)
        return idx + 1, end
    return idx, _statement_end(text, idx)


def _mask_string_contents(text: str) -> str:
    out = list(text)
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                out[i] = " "
                if i + 1 < len(text):
                    out[i + 1] = " "
                i += 2
                continue
            if ch == quote:
                quote = ""
            else:
                out[i] = " "
            i += 1
            continue
        if ch in "\"'`":
            quote = ch
        i += 1
    return "".join(out)


def _executable_mask(text: str) -> list[bool]:
    mask = [True] * len(text)
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            mask[i] = False
            if ch == "\\":
                if i + 1 < len(text):
                    mask[i + 1] = False
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if text.startswith("//", i):
            newline = text.find("\n", i)
            end = len(text) if newline < 0 else newline
            for j in range(i, end):
                mask[j] = False
            i = end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = len(text) if end < 0 else end + 2
            for j in range(i, min(end, len(text))):
                mask[j] = False
            i = end
            continue
        if ch in "\"'`":
            mask[i] = False
            quote = ch
            i += 1
            continue
        i += 1
    return mask


def _scope_at(
    content: str,
    mask: list[bool],
    position: int,
    cache: dict[int, tuple[int, ...]] | None = None,
) -> tuple[int, ...]:
    if cache is not None and position in cache:
        return cache[position]
    stack: list[int] = []
    for index in range(min(position, len(mask))):
        if not mask[index]:
            continue
        if content[index] == "{":
            stack.append(index)
        elif content[index] == "}" and stack:
            stack.pop()
    result = tuple(stack)
    if cache is not None:
        cache[position] = result
    return result


def _exec_match(
    pattern: re.Pattern[str], text: str, mask: list[bool] | None = None
) -> re.Match[str] | None:
    if mask is None:
        mask = _executable_mask(text)
    for match in pattern.finditer(text):
        if mask[match.start()]:
            return match
    return None


def _exec_matches(
    pattern: re.Pattern[str], text: str, mask: list[bool] | None = None
) -> list[re.Match[str]]:
    if mask is None:
        mask = _executable_mask(text)
    return [match for match in pattern.finditer(text) if mask[match.start()]]


def _top_level_statements(body: str) -> list[str]:
    statements: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        while i < n and (body[i].isspace() or body[i] == ";"):
            i += 1
        if i >= n:
            break
        if body[i] == "}":
            i += 1
            continue
        if body[i] == "{":
            end = _matching_delimiter(body, i, "{", "}")
            if end < 0:
                break
            statements.extend(_top_level_statements(body[i + 1 : end]))
            i = end + 1
            continue
        start = i
        depth = 0
        quote = ""
        split_plain_block = False
        while i < n:
            ch = body[i]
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
            if ch in "([":
                depth += 1
                i += 1
                continue
            if ch in ")]":
                depth = max(0, depth - 1)
                i += 1
                continue
            if depth == 0 and ch == "{":
                close = _matching_delimiter(body, i, "{", "}")
                if close < 0:
                    i = n
                    break
                prefix = body[start:i].strip()
                if not prefix:
                    statements.extend(_top_level_statements(body[i + 1 : close]))
                    i = close + 1
                    split_plain_block = True
                    break
                i = close + 1
                continue
            if depth == 0 and ch == ";":
                i += 1
                break
            if depth == 0 and ch == "\n":
                prefix = body[start:i].strip()
                if prefix and prefix[-1] not in ",.;{(=+-*/&|?:[":
                    i += 1
                    break
            i += 1
        if not split_plain_block:
            statement = body[start:i].strip().rstrip(";").strip()
            if statement:
                statements.append(statement)
    return statements


def _rejecting_branch(body: str) -> bool:
    for statement in _top_level_statements(body):
        if _CONDITIONAL_STATEMENT.match(statement):
            continue
        if _CONDITIONAL_EXPRESSION.search(_mask_string_contents(statement)):
            continue
        if _exec_match(_REJECT, statement) is not None:
            return True
    return False


def _split_top_level_conjunction(condition: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    i = 0
    while i < len(condition):
        ch = condition[i]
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
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and condition.startswith("&&", i):
            parts.append(condition[start:i])
            i += 2
            start = i
            continue
        i += 1
    parts.append(condition[start:])
    return parts


def _protocol_condition_eval(expression: str, target_vars: set[str]) -> bool | None:
    expression = _strip_condition_parens(expression)
    disjuncts = _split_condition_operator(expression, "||")
    if len(disjuncts) > 1:
        values = [_protocol_condition_eval(part, target_vars) for part in disjuncts]
        if any(value is True for value in values):
            return True
        if any(value is None for value in values):
            return None
        return False
    conjuncts = _split_condition_operator(expression, "&&")
    if len(conjuncts) > 1:
        values = [_protocol_condition_eval(part, target_vars) for part in conjuncts]
        if any(value is False for value in values):
            return False
        if any(value is None for value in values):
            return None
        return True
    negated = False
    while expression.startswith("!") and not expression.startswith("!="):
        negated = not negated
        expression = _strip_condition_parens(expression[1:])
    match = re.fullmatch(
        r"([A-Za-z_$][A-Za-z0-9_$]*)\.protocol\s*(===|==|!==|!=)\s*['\"]([a-z]+):['\"]",
        expression.strip(),
        re.IGNORECASE,
    )
    if not match:
        return None
    variable, operator, scheme = match.groups()
    scheme = scheme.lower()
    if scheme not in ("http", "https"):
        return None
    target = bool(_TARGET_VAR.search(variable) or variable in target_vars)
    actual = "http" if target else "https"
    equal = actual == scheme
    value = equal if operator in ("===", "==") else not equal
    return not value if negated else value


def _protocol_condition_truth(condition: str, target_vars: set[str]) -> bool | None:
    return _protocol_condition_eval(condition, target_vars)


def _blocks_downgrade(
    lines: list[str], replay_positions: list[int] | None = None
) -> bool:
    content = "\n".join(lines)
    if replay_positions is None:
        replay_positions = _redirect_follow_positions(content, lines)
    loop_spans = _loop_spans(content)
    mask = _executable_mask(content)
    first_resolve_match = _exec_match(_NEW_URL, content, mask)
    first_resolve = (
        content.count("\n", 0, first_resolve_match.start())
        if first_resolve_match is not None
        else None
    )
    target_vars = {
        match.group(1)
        for match in _exec_matches(_ASSIGNED_TARGET_VAR, content, mask)
    }
    for match in _exec_matches(re.compile(r"\bif\s*\("), content, mask):
        line_idx = content.count("\n", 0, match.start())
        if first_resolve is not None and line_idx < first_resolve:
            continue
        open_paren = match.end() - 1
        close_paren = _matching_delimiter(content, open_paren, "(", ")")
        if close_paren < 0:
            continue
        condition = re.sub(r"\s+", " ", content[open_paren + 1 : close_paren])
        if "protocol" not in condition:
            continue
        vars_ = _PROTOCOL_VAR.findall(condition)
        is_target = bool(
            _NEW_URL.search(condition) and _TARGET_VAR.search(condition)
        ) or any(_TARGET_VAR.search(var) or var in target_vars for var in vars_)
        if not is_target:
            continue
        body_start, body_end = _branch_span(content, close_paren + 1)
        if not _rejecting_branch(content[body_start:body_end]):
            continue
        def unnegated(pattern: re.Pattern[str]) -> bool:
            for match in pattern.finditer(condition):
                index = match.start() - 1
                while index >= 0 and (
                    condition[index].isalnum() or condition[index] in "_$."
                ):
                    index -= 1
                while index >= 0 and condition[index] in " \t\r\n(":
                    index -= 1
                if not (
                    index >= 0
                    and condition[index] == "!"
                    and not condition.startswith("!=", index)
                ):
                    return True
            return False

        explicit_downgrade = bool(
            unnegated(_HTTPS_EQUAL) and unnegated(_HTTP_EQUAL)
        )
        https_only = bool(
            unnegated(_HTTPS_ONLY) and not _HTTP_ONLY_NEGATED.search(condition)
        )
        http_rejected = bool(
            unnegated(_HTTP_EQUAL) and not _HTTPS_EQUAL.search(condition)
        )
        if not (explicit_downgrade or https_only or http_rejected):
            continue
        if _protocol_condition_truth(condition, target_vars) is not True:
            continue
        guard_scope = _scope_at(content, mask, match.start())
        replay_scopes = [_scope_at(content, mask, pos) for pos in replay_positions]
        if not all(
            guard_scope == replay_scope[: len(guard_scope)]
            and (bool(guard_scope) or not replay_scope)
            for replay_scope in replay_scopes
        ):
            continue
        if not all(
            _drop_precedes_replay(match.start(), pos, loop_spans, content)
            for pos in replay_positions
        ):
            continue
        return True
    return False


def _strip_condition_parens(condition: str) -> str:
    condition = condition.strip()
    while condition.startswith("("):
        close = _matching_delimiter(condition, 0, "(", ")")
        if close != len(condition) - 1:
            break
        condition = condition[1:-1].strip()
    return condition


def _split_condition_operator(condition: str, operator: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    i = 0
    while i < len(condition):
        ch = condition[i]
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
        if depth == 0 and condition.startswith(operator, i):
            parts.append(condition[start:i])
            i += len(operator)
            start = i
            continue
        i += 1
    if not parts:
        return [condition]
    parts.append(condition[start:])
    return parts


def _status_comparison_truth(atom: str, status: int) -> bool | None:
    atom = atom.strip()
    include_match = re.fullmatch(
        r"\[([^\]]*)\]\s*\.includes\s*\(\s*(?:[\w$]+\.)*status(?:Code)?\s*\)",
        atom,
        re.IGNORECASE,
    )
    if include_match:
        numbers = {int(number) for number in re.findall(r"\b(\d{3})\b", include_match.group(1))}
        if numbers:
            return status in numbers
        return None
    patterns = (
        r"(?:[\w$]+\.)*status(?:Code)?\s*(===|==|!==|!=|>=|<=|>|<)\s*['\"]?(\d{3})['\"]?\b",
        r"['\"]?(\d{3})['\"]?\s*(===|==|!==|!=|>=|<=|>|<)\s*(?:[\w$]+\.)*status(?:Code)?\b",
    )
    for index, pattern in enumerate(patterns):
        match = re.fullmatch(pattern, atom.strip(), re.IGNORECASE)
        if not match:
            continue
        if index == 0:
            operator, number = match.group(1), int(match.group(2))
        else:
            number, operator = int(match.group(1)), match.group(2)
        if operator in ("===", "=="):
            return status == number
        if operator in ("!==", "!="):
            return status != number
        if operator == ">=":
            return status >= number
        if operator == "<=":
            return status <= number
        if operator == ">":
            return status > number
        return status < number
    return None


def _status_condition_truth(condition: str, status: int) -> bool | None:
    condition = _strip_condition_parens(condition)
    disjuncts = _split_condition_operator(condition, "||")
    if len(disjuncts) > 1:
        values = [_status_condition_truth(part, status) for part in disjuncts]
        if any(value is True for value in values):
            return True
        if all(value is False for value in values):
            return False
        return None
    conjuncts = _split_condition_operator(condition, "&&")
    if len(conjuncts) > 1:
        values = [_status_condition_truth(part, status) for part in conjuncts]
        if any(value is False for value in values):
            return False
        if all(value is True for value in values):
            return True
        return None
    if condition.startswith("!") and not condition.startswith("!="):
        value = _status_condition_truth(condition[1:], status)
        return None if value is None else not value
    return _status_comparison_truth(condition, status)


def _covers_both_307_308(context: str) -> bool:
    return all(
        _status_condition_truth(context, status) is True
        for status in (307, 308)
    )


def _if_controls(text: str, drop_pos: int) -> list[tuple[str, bool]]:
    controls: list[tuple[str, bool]] = []
    for match in _exec_matches(re.compile(r"\bif\s*\("), text):
        open_paren = match.end() - 1
        close_paren = _matching_delimiter(text, open_paren, "(", ")")
        if close_paren < 0 or close_paren > drop_pos:
            continue
        condition = re.sub(r"\s+", " ", text[open_paren + 1 : close_paren])
        body_start, body_end = _branch_span(text, close_paren + 1)
        if body_start <= drop_pos < body_end:
            controls.append((condition, False))
        after = body_end
        if after < len(text) and text[after] == "}":
            after += 1
        while after < len(text) and text[after].isspace():
            after += 1
        else_match = re.match(r"else\b", text[after:])
        if else_match:
            alt_start, alt_end = _branch_span(text, after + else_match.end())
            if alt_start <= drop_pos < alt_end:
                controls.append((condition, True))
    return controls


def _drop_status_coverage(controls: list[tuple[str, bool]]) -> bool:
    for condition, alternate in controls:
        if alternate:
            if any(
                _status_condition_truth(condition, status) is not False
                for status in (307, 308)
            ):
                return False
            continue
        if _NEGATED_307_308.search(condition):
            return False
        if not _covers_both_307_308(condition):
            return False
    return True


def _loop_spans(text: str) -> list[tuple[int, int]]:
    mask = _executable_mask(text)
    spans: list[tuple[int, int]] = []
    for match in _exec_matches(re.compile(r"\b(?:while|for)\s*\("), text, mask):
        open_paren = text.find("(", match.start())
        close_paren = _matching_delimiter(text, open_paren, "(", ")")
        if close_paren < 0:
            continue
        start, end = _branch_span(text, close_paren + 1)
        if end > start:
            spans.append((start, end))
    for match in _exec_matches(re.compile(r"\bdo\s*\{"), text, mask):
        open_brace = text.find("{", match.start())
        end = _matching_delimiter(text, open_brace, "{", "}")
        if end > open_brace:
            spans.append((open_brace + 1, end))
    return spans


def _branch_contains_both(text: str, open_paren: int, before: int, after: int) -> bool:
    body_start, body_end = _branch_span(text, open_paren + 1)
    if body_start <= before < after < body_end:
        return True
    cursor = body_end
    if cursor < len(text) and text[cursor] == "}":
        cursor += 1
    while cursor < len(text) and text[cursor].isspace():
        cursor += 1
    else_match = re.match(r"else\b", text[cursor:])
    if else_match:
        alt_start, alt_end = _branch_span(text, cursor + else_match.end())
        if alt_start <= before < after < alt_end:
            return True
    return False


def _function_body_spans(text: str) -> list[tuple[int, int]]:
    mask = _executable_mask(text)
    spans: list[tuple[int, int]] = []
    for match in _exec_matches(
        re.compile(r"\bfunction\b[^{};]*\{|=>\s*\{"), text, mask
    ):
        open_brace = match.end() - 1
        close = _matching_delimiter(text, open_brace, "{", "}")
        spans.append((open_brace, close if close >= 0 else len(text)))
    return spans


def _drop_reachable_at(
    drop_pos: int, replay_pos: int, function_spans: list[tuple[int, int]]
) -> bool:
    for start, end in function_spans:
        if start < drop_pos < end and not (start < replay_pos < end):
            return False
    return True


def _drop_precedes_replay(
    drop_pos: int, replay_pos: int, loop_spans: list[tuple[int, int]], text: str
) -> bool:
    if drop_pos < replay_pos:
        return True
    if not any(
        start <= replay_pos < end and start <= drop_pos < end
        for start, end in loop_spans
    ):
        return False
    mask = _executable_mask(text)
    for match in _exec_matches(re.compile(r"\bif\s*\("), text, mask):
        open_paren = match.end() - 1
        close_paren = _matching_delimiter(text, open_paren, "(", ")")
        if close_paren < 0 or close_paren > replay_pos:
            continue
        if _branch_contains_both(text, close_paren, replay_pos, drop_pos):
            return False
    return True


def _drop_covers_307_308(lines: list[str]) -> bool:
    content = "\n".join(lines)
    mask = _executable_mask(content)
    replay_positions = _redirect_follow_positions(content, lines)
    if not replay_positions:
        return False
    loop_spans = _loop_spans(content)
    assign_positions = [
        match.start() for match in _exec_matches(_BODY_ASSIGN, content, mask)
    ]
    line_offsets: list[int] = []
    offset = 0
    for line in lines:
        line_offsets.append(offset)
        offset += len(line) + 1
    for idx, line in enumerate(lines):
        line_offset = line_offsets[idx]
        drop = next(
            (
                match
                for match in _BODY_DROP.finditer(line)
                if mask[line_offset + match.start()]
            ),
            None,
        )
        if not drop:
            continue
        decl = _BODY_DECL.search(line)
        if decl and mask[line_offset + decl.start()]:
            continue
        drop_pos = line_offset + drop.start()
        function_spans = _function_body_spans(content)
        if not all(
            _drop_reachable_at(drop_pos, pos, function_spans)
            and _drop_precedes_replay(drop_pos, pos, loop_spans, content)
            for pos in replay_positions
        ):
            continue
        if any(pos > drop_pos for pos in assign_positions):
            continue
        restored_in_loop = False
        for replay_pos in replay_positions:
            if drop_pos <= replay_pos:
                continue
            for start, end in loop_spans:
                if not (start <= replay_pos < end and start <= drop_pos < end):
                    continue
                if any(
                    drop_pos < assign_pos < end or start <= assign_pos < replay_pos
                    for assign_pos in assign_positions
                ):
                    restored_in_loop = True
                    break
            if restored_in_loop:
                break
        if restored_in_loop:
            continue
        controls = _if_controls(content, drop_pos)
        if not _drop_status_coverage(controls):
            continue
        if controls:
            return True
        context = "\n".join(lines[max(0, idx - 4) : idx + 1])
        if _CONDITIONAL.search(context):
            continue
        if re.search(r"\b30[78]\b", context):
            continue
        return True
    return False


def _request_call_args(content: str, open_paren: int) -> str:
    depth = 0
    quote = ""
    escaped = False
    end = min(len(content), open_paren + _REQUEST_ARGS_LIMIT)
    for idx in range(open_paren, end):
        ch = content[idx]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "\"'`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return content[open_paren + 1 : idx]
    return content[open_paren + 1 : end]


def _first_argument(args: str) -> str:
    depth = 0
    quote = ""
    escaped = False
    for idx, ch in enumerate(args):
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return args[:idx]
            depth -= 1
        elif ch == "," and depth == 0:
            return args[:idx]
    return args


def _body_expression(args: str) -> str:
    match = re.search(r"\bbody\s*:\s*([^,}\n]+)", args)
    if match:
        return re.sub(r"\s+", "", match.group(1))
    if re.search(r"(?:^|[,{]\s*)body\s*(?=[,}]|$)", args):
        return "body"
    return ""


def _strip_js_strings(arg: str) -> str:
    def _template(match: re.Match[str]) -> str:
        return " ".join(_TEMPLATE_INTERP.findall(match.group(1)))

    out = re.sub(r"`[^`]*`", _template, arg)
    out = re.sub(r"'(?:\\.|[^'\\])*'", " ", out)
    out = re.sub(r'"(?:\\.|[^"\\])*"', " ", out)
    return out


def _redirect_target_vars(content: str) -> set[str]:
    mask = _executable_mask(content)
    location_names = {
        match.group(1)
        for match in _exec_matches(_LOCATION_VAR_ASSIGN, content, mask)
    } | {"location"}
    targets: set[str] = set()
    for match in _exec_matches(
        re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+)"), content, mask
    ):
        name, expr = match.group(1), match.group(2)
        if _FOLLOW_KEYWORD.search(expr):
            targets.add(name)
            continue
        if any(re.search(r"\b" + re.escape(loc) + r"\b", expr) for loc in location_names):
            targets.add(name)
    return targets


def _request_targets_redirect(arg0: str, target_vars: set[str]) -> bool:
    mask = _executable_mask(arg0)
    if _exec_match(_LOCATION_READ, arg0, mask) is not None:
        return True
    if _exec_match(
        re.compile(r"\bnew\s+URL\s*\([^)]*(?:location|redirect)", re.IGNORECASE),
        arg0,
        mask,
    ):
        return True
    expression = _strip_js_strings(arg0)
    return any(
        re.search(r"\b" + re.escape(name) + r"\b", expression) for name in target_vars
    )


def _same_replayed_body(first_body: str, body: str, content: str) -> bool:
    if not first_body or not body:
        return False
    if body == first_body:
        return True
    return body == "body" and bool(
        re.search(r"\bbody\s*=\s*" + re.escape(first_body) + r"\b", content)
    )


def _redirect_follow_positions(content: str, lines: list[str]) -> list[int]:
    mask = _executable_mask(content)
    calls: list[tuple[int, int, str]] = []
    for match in _exec_matches(_REQUEST_CALL, content, mask):
        paren = content.find("(", match.end() - 1)
        if paren < 0:
            continue
        line_idx = content.count("\n", 0, match.start())
        calls.append((match.start(), line_idx, _request_call_args(content, paren)))
    if not calls:
        return []
    target_vars = _redirect_target_vars(content)
    loop_follow = bool(
        _exec_match(_LOOP, content, mask) is not None
        and _exec_match(_FOLLOW_CONT, content, mask) is not None
    )
    positions: list[int] = []
    first_pos = calls[0][0]
    scope_cache: dict[int, tuple[int, ...]] = {}

    def scope_at(position: int) -> tuple[int, ...]:
        return _scope_at(content, mask, position, scope_cache)

    def paired_body(pos: int, body: str) -> bool:
        scope = scope_at(pos)
        mismatched = False
        for opos, _, oargs in calls:
            if opos >= pos:
                continue
            oscope = scope_at(opos)
            if scope and not oscope:
                continue
            if len(oscope) <= len(scope):
                if scope[: len(oscope)] != oscope:
                    continue
            elif oscope[: len(scope)] != scope:
                continue
            if _request_targets_redirect(_first_argument(oargs), target_vars):
                continue
            candidate = _body_expression(oargs)
            if not candidate:
                continue
            if _same_replayed_body(candidate, body, content):
                return True
            mismatched = True
        return not mismatched

    for pos, idx, args in calls:
        arg0 = _first_argument(args)
        if not _request_targets_redirect(arg0, target_vars):
            continue
        body = _body_expression(args)
        if not body or not paired_body(pos, body):
            continue
        if pos == first_pos:
            if loop_follow and _request_targets_redirect(arg0, target_vars):
                positions.append(pos)
            continue
        if loop_follow:
            positions.append(pos)
            continue
        prefix = content[:pos]
        prefix_targets = _redirect_target_vars(prefix)
        if _exec_match(_LOCATION_READ, arg0) is not None or any(
            re.search(r"\b" + re.escape(name) + r"\b", _strip_js_strings(arg0))
            for name in prefix_targets
        ):
            positions.append(pos)
    return positions


def _has_redirect_follow(content: str, lines: list[str]) -> bool:
    return bool(_redirect_follow_positions(content, lines))


def analyze_file(path: str, content: str) -> list[dict[str, Any]]:
    if not _JS_PATH.search(_CHUNK_ALIAS.sub("", path)):
        return []
    mask = _executable_mask(content)
    if _exec_match(_LOCATION_READ, content, mask) is None or _exec_match(
        _REQUEST_CALL, content, mask
    ) is None:
        return []
    if _exec_match(re.compile(r"\bbody\b"), content, mask) is None:
        return []
    if _exec_match(_CREDENTIAL_STRIP, content, mask) is None:
        return []
    if (
        _exec_match(_STATUS_307_308, content, mask) is None
        and _exec_match(_GENERIC_REDIRECT, content, mask) is None
    ):
        return []
    lines = content.split("\n")
    replay_positions = _redirect_follow_positions(content, lines)
    if not replay_positions:
        return []
    if _blocks_downgrade(lines, replay_positions) or _drop_covers_307_308(lines):
        return []
    def _line_of(pattern: re.Pattern[str]) -> int | None:
        match = _exec_match(pattern, content, mask)
        return content.count("\n", 0, match.start()) + 1 if match else None

    anchor = next(
        (
            content.count("\n", 0, match.start()) + 1
            for match in _exec_matches(_REQUEST_CALL, content, mask)
            if re.search(r"\bbody\b", lines[content.count("\n", 0, match.start())])
        ),
        None,
    ) or _line_of(_STATUS_307_308) or _line_of(_GENERIC_REDIRECT) or _line_of(
        _REQUEST_CALL
    )
    if anchor is None:
        return []
    return [
        {
            "title": _TITLE,
            "file": path,
            "line": anchor,
            "severity": "high",
            "evidence": _strip(lines[anchor - 1])[:240],
            "validated": False,
        }
    ]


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


def merge_redirect_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not isinstance(findings, list):
        return findings
    merged = list(findings)
    for candidate in analyze_items(job):
        if _duplicate(merged, candidate["file"], candidate["line"]):
            continue
        merged.append(candidate)
    return merged

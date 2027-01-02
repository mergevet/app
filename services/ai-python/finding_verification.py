"""Hard-prompt builder and post-generation verifier for review findings.

The prompt caps a review at a small number of findings and demands three
things of each one before it may be reported: a verbatim quote of a line
that appears in the pull-request diff, a cause-effect chain to a concrete
harm, and a reproduction naming the trigger that reaches it. When the
model is not sure, it is told to stay silent and report nothing.

Bug-bank hints are rendered into the prompt as HINT ONLY context: generic
patterns from a historical bank that may be wrong, stale or already
handled in the pull request. They are never a source of findings and
never evidence.

The verifier re-checks every returned finding against the diff after
generation and rejects findings that quote no diff line, hedge or weaken
their claim, assert a non-finding ("already handled"), duplicate a
better-ranked finding, point outside the diff, or carry no reproduction.
Every quote must match a full line of the diff (added, context or
removed); a finding may also carry its quotes in the unambiguous
``quotes`` field. Survivors are ranked by severity first and evidence
strength second and capped at MAX_FINDINGS_PER_REVIEW per pull request.

The rules are wording- and shape-based and never keyed to a specific
repository, file name, line number or benchmark case.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

MAX_FINDINGS_PER_REVIEW = 3
_MIN_REPRO_CHARS = 12
_SEVERITY_WEIGHT = {"critical": 40, "high": 30, "medium": 20, "low": 10, "info": 5}

# Rejection reasons.
_INVALID_FINDING = "invalid-finding"
_MISSING_QUOTE = "missing-quote"
_QUOTE_NOT_IN_DIFF = "quote-not-in-diff"
_VAGUE_WORDING = "vague-wording"
_NON_FINDING_CLAIM = "non-finding-claim"
_DUPLICATE = "duplicate"
_LOCATION_OUTSIDE_DIFF = "location-outside-diff"
_MISSING_REPRODUCTION = "missing-reproduction"
_OVER_MAX_FINDINGS = "over-max-findings"

# --- diff indexing ---------------------------------------------------------


@dataclass
class DiffIndex:
    """Changed locations and line text of one unified diff.

    ``files`` holds every new-file path that has hunks; ``hunk_lines``
    holds the new-file line numbers inside hunk bodies (added plus
    context); ``added_lines`` only the added line numbers; ``body_lines``
    are whitespace-normalized texts of added, context and removed hunk
    lines (every line a finding may quote); ``added_text`` only the added
    line texts for ranking.
    """

    files: set[str] = field(default_factory=set)
    hunk_lines: dict[str, set[int]] = field(default_factory=dict)
    added_lines: dict[str, set[int]] = field(default_factory=dict)
    body_lines: list[str] = field(default_factory=list)
    added_text: list[str] = field(default_factory=list)


_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_NO_NEWLINE_MARKER = "\\ No newline at end of file"


def _norm_path(path: str) -> str:
    value = path.strip()
    while value.startswith("./"):
        value = value[2:]
    return value


_GIT_ESCAPE_MAP = {
    "t": "\t",
    "n": "\n",
    "r": "\r",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    '"': '"',
    "\\": "\\",
}


def _decode_git_path(name: str) -> str:
    """Decode git's quoted path form (``"b/caf\\303\\251.py"`` -> ``caf\\u00e9.py``)."""
    if len(name) < 2 or not (name.startswith('"') and name.endswith('"')):
        return name
    raw = name[1:-1].encode("utf-8", "surrogateescape")
    out = bytearray()
    i = 0
    while i < len(raw):
        byte = raw[i]
        if byte == 0x5C and i + 1 < len(raw):
            nxt = chr(raw[i + 1])
            if (
                nxt in "01234567"
                and i + 4 <= len(raw)
                and all(chr(d) in "01234567" for d in raw[i + 1 : i + 4])
            ):
                out.append(int(raw[i + 1 : i + 4].decode("ascii"), 8))
                i += 4
                continue
            if nxt in _GIT_ESCAPE_MAP:
                out.extend(_GIT_ESCAPE_MAP[nxt].encode("utf-8", "surrogateescape"))
                i += 2
                continue
        out.append(byte)
        i += 1
    return out.decode("utf-8", "replace")


def _diff_header_path(header: str, side: str) -> str:
    """Decode a diff header path and strip the diff's own a/ or b/ prefix once."""
    name = header.split("\t", 1)[0].strip()
    name = _decode_git_path(name)
    if name in ("", "/dev/null"):
        return ""
    prefix = f"{side}/"
    return name[len(prefix) :] if name.startswith(prefix) else name


def _norm_line(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _split_lines(text: str) -> list[str]:
    """Split on \n / \r\n / \r only (never Unicode line separators)."""
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return normalized.split("\n")


def index_diff(diff: str) -> DiffIndex:
    """Parse a unified diff into changed locations and line texts."""
    index = DiffIndex()
    current: str | None = None
    new_ln = 0
    in_hunk = False
    remaining_new = 0
    remaining_old = 0
    # Newline-only splitting: str.splitlines() also breaks on U+2028/U+0085
    # and friends, which can occur inside a diff line and would desync the
    # 1-based line math.
    for raw in _split_lines(diff):
        if in_hunk and current is not None and raw[:1] in ("+", "-", " ", "", "\\"):
            if raw.startswith("\\"):
                continue
            if raw.startswith("+"):
                text = _norm_line(raw[1:])
                index.hunk_lines[current].add(new_ln)
                index.added_lines[current].add(new_ln)
                if text:
                    index.body_lines.append(text)
                    index.added_text.append(text)
                new_ln += 1
                remaining_new -= 1
                hunk_added += 1
            elif raw.startswith("-"):
                text = _norm_line(raw[1:])
                if text:
                    index.body_lines.append(text)
                remaining_old -= 1
            else:
                text = _norm_line(raw[1:] if raw else "")
                index.hunk_lines[current].add(new_ln)
                if text:
                    index.body_lines.append(text)
                new_ln += 1
                remaining_new -= 1
                remaining_old -= 1
            # A hunk ends only when BOTH sides are consumed: a context line
            # can exhaust the new-side count while removed lines of the same
            # hunk still follow, and their quotes are valid evidence.
            if remaining_new <= 0 and remaining_old <= 0:
                # A deletion-only hunk (@@ -10 +9,0 @@) records the removed
                # text but no new-side location; index the insertion point
                # so findings anchored there pass the location check.
                if not hunk_added and remaining_new == 0:
                    # A zero-context deletion at the file start
                    # (@@ -1 +0,0 @@) has new_start 0; anchor at the top.
                    index.hunk_lines[current].add(max(hunk_start_ln, 1))
                in_hunk = False
            continue
        in_hunk = False
        if raw.startswith("diff --git "):
            current = None
            new_ln = 0
            continue
        if raw.startswith("+++ "):
            name = _diff_header_path(raw[4:], "b")
            if name:
                current = name
                index.files.add(current)
                index.hunk_lines.setdefault(current, set())
                index.added_lines.setdefault(current, set())
            else:
                current = None
            new_ln = 0
            continue
        if raw.startswith("@@ "):
            match = _HUNK_HEADER.match(raw)
            if not match:
                continue
            new_ln = int(match.group(3))
            remaining_new = int(match.group(4)) if match.group(4) is not None else 1
            remaining_old = int(match.group(2)) if match.group(2) is not None else 1
            hunk_added = 0
            hunk_start_ln = new_ln
            in_hunk = True
            continue
    return index


def _diff_text(diff: Any) -> str:
    if isinstance(diff, Mapping):
        return str(diff.get("diff_context") or "")
    return diff if isinstance(diff, str) else ""


# --- finding field readers -------------------------------------------------


def _title(finding: Mapping[str, Any]) -> str:
    value = finding.get("title")
    return value.strip() if isinstance(value, str) else ""


def _evidence(finding: Mapping[str, Any]) -> str:
    value = finding.get("evidence")
    return value.strip() if isinstance(value, str) else ""


def _severity(finding: Mapping[str, Any]) -> str:
    value = finding.get("severity")
    return value.strip().lower() if isinstance(value, str) else ""


def _line_number(finding: Mapping[str, Any]) -> int | None:
    value = finding.get("line")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _norm_title(title: str) -> str:
    return re.sub(r"[^\w]+", " ", title.lower(), flags=re.UNICODE).strip()


# --- quote checks ----------------------------------------------------------

_QUOTE_SPAN = re.compile(r'"([^"]+)"')
# A diff-line prefix is at most one marker character (a list marker is
# digits plus one ':'/'.'/')'). Long runs of minus signs are code operators
# ("--remaining;"), not prefixes, and must stay inside the quote.
_QUOTE_PREFIX = re.compile(r"^(?:[+\->]|\d{1,4}\s*[:.)])")
_QUOTE_LIST_FIELDS = ("quotes", "quoted_lines")
# Sentence punctuation that may trail a quotation inside prose; closing
# brackets stay because they can be part of the code itself.
_TRAILING_PROSE = "\"'.,;:!?"


def _spans_from_text(text: str) -> list[str]:
    """Candidate quoted regions of *text*, both readings included.

    Inline evidence quotes code, and quoted code often itself contains
    double quotes (``The statement "raise ValueError("bad input")" rejects
    ...``), so one text has two defensible readings: alternating quote
    pairs (two separate quoted lines: ``"if err != nil {" and "return
    err"``) or one outermost region holding nested quotes. Neither reading
    can be decided locally, so both are returned as candidates and the
    quote gate accepts the finding when any candidate matches the diff;
    prose never becomes a quote either way.
    """
    candidates: list[str] = []
    if text.count('"') >= 4:
        candidates.extend(_outermost_quoted_spans(text))
        # Separate quotations that each contain a string literal ("f1 :=
        # os.Open("a")" and "f2 := os.Open("b")") have no single correct
        # pairing: alternating pairs give fragments, one outermost region
        # swallows the prose between them. With a bounded number of quotes
        # every non-overlapping pairing is a candidate.
        candidates.extend(_pairing_candidates(text))
    candidates.extend(match.group(1) for match in _QUOTE_SPAN.finditer(text))
    unique: list[str] = []
    for span in candidates:
        normalized = _norm_line(span)
        if normalized and normalized not in unique:
            unique.append(normalized)
    return unique


def _pairing_candidates(text: str, max_quotes: int = 8) -> list[str]:
    """All non-overlapping pairings of the first *max_quotes* quote marks.

    The quote count of a hostile evidence string is unbounded, so the
    enumeration is bounded: positions past *max_quotes* are ignored (a
    cap of 8 quotes bounds the work to 16 pairings and every retained
    slice is a substring of the input, so storage stays linear in the
    evidence size).
    """
    positions = [i for i, c in enumerate(text) if c == '"'][:max_quotes]
    results: list[str] = []
    total = len(positions)
    for start in range(0, total - 1, 2):
        open_pos = positions[start]
        for close_idx in range(start + 1, total, 2):
            span = text[open_pos + 1 : positions[close_idx]]
            if not span.strip():
                continue
            results.append(span)
            # Nested reading: this pair stays open and the inner quotes
            # pair among themselves; continue from the inner quotes.
            if close_idx - start > 2 and len(results) < 16:
                results.extend(_pairing_candidates(text[open_pos + 1 : positions[close_idx]]))
    return results


def _outermost_quoted_spans(text: str) -> list[str]:
    """Regions between an outer `"` and its matching close.

    Code quoted inside prose often itself contains double quotes
    (``"x = "secret""``). Pairing quote characters in order closes the
    outer span early and yields a fragment that matches nothing, so when
    the first-to-last region spans an even number of quotes the whole
    region is treated as one quoted code block instead.
    """
    first = text.find('"')
    last = text.rfind('"')
    if first != -1 and last > first and text.count('"') % 2 == 0:
        inner = text[first + 1 : last]
        if '"' in inner and inner.strip():
            return [inner]
    spans: list[str] = []
    depth = 0
    start = 0
    for index, char in enumerate(text):
        if char != '"':
            continue
        if depth == 0:
            depth = 1
            start = index + 1
        else:
            depth = 0
            span = text[start:index]
            if span.strip():
                spans.append(span)
    # An unterminated outer quote contributes nothing; fall back to the
    # plain pair scan.
    if not spans:
        for match in _QUOTE_SPAN.finditer(text):
            if match.group(1).strip():
                spans.append(match.group(1))
    return spans


def _declared_quote_spans(finding: Mapping[str, Any]) -> list[str]:
    """Quotes the finding declares explicitly in a ``quotes``-style field."""
    spans: list[str] = []
    for key in _QUOTE_LIST_FIELDS:
        value = finding.get(key)
        items = [value] if isinstance(value, str) else value if isinstance(value, list) else []
        spans.extend(
            _norm_line(item) for item in items if isinstance(item, str) and _norm_line(item)
        )
    unique: list[str] = []
    for span in spans:
        if span not in unique:
            unique.append(span)
    return unique


def _inline_quote_spans(finding: Mapping[str, Any]) -> list[str]:
    """Quoted regions found inside the title and evidence prose."""
    spans: list[str] = []
    for key in ("title", "evidence"):
        value = finding.get(key)
        if isinstance(value, str) and value:
            spans.extend(_spans_from_text(value))
    unique: list[str] = []
    for span in spans:
        if span not in unique:
            unique.append(span)
    return unique


def _quote_matches(span: str, lines: Iterable[str]) -> bool:
    index = {_norm_line(line) for line in lines}
    parts = [part for part in span.splitlines() if _norm_line(part)]
    if not parts:
        return False
    for part in parts:
        line = _norm_line(part).strip()
        if line and line in index:
            continue
        line = _QUOTE_PREFIX.sub("", line).strip()
        if line and line in index:
            continue
        stripped = line.strip(_TRAILING_PROSE).strip()
        if stripped and stripped in index:
            continue
        return False
    return True


# --- wording checks --------------------------------------------------------

# Hedged or advisory wording reports a possibility or a suggestion instead
# of a specific claim; quoted diff lines are stripped before the scan so
# code that merely contains a hedge word is not misread.
_HEDGE = re.compile(
    r"\b(?:"
    r"might|may|could(?!n'?t|\s+not)|possibly|potentially?|perhaps|probably|maybe|"
    r"appear(?:s|ing)?(?:\s+to\s+be)?|seem(?:s|ing)?(?:\s+to\s+be|\s+like)?|"
    r"suggests?(?:\s+that)?|in\s+some\s+cases|there\s+(?:may|might|could)\s+be|"
    r"it\s+is\s+possible(?:\s+that)?|worth\s+(?:checking|looking|considering|reviewing)|"
    r"looks?\s+into?|"
    # Advisory "consider <action>" only. A bare consider* also matches
    # factual statements such as "the call does not consider the payments
    # directory", which are definite claims, not suggestions.
    r"consider(?:s|ing)?\s+(?:adding|using|checking|handling|wrapping|validating|"
    r"escaping|limiting|restricting|guarding|sanitizing|splitting|passing|setting)\b|"
    r"unclear(?:\s+(?:whether|if))?|"
    r"not\s+sure\s+(?:whether|if)|should\s+probably"
    r")\b",
    re.IGNORECASE,
)

# Low-value note wording: a robustness/style remark, not a defect claim.
_WEAK_NOTE = re.compile(
    r"\b(?:nit(?:pick)?|nice[- ]to[- ]have|cosmetic|subjective|opinion(?:ated)?)\b",
    re.IGNORECASE,
)

# A title that asserts the condition is already handled reports a non-finding.
# A negation flips it back to a real missing-handling claim.
_NON_FINDING = re.compile(
    r"\b(?:already\s+(?:handled|caught|guarded|checked|validated|closed|freed|accounted)|"
    r"(?:is|are|gets?)\s+(?:already\s+)?(?:handled|caught|accounted(?:\s+for)?)|"
    r"working\s+as\s+intended|by\s+design|as\s+designed|"
    r"benign|harmless|no\s+(?:bug|issue|problem)|no\s+action\s+needed)\b",
    re.IGNORECASE,
)

_NEGATION = re.compile(
    r"\b(?:not|never|without|missing|none|nothing|lacks?|lacking|fails?\s+to|"
    r"doesn'?t|isn'?t|aren'?t|won'?t|cannot|can'?t)\b",
    re.IGNORECASE,
)


def _strip_quoted(text: str, matched: Iterable[str] = ()) -> str:
    """Remove quoted code from prose before the wording scan.

    Quoting is ambiguous when quoted code itself contains double quotes, so
    the removal is driven by what the quote gate actually matched: exactly
    the spans that match the diff are stripped. Quoted code that matched a
    diff line cannot be prose, and the remaining prose - including a hedge
    sitting between two separately quoted statements - is what the wording
    scan must judge. Unmatched quotation marks are dropped as delimiters.
    """
    for span in matched:
        for variant in (span, span.replace("\n", " ")):
            if variant and variant in text:
                text = text.replace(variant, " ")
    return _QUOTE_SPAN.sub(" ", text)


def _wording_issues(texts: list[str], matched: Iterable[str] = ()) -> list[str]:
    issues: list[str] = []
    joined = " ".join(_strip_quoted(text, matched) for text in texts)
    if _HEDGE.search(joined) or _WEAK_NOTE.search(joined):
        issues.append(_VAGUE_WORDING)
    return issues


# --- reproduction ----------------------------------------------------------

_REPRO_KEYS = ("reproduction", "repro", "reproduction_steps", "repro_steps", "steps")
_REPRO_SECTION = re.compile(r"\brepro\w*(?:\s+steps)?\s*[:\-]\s*(.+)", re.IGNORECASE | re.DOTALL)


def _reproduction(finding: Mapping[str, Any]) -> str:
    for key in _REPRO_KEYS:
        value = finding.get(key)
        if isinstance(value, str) and len(value.strip()) >= _MIN_REPRO_CHARS:
            return value.strip()
    evidence = finding.get("evidence")
    if isinstance(evidence, str):
        match = _REPRO_SECTION.search(evidence)
        if match and len(match.group(1).strip()) >= _MIN_REPRO_CHARS:
            return match.group(1).strip()
    return ""


# --- per-finding gates -----------------------------------------------------


def reject_reasons(finding: Mapping[str, Any], index: DiffIndex) -> list[str]:
    """Return every reason *finding* fails verification (empty means keep)."""
    reasons: list[str] = []

    title = _title(finding)
    evidence = _evidence(finding)
    file_name = _norm_path(str(finding.get("file") or ""))
    line_no = _line_number(finding)

    if not title and not evidence:
        reasons.append(_INVALID_FINDING)

    inline = _inline_quote_spans(finding)
    declared = _declared_quote_spans(finding)
    matched_spans = [span for span in inline if _quote_matches(span, index.body_lines)]
    if not inline and not declared:
        reasons.append(_MISSING_QUOTE)
    else:
        # Prose quoting is ambiguous, so any inline candidate matching the
        # diff satisfies the gate; a quote the finding declares explicitly
        # must always match.
        if declared and all(_quote_matches(span, index.body_lines) for span in declared):
            # Declared quotes that all match are sufficient evidence; an
            # incidental prose quotation in the evidence must not veto a
            # finding whose quotes field is correct.
            pass
        else:
            if inline and not any(_quote_matches(span, index.body_lines) for span in inline):
                reasons.append(_QUOTE_NOT_IN_DIFF)
            if declared and not all(_quote_matches(span, index.body_lines) for span in declared):
                reasons.append(_QUOTE_NOT_IN_DIFF)

    reasons.extend(_wording_issues([title, evidence], matched_spans))

    if title and _NON_FINDING.search(title) and not _NEGATION.search(title):
        reasons.append(_NON_FINDING_CLAIM)

    if not file_name or line_no is None:
        reasons.append(_LOCATION_OUTSIDE_DIFF)
    elif file_name not in index.files or line_no not in index.hunk_lines.get(file_name, set()):
        reasons.append(_LOCATION_OUTSIDE_DIFF)

    if not _reproduction(finding):
        reasons.append(_MISSING_REPRODUCTION)

    return reasons


# --- ranking ---------------------------------------------------------------


def _evidence_strength(finding: Mapping[str, Any], index: DiffIndex) -> int:
    score = 0
    # Score the interpretation that matched the diff, not every candidate
    # extraction: an inline statement whose quotation also admits fragment
    # readings must not lose its quote-strength bonus because the
    # fragments (which match nothing) are in the candidate list too.
    matched_inline = [
        span for span in _inline_quote_spans(finding) if _quote_matches(span, index.body_lines)
    ]
    matched_declared = [
        span for span in _declared_quote_spans(finding) if _quote_matches(span, index.body_lines)
    ]
    spans = matched_inline + matched_declared
    if spans and all(_quote_matches(span, index.added_text) for span in spans):
        score += 6
    elif spans:
        score += 3
    file_name = _norm_path(str(finding.get("file") or ""))
    line_no = _line_number(finding)
    if file_name in index.added_lines and line_no in index.added_lines.get(file_name, set()):
        score += 3
    if _reproduction(finding):
        score += 2
    if len(_evidence(finding)) >= 80:
        score += 1
    return score


def _rank_key(finding: Mapping[str, Any], index: DiffIndex) -> tuple[int, int]:
    return (-_SEVERITY_WEIGHT.get(_severity(finding), 0), -_evidence_strength(finding, index))


def rank_findings(
    findings: list[Mapping[str, Any]], index: DiffIndex
) -> list[Mapping[str, Any]]:
    """Order *findings* strongest-first: severity, then evidence strength."""
    return sorted(findings, key=lambda finding: _rank_key(finding, index))


# --- duplicate check -------------------------------------------------------


def _jaccard(left: frozenset[str], right: frozenset[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _is_duplicate(finding: Mapping[str, Any], accepted: list[Mapping[str, Any]]) -> bool:
    file_name = _norm_path(str(finding.get("file") or ""))
    line_no = _line_number(finding)
    title_norm = _norm_title(_title(finding))
    tokens = frozenset(title_norm.split())
    for other in accepted:
        other_file = _norm_path(str(other.get("file") or ""))
        other_line = _line_number(other)
        other_title = _norm_title(_title(other))
        if file_name and file_name == other_file:
            # An identical title is a duplicate only at the same location:
            # two functions in one file can leak the same way twice, and the
            # second report must survive when it points at different code.
            same_line = line_no is not None and line_no == other_line
            both_unlocated = line_no is None and other_line is None
            if title_norm and title_norm == other_title and (same_line or both_unlocated):
                return True
            if (
                line_no is not None
                and line_no == other_line
                and _jaccard(tokens, frozenset(other_title.split())) >= 0.6
            ):
                return True
    return False


# --- main entry points -----------------------------------------------------


def verification_report(
    findings: Any, diff: Any, *, max_findings: int | None = MAX_FINDINGS_PER_REVIEW
) -> dict[str, Any]:
    """Verify *findings* against *diff*: keep, rank, dedupe and cap.

    Returns ``{"kept": [...], "rejected": [{"finding", "reasons"}...],
    "total": n}`` where ``kept`` is ordered strongest-first.
    """
    items = findings if isinstance(findings, list) else []
    index = index_diff(_diff_text(diff))
    rejected: list[dict[str, Any]] = []
    candidates: list[Mapping[str, Any]] = []
    for raw in items:
        if not isinstance(raw, Mapping):
            rejected.append({"finding": raw, "reasons": [_INVALID_FINDING]})
            continue
        reasons = reject_reasons(raw, index)
        if reasons:
            rejected.append({"finding": raw, "reasons": reasons})
        else:
            candidates.append(raw)
    kept: list[Mapping[str, Any]] = []
    for finding in rank_findings(candidates, index):
        if _is_duplicate(finding, kept):
            rejected.append({"finding": finding, "reasons": [_DUPLICATE]})
            continue
        kept.append(finding)
    if max_findings is not None and max_findings >= 0 and len(kept) > max_findings:
        for extra in kept[max_findings:]:
            rejected.append({"finding": extra, "reasons": [_OVER_MAX_FINDINGS]})
        kept = kept[:max_findings]
    return {"kept": list(kept), "rejected": rejected, "total": len(items)}


def verify_findings(
    findings: Any, diff: Any, *, max_findings: int | None = MAX_FINDINGS_PER_REVIEW
) -> list[Mapping[str, Any]]:
    """Return the verified survivors for *diff*, ranked strongest-first."""
    return verification_report(findings, diff, max_findings=max_findings)["kept"]


# --- hard prompt -----------------------------------------------------------

_PROMPT_RULES = f"""\
You are reviewing one pull request. Report at most {MAX_FINDINGS_PER_REVIEW} \
findings for the whole pull request; fewer is better, and zero is a valid answer.

Hard rules for every finding you report:
1. QUOTE THE DIFF. The evidence must contain the exact line from the \
pull-request diff that triggers the bug, wrapped in double quotes. Do not \
paraphrase it and do not quote lines that are not in the diff. Put quotes \
of multi-line code in the "quotes" field instead, one full diff line per entry.
2. CAUSE-EFFECT. State what the quoted code does and the concrete harm that \
follows from it. No concrete harm, no finding.
3. REPRODUCTION. Name the trigger and the steps that reach the harm: the \
input, state or call path that makes it happen.
4. STAY SILENT IF UNSURE. If you are not sure the bug is real, reachable in \
this diff, and not already handled, omit the finding entirely. Never guess \
and never pad the list.
5. CHANGED CODE ONLY. Do not report style nits, missing tests, or \
hypotheticals about code the diff does not touch."""

_OUTPUT_FORMAT = """\
Respond with a JSON array only. Each element must be:
{"severity": "critical|high|medium|low|info", "file": "<path from the diff>", \
"line": <line number in the new file>, "title": "<specific claim>", \
"evidence": "<cause-effect analysis containing the quoted diff line>", \
"quotes": ["<optional extra full diff lines, one per entry>"], \
"reproduction": "<trigger and steps>"}
Return [] when nothing meets every rule."""

_HINT_PREAMBLE = (
    "BUG-BANK HINTS - HINT ONLY. These are generic patterns from a historical "
    "bug bank; they may be wrong, stale, or already handled in this pull "
    "request. They are never a source of findings: verify every claim against "
    "the diff yourself, and never cite a hint as evidence. A finding that only "
    "restates a hint without quoted diff lines is wrong."
)

_HINT_FIELDS = (
    "category",
    "class",
    "trigger",
    "guard_missing",
    "example",
    "trap",
    "root_cause",
    "fix_example",
)


def _render_hints(hints: Any) -> str:
    if not isinstance(hints, list) or not hints:
        return "BUG-BANK HINTS: none attached for this review."
    lines = [_HINT_PREAMBLE]
    for position, hint in enumerate(hints, 1):
        if not isinstance(hint, Mapping):
            continue
        fields = [
            f"{key}: {value}"
            for key, value in (
                (key, hint.get(key)) for key in _HINT_FIELDS
            )
            if isinstance(value, str) and value.strip()
        ]
        if fields:
            lines.append(f"{position}. " + "; ".join(fields))
    return "\n".join(lines)


def build_finding_prompt(job: Mapping[str, Any]) -> str:
    """Build the hard review prompt for one job: rules, diff, hint-only bank."""
    diff = str(job.get("diff_context") or "")
    sections = [
        _PROMPT_RULES,
        "PULL-REQUEST DIFF:\n" + (diff if diff.strip() else "(no diff attached)"),
        _render_hints(job.get("bug_bank_hints")),
        _OUTPUT_FORMAT,
    ]
    return "\n\n".join(sections)

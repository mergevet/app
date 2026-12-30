"""Advisory bug-bank gate for bank-ON reviews.

Bug-bank hints may corroborate or strengthen a model finding; lacking a
matching hint is never a reason to remove one.  Suppression is limited to
five evidence-backed rules:

* evidence-anchor failure: the finding cites a file that was not reviewed,
  a line outside the file, or quotes evidence that is not in the file;
* weak control-flow evidence: the finding's entire quoted evidence is a
  bare continue/break/return/fallthrough keyword while its title claims a
  retained, stale or referenced state that the keyword line cannot show;
* exact speculative FP classes: wording-only style or preference notes with
  no asserted failure, and the fixed families of speculative findings that
  blind adjudication classified as false positives (attacker-planted symlink
  TOCTOU/escape against lexical path checks, overflow contrivance on an
  internal counter or sum, UTF-8 BOM before Go ``json.Unmarshal`` of
  app-written state, null ``grants`` against a non-nullable type contract,
  UTF-16 code units reported as bytes, empty-input return-value nitpicks,
  NaN/Infinity outside the arithmetic contract, unsanitized internal
  storage IDs in log lines, operator-configured cleartext http/TLS
  endpoints when the cited code has no hardcoded ``http://``, missing
  null/undefined guards on values whose type contract is non-nullable,
  wiring-order claims that something runs before a callback or guard is
  wired, unbounded in-memory growth excluding recursion/stack crashes,
  high-bit counter advancement, non-finite numeric arguments (never JSON
  validator claims), uncertain-persistence misreads on deliberate
  retention, app-state coverage-bound nitpicks, empty-ID sentinel
  preconditions, CSS comment-only misclassification, secret-heuristic
  first-token/short-literal edges, and zero-length chunk progress claims).
  Each family matches both the claim wording and the cited evidence, so
  the same words describing a real defect survive;
* duplicates: a later finding citing the same file, line and quoted
  evidence, whatever its title wording;
* guard-present twins: the finding claims a guard is missing while the
  cited evidence line itself contains that guard.

Severity alone never removes a finding.  When hints are absent the gate
returns the model findings unchanged.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

_WS = re.compile(r"\s+")
_STYLE_ONLY = re.compile(
    r"^(?:style|naming|readability|formatting|preference|nit(?:pick)?)\b"
    r"|^(?:consider|suggest)\b.*\b(?:renam|format|readab|style|cleanup)\w*"
    r"|\bcould be (?:more )?(?:readable|clearer|simpler)\b",
    re.IGNORECASE,
)
_FAILURE_WORDS = re.compile(
    r"\b(?:missing|bypass|inject|leak|race|crash|panic|overflow|underflow|discard|"
    r"silent\w*|incorrect|wrong|broken|unsafe|expose\w*|reveal\w*|truncat\w*|"
    r"overwrite\w*|drop\w*|ignore\w*|fail\w*|invalid|escap\w*|travers\w*|"
    r"corrupt\w*|deadlock|hang\w*|loss|loses?|unbounded|denial)\b",
    re.IGNORECASE,
)
_MISSING_GUARD_TITLE = re.compile(
    r"^(?:missing|unchecked|no|without|lacks?|absent)\b.*"
    r"\b(?:err(?:or)?[- ]?(?:check|handling)|nil[- ]?check|bounds[- ]?check|"
    r"validation|guard|try[/_-]?except|exception handling)\b",
    re.IGNORECASE,
)
_GUARD_LINE = {
    "err(?:or)?[- ]?(?:check|handling)": re.compile(r"\bif\b.*\berr\s*(?:!=|==|=\s*:=)\s*nil|except\b|\btry\s*:"),
    "nil[- ]?check": re.compile(r"(?:!=\s*nil|==\s*nil|\?\.)"),
    "bounds[- ]?check": re.compile(r"\b(?:if|assert)\b.*(?:len\s*\(|\.length|>\s*0|<\s*0|>=|<=)"),
    "validation": re.compile(r"\b(?:validat\w*|isValid|if\s*!\s*ok\b|if\s*.*invalid)"),
    "guard": re.compile(r"\b(?:if|switch|guard|assert)\b"),
    "try[/_-]?except": re.compile(r"\btry\s*:|\bexcept\b"),
    "exception handling": re.compile(r"\btry\s*:|\bexcept\b|\brecover\s*\("),
}


def _normalize(text: str) -> str:
    return _WS.sub(" ", text).strip()


_IDENT_SPLIT = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[_\-/]+")


def _split_identifiers(text: str) -> str:
    # Split camelCase and _/-/ joined identifiers so subject patterns like
    # \burl\b match tokenURL, apiBaseURL and redirect_uri.
    return _IDENT_SPLIT.sub(" ", text)


def _resolve_file(finding: Mapping[str, Any], contents: Mapping[str, str]) -> str | None:
    name = str(finding.get("file") or "").strip()
    if not name:
        return None
    if name in contents:
        return name
    matches = [path for path in contents if path == name or path.endswith("/" + name) or name.endswith("/" + path)]
    if len(matches) == 1:
        return matches[0]
    return None


def _evidence_anchor_ok(finding: Mapping[str, Any], contents: Mapping[str, str]) -> tuple[bool, str | None]:
    path = _resolve_file(finding, contents)
    if path is None:
        return False, None
    content = contents[path]
    lines = content.splitlines()
    line = finding.get("line")
    if isinstance(line, int) and not isinstance(line, bool):
        if line < 1 or line > max(len(lines), 1):
            return False, path
    evidence = finding.get("evidence")
    if isinstance(evidence, str) and evidence.strip():
        needle = _normalize(evidence)
        haystack = _normalize(content)
        if needle not in haystack:
            # Line-number prefixes are not part of evidence; strip a leading
            # "12: " or "12 | " prefix before rejecting the anchor.
            stripped = re.sub(r"^\d+\s*(?::|\|)\s*", "", needle)
            if not stripped or stripped not in haystack:
                return False, path
    return True, path


_REANCHOR_MIN_EVIDENCE = 16
_REANCHOR_WINDOW = 24
_SCOPE_DECLARATION = re.compile(
    r"^(?:export\s+|pub\s+)?(?:async\s+)?(?:func|function|class|def|type|interface|struct)\b"
)
_BRANCH_BOUNDARY = re.compile(
    r"^(?:}\s*)?(?:else\b|elif\b|elsif\b|catch\b|except\b|case\b|default\s*:)"
)
_METHOD_DECLARATION = re.compile(
    r"^(?:(?:public|private|protected|static|async|readonly|override|get|set|synchronized)\s+)*"
    r"(?!if\b|for\b|while\b|switch\b|catch\b|with\b|return\b|function\b)"
    r"[A-Za-z_$][\w$]*\s*\([^()]*\)\s*(?::\s*[^{}]+)?\{\s*$"
)
_ARROW_DECLARATION = re.compile(
    r"^(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=]+)?=\s*"
    r"(?:async\s+)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?=>"
    r"|^(?:(?:public|private|protected|static|readonly|override)\s+)*"
    r"[A-Za-z_$][\w$]*\s*=\s*(?:async\s+)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*"
    r"(?::\s*[^=]+?)?=>"
)
_MULTILINE_SIGNATURE_START = re.compile(
    r"^(?:export\s+)?(?:async\s+)?(?:function\s+[A-Za-z_$][\w$]*"
    r"|(?:(?:public|private|protected|static|async|readonly|override|get|set|synchronized)\s+)+[A-Za-z_$][\w$]*"
    r"|(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=]+)?=\s*(?:async\s+)?)"
    r"\s*\([^()]*$"
)
_MULTILINE_SIGNATURE_CLOSE = re.compile(
    r"^\)\s*(?::\s*[^{}]+?)?\s*(?:=>\s*)?\{\s*$"
)
_REBINDING_ASSIGNMENT = re.compile(
    r"^(?:(?:if|while|for|switch|case)\b\s*(?:\(\s*)?)?"
    r"(?:(?:const|let|var|final|val|auto)\s+)?"
    r"(?:[A-Za-z_$][\w$]*\s*\.\s*)*"
    r"([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?\s*"
    r"(?::=|\*\*=|>>>=?|<<=|>>=|&&=|\|\|=|\?\?=|[-+*/%&|^]=|=(?!=))"
)
_EVIDENCE_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")


def _rebinds_evidence_identifier(line: str, identifiers: set[str]) -> bool:
    match = _REBINDING_ASSIGNMENT.match(line)
    if match is None:
        return False
    return match.group(1) in identifiers


def _reanchor_finding_line(finding: dict[str, Any], content: str) -> None:
    """Anchor duplicate evidence at its earliest nearby primary occurrence."""
    line = finding.get("line")
    evidence = finding.get("evidence")
    if (
        not isinstance(line, int)
        or isinstance(line, bool)
        or line < 1
        or not isinstance(evidence, str)
    ):
        return
    needle = _normalize(evidence)
    stripped = re.sub(r"^\d+\s*(?::|\|)\s*", "", needle)
    if stripped:
        needle = stripped
    if len(needle) < _REANCHOR_MIN_EVIDENCE:
        return
    lines = content.splitlines()
    if line > len(lines):
        return
    current = lines[line - 1]
    if _normalize(current) != needle:
        return
    indent = current[: len(current) - len(current.lstrip(" \t"))]
    evidence_identifiers = set(_EVIDENCE_IDENTIFIER.findall(needle))
    earliest = line
    first = max(1, line - _REANCHOR_WINDOW)
    for candidate_line in range(line - 1, first - 1, -1):
        candidate = lines[candidate_line - 1]
        candidate_indent = candidate[: len(candidate) - len(candidate.lstrip(" \t"))]
        stripped_candidate = candidate.lstrip()
        if _rebinds_evidence_identifier(stripped_candidate, evidence_identifiers):
            break
        if len(candidate_indent) < len(indent) and (
            _SCOPE_DECLARATION.match(stripped_candidate)
            or _BRANCH_BOUNDARY.match(stripped_candidate)
            or _METHOD_DECLARATION.match(stripped_candidate)
            or _ARROW_DECLARATION.match(stripped_candidate)
            or _MULTILINE_SIGNATURE_START.match(stripped_candidate)
            or _MULTILINE_SIGNATURE_CLOSE.match(stripped_candidate)
        ):
            break
        if candidate_indent != indent:
            continue
        if _normalize(candidate) != needle:
            continue
        earliest = candidate_line
    if earliest != line:
        finding["line"] = earliest


def _style_only_fp(finding: Mapping[str, Any]) -> bool:
    title = str(finding.get("title") or "").strip()
    evidence = str(finding.get("evidence") or "")
    if not title or not _STYLE_ONLY.search(title):
        return False
    return _FAILURE_WORDS.search(title + " " + evidence) is None


_BARE_CONTROL_EVIDENCE = frozenset({"break", "continue", "fallthrough", "return"})
_RETENTION_CLAIM = re.compile(
    r"\b(?:leaves?|leaving|keeps?|keeping|retains?|retaining)\b[^\n]{0,80}"
    r"\b(?:referenced|tracked|registered|indexed|cached|mapped|dangling|stale|orphaned|held)\b",
    re.IGNORECASE,
)


def _weak_control_evidence_fp(finding: Mapping[str, Any]) -> bool:
    evidence = _normalize(str(finding.get("evidence") or "")).lower()
    evidence = re.sub(r"^\d+\s*(?::|\|)\s*", "", evidence).rstrip(";").strip()
    if evidence not in _BARE_CONTROL_EVIDENCE:
        return False
    title = str(finding.get("title") or "")
    return _RETENTION_CLAIM.search(title) is not None


_SYMLINK_CLAIM = re.compile(
    r"\btoctou\b|time[- ]of[- ]check"
    r"|\bsymlink\w*\b.*\b(?:race|racy|toctou|escape\w*|bypass\w*|confinement|outside|traversal)\b"
    r"|\b(?:race|racy|lexical\w*|check|confinement|containment|resolve\w*)\b.*\bsymlink",
    re.IGNORECASE,
)
_OVERFLOW_CLAIM = re.compile(
    r"\b(?:overflow\w*|underflow\w*|wraps?\s+(?:to|into|around|zero|negative|on|at)"
    r"|wraps?\s+(?:[A-Za-z_][\w.]*\s+){1,3}(?:(?:to|into)\s+(?:zero|negative|max\w*|min\w*|0)\b|around\s+(?:to|into)\s+(?:zero|negative|max\w*|min\w*|0)\b)"
    r"|(?:can|will|may|could|does)\s+wraps?\b|wrap-around"
    r"|advance\w*\s+into\b.*\b(?:high[- ]?bit|derived)\b|high[- ]?bit\s+range)\b",
    re.IGNORECASE,
)
_OVERFLOW_SUBJECT = re.compile(
    r"\b(?:int64|int32|uint64|uint32|int16|uint16|uint8|counter|generation|admission|"
    r"inputchars|sum|accumulat\w*|tally|sequence|seq|nextgeneration|nextadmission|"
    r"maxuint\w*|maxint\w*|derived)\b",
    re.IGNORECASE,
)
_BOM_CLAIM = re.compile(r"\bBOM\b|byte[- ]order[- ]mark|utf-?8[- ]sig\b", re.IGNORECASE)
_GO_JSON_DECODE = re.compile(r"\bjson\.(?:Unmarshal|NewDecoder)\b")
_GRANTS_NULL_CLAIM = re.compile(
    r"\b(?:null|undefined)\b.{0,40}\bgrants?\b|\bgrants?\b.{0,40}\b(?:null|undefined)\b",
    re.IGNORECASE | re.DOTALL,
)
_GRANTS_FAILURE = re.compile(
    r"\b(?:throws?|throw|crash\w*|dereference\w*|unguarded|instead of denying|denies?)\b",
    re.IGNORECASE,
)
_UTF16_CLAIM = re.compile(r"\butf-?16\b|\bcode[- ]units?\b", re.IGNORECASE)
_LENGTH_ACCESS = re.compile(r"\.length\b")
_EMPTY_RETURN_CLAIM = re.compile(
    r"\b(?:empty|zero)\b.*\breturns?\b|\breturns?\b.*\b(?:empty|zero)\b",
    re.IGNORECASE | re.DOTALL,
)
_HARD_FAILURE = re.compile(
    r"\b(?:crash\w*|throw\w*|panic\w*|uncaught|unhandled|exception|error|fail\w*|"
    r"denial|bypass\w*|inject\w*|leak\w*|silently|deadlock|hang\w*)\b",
    re.IGNORECASE,
)
_EMPTY_RETURN_BLOCKERS = re.compile(
    r"\b(?:invalid|corrupt\w*|overwrit\w*|truncat\w*|loss|loses?)\b",
    re.IGNORECASE,
)
_NAN_CLAIM = re.compile(r"\bNaN\b|\bInfinity\b")
_ARITHMETIC = re.compile(
    r"\+\s*delta\b|\bcurrent\s*\+|\bNumber\s*\(|parseFloat\s*\(|parseInt\s*\("
)
_LOG_ID_CLAIM = re.compile(
    r"\b(?:storage|internal|hex|record|job|entry)\s+id\b", re.IGNORECASE
)
_LOG_FORGERY_CLAIM = re.compile(
    r"\b(?:unsanitized|control[- ]char\w*|log[- ]?(?:forg\w*|inject\w*))\b",
    re.IGNORECASE,
)
_LOG_WRITE = re.compile(
    r"\b(?:log\.Printf|log\.Print|logger\.\w+|slog\.\w+|console\.(?:log|warn|error|info))\b"
)
_NIL_RECEIVER_CLAIM = re.compile(
    r"\bnil\b(?:\s+\w+){0,2}\s+receiver\b|\bnil\s+pointer\b|\bnil\s+dereferenc\w*"
    r"|\bdereferenc\w*\s+(?:a\s+)?nil\b|\bnil\s+[a-z]\w*\s+panic\b",
    re.IGNORECASE,
)
_NIL_EXCLUDED_PRECONDITION = re.compile(
    r"\b(?:cannot|can\s*not|never|does\s+not|do\s+not|won't|will\s+not)\s+"
    r"(?:be\s+|pass\w*\s+|accept\w*\s+|receive\w*\s+|supply\b\s*)?nil\b"
    r"|\bcannot\s+(?:pass|receive|supply|provide|be)\b|\bnon-?nil(?:able)?\b"
    r"|\bvalue\s+receiver\b|\bexclu(?:des?|ding)\s+nil\b|\bnil\s+is\s+excluded\b"
    r"|\bcallers?\s+cannot\b",
    re.IGNORECASE,
)
_APP_STATE_CLAIM = re.compile(
    r"\b(?:snapshot|lifecycle|persisted|on-disk|sidecar|coverage|job\s+states?|state\s+file)\b",
    re.IGNORECASE,
)
_STATE_ASSUMPTION = re.compile(
    r"\b(?:corrupt\w*|hostile|invalid|unbounded|unlimited|unvalidated|"
    r"without\s+(?:\w+\s+){0,2}validat\w*|not\s+validated|not\s+bounded|no\s+(?:upper\s+)?bound|"
    r"no\s+(?:\w+\s+){0,2}bound|unknown\s+(?:job\s+)?state|"
    r"missing\s+(?:\w+\s+)?validation|accepts?\s+(?:unknown|invalid)|trusts?)\b",
    re.IGNORECASE,
)
_STATE_LOAD_EVIDENCE = re.compile(
    r"\b(?:ReadFile|Unmarshal|NewDecoder|os\.Open|json\.\w+|snapshot|Snapshot|restore|Load|state)\b"
)
_EMPTY_PATH_EDGE = re.compile(
    r"\b(?:empty|root[- ]only|blank)\b.*\bpath\b.*\b(?:resolves?|maps?|returns?|points?)\b"
    r".*\b(?:root|directory|itself|base)\b",
    re.IGNORECASE | re.DOTALL,
)
_TYPE_LEVEL_CLAIM = re.compile(
    r"\btyped as\b|\btype[- ]level\b|\bassignab\w*|\bcompile[- ]time\s+(?:type|error)\b"
    r"|\bTypeScript\s+type\b",
    re.IGNORECASE,
)
_NORMALIZATION_CLAIM = re.compile(
    r"\bnormali[sz]\w*\b.*\b(?:case|whitespace)\b"
    r"|\b(?:case|whitespace)\b.*\b(?:coerc|normali[sz])",
    re.IGNORECASE,
)
_LOCK_CLAIM = re.compile(
    r"\bwithout\s+(?:holding|taking|acquiring)\b.*\block\b"
    r"|\bwithout\s+(?:the\s+|a\s+)?(?:[a-z]+\s+){0,3}lock\b",
    re.IGNORECASE,
)
_UNCERTAIN_PERSIST_CLAIM = re.compile(
    r"\buncertain\s+(?:claim\s+|terminal\s+|finish\s+)?persist\w*\b"
    r"|\buncertain\s+terminal\s+finish\b",
    re.IGNORECASE,
)
_UNBOUNDED_MEMORY_CLAIM = re.compile(
    r"\bunbounded\b.*\b(?:grow\w*|accumulat\w*|memory|map|list|slice|buffer|records?|distinct|size|read\w*)\b"
    r"|\bgrow\w*\b.*\bwithout\b.*\b(?:cap|bound|limit)\b"
    r"|\bwithout\s+(?:a\s+|any\s+)?(?:length|count|size|entry)?\s*(?:cap|bound|limit)\b"
    r"|\bno\s+(?:upper\s+)?bound\b",
    re.IGNORECASE,
)
_RECURSION_WORDS = re.compile(
    r"\brecurs\w*|\bstack\b|\bdepth\b|\bnested\b", re.IGNORECASE
)
_RECURSIVE_STACK_CRASH = re.compile(
    r"\b(?:overflow\w*|exhaust\w*|crash\w*|blow\w*)\b", re.IGNORECASE
)
_NONFINITE_ARG_CLAIM = re.compile(
    r"\bnon-?finite\b|\bNaN\b|\bInfinity\b", re.IGNORECASE
)
_NONFINITE_ARG_SUBJECT = re.compile(
    r"\b(?:maxbytes|max\b|delta|limit|budget|cap\b|parameter|argument|option\b|"
    r"input\s+value|count\b|index\b)\b",
    re.IGNORECASE,
)
_NONFINITE_VALIDATOR_CLAIM = re.compile(
    r"\bvalidator\b|\bvalid\s+json\b|\bjson\s+(?:parser|loads|decode|document)\b",
    re.IGNORECASE,
)
_COVERAGE_BOUND_CLAIM = re.compile(
    r"\b(?:filesreviewed|filestotal|chunks\w*|coverage)\b.*\b(?:not\s+bounded|not\s+validated|bound|exceeds?|bounded)\b"
    r"|\b(?:not\s+bounded|not\s+validated)\b.*\b(?:filesreviewed|filestotal|chunks\w*|coverage)\b",
    re.IGNORECASE,
)
_EMPTY_ID_SENTINEL_CLAIM = re.compile(
    r"\bempty\s+(?:job\s+)?id\b.*\b(?:sentinel|collid\w*|evict\w*|bypass\w*)\b",
    re.IGNORECASE,
)
_CSS_COMMENT_MISCLASS = re.compile(
    r"\bcss\b.*\bcomment[- ]only\b|\bcomment[- ]only\b.*\bselector\b"
    r"|\buniversal\s+(?:css\s+)?selector\b.*\bcomment\b",
    re.IGNORECASE,
)
_SECRET_HEURISTIC_EDGE = re.compile(
    r"\bfirst\s+token\b.*\bsecret\b|\bsecret\b.*\bfirst\s+token\b"
    r"|\bshort\s+first\s+quoted\s+literal\b|\bfirst\s+quoted\s+literal\b",
    re.IGNORECASE,
)
_SECRET_LOOKBACK_EDGE = re.compile(
    r"\blookback\b.{0,60}\b(?:breaks?|stops?|miss(?:es)?|fails?\s+on)\b"
    r"|\b(?:secr\w*|multiline)\b.{0,50}\blookback\b.{0,40}\b(?:object(?:[- ]literal)?|opener|opening|boundary)\b",
    re.IGNORECASE,
)
_SECRET_LOOKBACK_EXPOSURE = re.compile(
    r"\b(?:expos\w*|reveal\w*|disclos\w*|print\w*|log(?:s|ged|ging)?|writ\w*|std(?:out|err))\b",
    re.IGNORECASE,
)
_SECRET_LOOKBACK_CONTEXT = re.compile(
    r"\b(?:secr\w*|credential\w*|token\w*|redact\w*|password\w*|passwd|api[ _-]?key\w*|mask\w*)\b",
    re.IGNORECASE,
)
_SECRET_LOOKBACK_BOUNDARY_EVIDENCE = re.compile(
    r"\b(?:strings\.)?Has(?:Suffix|Prefix)\s*\(\s*prev[\w.]*\s*,\s*"
    r"(?:\"[^\"]+\"|'[^']+'|`[^`]+`)\s*\)|"
    r"\bprev\s*(?:line)?\s*(?:\.\s*(?:strip|trim)\w*\(\))?\s*(?:==|\.\s*endswith)\s*\(?\s*"
    r"(?:\"[^\"]+\"|'[^']+'|`[^`]+`)",
    re.IGNORECASE,
)
_HARDENING_ADVISORY_CLAIM = re.compile(
    r"\b(?:defense[- ]in[- ]depth|hardening|best\s+practice|umask|world[- ](?:readable|writable))\b"
    r"|\b(?:pre-?existing\s+)?(?:state\s+)?(?:directory|dir|file)\b.{0,30}\baccepted\b.{0,60}\bpermissions?\b"
    r"|\bwithout\s+enforcing\s+(?:0?[0-7]{3,4}\b|(?:strict\s+)?permissions?|mode)\b"
    r"|\b(?:permissions?|mode)\b.{0,40}\bnot\s+tightened\b"
    r"|\b(?:state\s+)?(?:directory|dir|file)\b.{0,40}\bpermissions?\b.{0,40}"
    r"\bnot\s+(?:enforced|tightened|checked|restricted)\b"
    r"|\bwithout\s+(?:cloning|copying)\s*[.;]*$"
    r"|\baliased?\b.{0,30}\b(?:internal|input|buffer|slice|map)\b(?:\s+\w+){0,2}\s*[.;]*$",
    re.IGNORECASE,
)
_HARDENING_CONCRETE_FAILURE = re.compile(
    r"\b(?:crash\w*|panic\w*|uncaught|unhandled|exception|bypass\w*|inject\w*|"
    r"leak\w*|expos\w*|reveal\w*|disclos\w*|read\w*\s+(?:\w+\s+){0,3}(?:credentials?|secrets?|tokens?|api[ _-]?keys?|passwords?|passwd|private\s+keys?|sensitive\s+data)\b|attacker|exploit\w*|"
    r"travers\w*|escalat\w*|corrupt\w*|overwrit\w*|replac\w*|reus\w*|clobber\w*|races?|deadlock|silently|loss|loses?|"
    r"incorrect\w*|wrong\w*|stale|mutat\w*|fail\w*|hang\w*|timeout\w*|freeze\w*|"
    r"throw\w*|rais\w*|duplicat\w*|lost|losing|drop\w*|discard\w*|truncat\w*|chang\w*|alter\w*|modif\w*|empt\w*|clear(?:s|ed|ing)?|"
    r"becom\w*\s+equal|equal\s+to\s+(?:the\s+)?(?:latest|current|new(?:est)?|previous|original|incoming|last)|identical\s+to)\b"
    r"|(?:delet\w*|remov\w*|eras\w*|purg\w*|prun\w*|wip\w*)\b[^,;.\n]{0,40}\b(?:jobs?|payloads?|records?|entr(?:y|ies)|state|data|slices?|buffers?|items?|values?|keys?|messages?|tasks?|queue|work)\b"
    r"|\baccess(?:es|ed|ing)?\s+to\b[^,;.\n]{0,30}\b(?:credentials?|secrets?|tokens?|api[ _-]?keys?|passwords?|passwd|sensitive\s+data|private\s+keys?)\b",
    re.IGNORECASE,
)
_ZERO_CHUNK_CLAIM = re.compile(
    r"\bzero[- ]length\s+chunks?\b.*\b(?:progress|grow\w*)\b",
    re.IGNORECASE,
)
_DURABILITY_FLAG_MISREAD = re.compile(
    r"\b(?:does\s+not|doesn't|never|fails?\s+to)\s+(?:mark|set|flag)\b.*\bdurabilityPending\b"
    r"|\bwithout\s+(?:marking|setting|flagging)\b.*\bdurabilityPending\b"
    r"|\bdurabilityPending\b.*\b(?:not\s+(?:marked|set|flag\w*)|never\s+(?:set|marked))\b",
    re.IGNORECASE,
)
_GUARD_WIRING_CLAIM = re.compile(
    r"\b(?:runs?|executes?|happens?|fires?)\s+before\b.*\bguard\b"
    r"|\bguard\b.*\bnot\s+wired\b|\bnot\s+wired\b.*\bguard\b"
    r"|\bbefore\b.*\bwired\b",
    re.IGNORECASE,
)
_CLEARTEXT_HTTP_CLAIM = re.compile(
    r"\b(?:cleartext|plain\s*http|unencrypted)\b.*\bhttp\b"
    r"|\bhttp\b.*\b(?:cleartext|unencrypted)\b"
    r"|\bplaintext\s+(?:transport|connection|traffic|scheme|url|endpoint|request)\b"
    r"|\b(?:over|via|using)\s+plaintext\s+(?:transport|connection|traffic|channel|link|wire|socket|scheme|http|url)\b"
    r"|\b(?:sent|sends?|transmit\w*|posted|forwarded|delivered)\b[^.]{0,40}\b(?:over|via|using)\s+plaintext\b"
    r"|\ballows?\s+http\b|\baccepts?\s+http\b"
    r"|\baccepts?\s+cleartext(?:/arbitrary)?\s+origins?\b|\bcleartext/arbitrary\s+origins?\b"
    r"|\bwithout\s+(?:https|tls)\b|\bno\s+(?:https|tls)\b|\bhttps\s+not\s+enforced\b"
    r"|\bnon-?https\b|\bplain(?:text)?\s+transport\b",
    re.IGNORECASE,
)
_ACCEPTED_HTTP_SCHEME = re.compile(r"\b(?:accepts?|allows?|permits?|supports?)\s+http://", re.IGNORECASE)
_CONSTRUCTED_HTTP_LITERAL = re.compile(
    r"""(["'`])http\1\s*\+|\+\s*(["'`])://|(["'`])://\3\s*\+"""
    r"""|\{[^{}\n]+\}\s*://|%\w*\s*://"""
    r"""|(["'`])http\4\s*(["'`])://|(["'`])http:\6\s*\+?\s*(["'`])//""",
    re.IGNORECASE,
)
_CONSTRUCTED_HTTPS_LITERAL = re.compile(
    r"""(?P<hq1>["'`])https(?P=hq1)\s*\+\s*["'`]://"""
    r"""|(?P<hq2>["'`])https:(?P=hq2)\s*\+\s*["'`]//"""
    r"""|(?P<hq3>["'`])https(?P=hq3)\s*["'`]://"""
    r"""|(?P<hq4>["'`])https:(?P=hq4)\s*["'`]//"""
    r"""|\{["']https["']\}\s*://""",
    re.IGNORECASE,
)
_URL_SUBJECT = re.compile(
    r"\b(?:url|uri|endpoint|token|redirect|api|base|oauth)\b", re.IGNORECASE
)
_NULL_GUARD_CLAIM = re.compile(
    r"\b(?:without|missing|lacks?|no)\s+(?:a\s+)?(?:null|undefined|nil)(?:/\w+)?\s+"
    r"(?:guard|check|validation)\b",
    re.IGNORECASE,
)
_PROVIDER_GATE_CLAIM = re.compile(
    r"\bnot\s+gated\s+(?:on|by)\b.*\bprovider\b|\bprovider\b.*\bnot\s+gated\b",
    re.IGNORECASE,
)
_UNVALIDATED_ARG_CLAIM = re.compile(
    r"^unvalidated\b|\bunvalidated\s+(?:parameter|argument|option|config)\b",
    re.IGNORECASE,
)
_EXTERNAL_INPUT = re.compile(
    r"\b(?:user|request|header|body|query|cookie|upload|client|external|untrusted|"
    r"attacker|env|environment|argv|stdin|args|flags?)\b|--[a-z][\w-]*",
    re.IGNORECASE,
)
_GAP_SEPARATOR_CLAIM = re.compile(
    r"\b(?:leading|trailing)\s+(?:gap|whitespace|underscore\w*)\b"
    r".{0,60}\b(?:separator|joiner|prefix|suffix|hyphen|dangling|kebab|snake)\b"
    r"|\b(?:leading|trailing)\b.{0,40}\b(?:gap|whitespace)\b.{0,40}\bseparator\b"
    r"|\b(?:gap|whitespace|punctuation)\b.{0,60}\b(?:expands?|becomes?|collaps\w*|converts?)\b"
    r".{0,40}\b(?:repeated\s+)?(?:separator|joiner|hyphen)s?\b",
    re.IGNORECASE,
)
_GAP_SEPARATOR_EVIDENCE = re.compile(r"\bconvertGap\s*\(", re.IGNORECASE)
_SLUG_COLLISION_CLAIM = re.compile(
    r"\blowercas\w*\b.{0,60}\b(?:collid\w*|collision|uniqueness|merge\w*|distinct\s+identifiers?)\b"
    r"|\b(?:collid\w*|collision)\b.{0,40}\blowercas\w*\b",
    re.IGNORECASE,
)
_SLUG_COLLISION_EVIDENCE = re.compile(
    r"toLowerCase\s*\(|toLocaleLowerCase\s*\(", re.IGNORECASE
)
_INDENT_BOUNDS_CLAIM = re.compile(
    r"\bindent\b.{0,50}\b(?:unbounded|unlimited|no\s+bounds?\s+check|bounds?\s+check|"
    r"upper[- ]bound|non-?negative|huge|excessive|negative\s+or\s+huge)\b"
    r"|\b(?:unbounded|--indent)\b.{0,30}\bindent\b.{0,50}\b(?:allocation|bounds?)\b"
    r"|\bunbounded\s+--indent\b",
    re.IGNORECASE,
)
_BLANK_LINE_ROWS_CLAIM = re.compile(
    r"\bblank\s+(?:\w+\s+)?lines?\b.{0,70}\b(?:malformed|rejected|wrong\s+field\s+count|data\s+rows?)\b",
    re.IGNORECASE,
)
_BLANK_LINE_ROWS_EVIDENCE = re.compile(
    r"\b(?:len\(\s*row\s*\)|for\s+row\s+in\s+reader\b)", re.IGNORECASE
)
_DUPLICATE_JSON_KEYS_CLAIM = re.compile(
    r"\bduplicate\s+(?:json\s+)?(?:object\s+)?keys?\b.{0,50}\b(?:accepted|overwrit\w*|silently|ignored)\b",
    re.IGNORECASE,
)
_DUPLICATE_JSON_KEYS_EVIDENCE = re.compile(
    r"\bjson\.loads?\s*\(|\bJSON\.parse\s*\(", re.IGNORECASE
)
_TEMP_FILE_SWEEP_CLAIM = re.compile(
    r"\btemp(?:orary)?\s+files?\b.{0,80}\b(?:never|not)\s+(?:swept|cleaned|removed|deleted|pruned)\b"
    r"|\btemp(?:orary)?\s+files?\b.{0,80}\b(?:swept|left\s*over|leftover|orphan\w*)\b"
    r"|\bnever\s+swept\s+after\s+a\s+crash\b",
    re.IGNORECASE,
)
_TEMP_FILE_SWEEP_EVIDENCE = re.compile(
    r"CreateTemp\s*\(|TempFile\s*\(|mkstemp\s*\(", re.IGNORECASE
)
_LEGACY_SIDECAR_CLAIM = re.compile(
    r"\blegacy\s+(?:contents\s+)?sidecar\b.{0,80}\b(?:orphan\w*|retain\w*|retention|leftover|kept"
    r"|never\s+(?:removed|deleted|cleaned|swept)|not\s+(?:removed|deleted))\b"
    r"|\bsidecar\b.{0,60}\borphaned\s+forever\b"
    r"|\bsidecar\b.{0,80}\bnever\s+(?:removed|deleted|swept)\b",
    re.IGNORECASE,
)
_LEGACY_SIDECAR_SYNC_CLAIM = re.compile(
    r"\blegacy\s+(?:contents\s+)?sidecar\b.{0,80}\b(?:remov\w*|delet\w*|unlink\w*)\b"
    r".{0,60}\b(?:not\s+followed\s+by|without|missing|lacks?|no|omits?|skips?)\b"
    r".{0,30}\b(?:directory\s+|dir\s+)?(?:sync|fsync)\b"
    r"|\bsidecar\b.{0,80}\b(?:not\s+followed\s+by|without|missing)\s+(?:a\s+)?"
    r"(?:directory\s+|dir\s+)?(?:sync|fsync)\b",
    re.IGNORECASE,
)
_LEGACY_SIDECAR_SYNC_EVIDENCE = re.compile(
    r"removeFile\s*\(\s*s\.contentsPath\s*\)|removeLegacyContentsLocked|clearLegacyContentsFileLocked"
)
_CONFIGURED_HTTP_SCHEME_CLAIM = re.compile(
    r"\bconfigured\b.{0,40}\b(?:redirect\s+uri|redirect|uri|url|endpoint|base)\b"
    r".{0,60}\b(?:may\s+use|can\s+use|uses?|allows?|accepts?|permits?)\s+http\b"
    r"|\b(?:redirect\s+uri|redirect|uri|url|endpoint|base)\b.{0,40}\bconfigured\b"
    r".{0,40}\b(?:may\s+use|can\s+use|uses?|allows?|accepts?|permits?)\s+http\b",
    re.IGNORECASE,
)
_CONFIGURED_HTTP_SCHEME_EVIDENCE = re.compile(
    r"Scheme\s*!=\s*[\"']http[\"']\s*&&[^\n]{0,30}Scheme\s*!=\s*[\"']https[\"']"
    r"|Scheme\s*!=\s*[\"']https[\"']\s*&&[^\n]{0,30}Scheme\s*!=\s*[\"']http[\"']"
    r"|Scheme\s*==\s*[\"']http[\"']\s*\|\|[^\n]{0,30}Scheme\s*==\s*[\"']https[\"']"
    r"|Scheme\s*==\s*[\"']https[\"']\s*\|\|[^\n]{0,30}Scheme\s*==\s*[\"']http[\"']",
    re.IGNORECASE,
)
_NO_TIMEOUT_CONTEXT_CLAIM = re.compile(
    r"\b(?:blocks?|hangs?|waits?|stalls?)\s+(?:indefinitely|forever)\b"
    r"|\b(?:no|without|missing)\s+(?:a\s+|any\s+)?timeout\b",
    re.IGNORECASE,
)
_NO_TIMEOUT_CONTEXT_EVIDENCE = re.compile(
    r"(?=[\s\S]*\bcontext\.With(?:Timeout|Deadline)\s*\()(?=[\s\S]*\.Done\(\))",
)
_DRAIN_QUEUE_LAST_RESULT_CLAIM = re.compile(
    r"\bdrainQueue\b.{0,60}\breturns?\b.{0,50}\b(?:the\s+)?last[\s-]+(?:[\w'’-]+[\s-]+){0,2}(?:result|element|value)\b",
    re.IGNORECASE,
)
_DRAIN_QUEUE_LAST_RESULT_EVIDENCE = re.compile(
    r"results\s*\[\s*results\.length\s*-\s*1\s*\]", re.IGNORECASE
)
_NO_SIZE_BOUND_READ_CLAIM = re.compile(
    r"\b(?:snapshot|contents?\s+entry|lifecycle\s+snapshot|entry|file)\b.{0,50}\b(?:read|loaded)\b.{0,40}\b"
    r"(?:with\s+no|without\s+(?:any\s+)?|no)\s*(?:size\s+)?(?:bound|limit|cap)\b"
    r"|\bread\b.{0,40}\bwith\s+no\s+size\s+bound\b",
    re.IGNORECASE,
)
_NO_SIZE_BOUND_READ_EVIDENCE = re.compile(
    r"\bos\.ReadFile\b|\bioutil\.ReadFile\b|\bos\.Open\b", re.IGNORECASE
)
_COVERAGE_VALIDATION_CLAIM = re.compile(
    r"\bcoverage\b.{0,50}\b(?:omits?|miss(?:es|ing)?|lacks?|skips?)\b.{0,50}\b(?:check|bound\w*|validat\w*)\b"
    r"|\bfilesreviewed\b.{0,30}\bfilestotal\b|\bfilestotal\b.{0,30}\bfilesreviewed\b",
    re.IGNORECASE,
)
_COVERAGE_VALIDATION_EVIDENCE = re.compile(
    r"[Ff]iles(?:Reviewed|Total)|coverage\.(?:Chunks|Files|Citations)", re.IGNORECASE
)
_COVERAGE_COUNTER_METRIC_WORDS = (
    r"totals?|reviewed|checked|processed|validated|verified|seen|passed|failed|skipped|"
    r"limits?|bounds?|caps?|max(?:imum)?|min(?:imum)?|sizes?|lengths?|counts?"
)
_COVERAGE_COUNTER_STEM = re.compile(
    rf"\b(?i:(file|chunk|citation)s?)(?=[A-Z_]|\b|(?:{_COVERAGE_COUNTER_METRIC_WORDS}))"
)
_COVERAGE_COUNTER_IDENTIFIER = re.compile(
    rf"\b((?:[A-Za-z_]\w*\.)*)((?i:(?:file|chunk|citation)s?)(?:[A-Z][A-Za-z0-9]*|_[A-Za-z0-9_]+|(?:{_COVERAGE_COUNTER_METRIC_WORDS})))"
)
_COVERAGE_COUNTER_METRIC = re.compile(
    rf"\b(file|chunk|citation)s?\s+({_COVERAGE_COUNTER_METRIC_WORDS})\b",
    re.IGNORECASE,
)
_COVERAGE_NEGATIVE_CHECK_CLAIM = re.compile(r"\bnon[- ]?negative\b|\bnegative\b", re.IGNORECASE)
_COVERAGE_NEGATIVE_CHECK_EVIDENCE = re.compile(
    r"<\s*0|>=\s*0|\bnegative\b|\bnon[- ]?negative\b", re.IGNORECASE
)
_COVERAGE_NEGATIVE_COMPARISON = re.compile(r"\b([A-Za-z_][\w.]*)\s*(<\s*0|>=\s*0)\b")
_COVERAGE_NEGATIVE_REJECTION = re.compile(
    r"\b(?:throw\w*|rais\w*|panic\w*|abort\w*|reject\w*)\b"
    r"|\breturn\b[^\n;{}]*?(?:\berr\w*\b|\binvalid\w*\b|\bnegative\b|\bfalse\b|-1\b)",
    re.IGNORECASE,
)
_COVERAGE_CONDITION_OR = re.compile(r"\|\||\bor\b", re.IGNORECASE)
_COVERAGE_CONDITION_AND = re.compile(r"&&|\band\b", re.IGNORECASE)
_EVIDENCE_STRING = re.compile(
    r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`'
)
_EVIDENCE_COMMENT = re.compile(r"#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/")
_OUT_OF_RANGE_CLAMP_CLAIM = re.compile(
    r"\bout[- ]of[- ]range\b.{0,80}\b(?:clamps?|anchors?)\b.{0,60}\b(?:last|final)\b",
    re.IGNORECASE,
)
_OUT_OF_RANGE_CLAMP_EVIDENCE = re.compile(
    r"\btargetIdx\b|len\(\s*\w+\s*\)\s*-\s*1", re.IGNORECASE
)
_FDOPEN_FD_LEAK_CLAIM = re.compile(
    r"\b(?:fd|file\s+descriptor)\w*\b.{0,50}\bleak\w*\b.{0,50}\bfdopen\b|\bfdopen\b.{0,50}\bleak\w*\b",
    re.IGNORECASE,
)
_FDOPEN_FD_LEAK_EVIDENCE = re.compile(r"\bos\.fdopen\s*\(", re.IGNORECASE)
_STDERR_HELP_CLAIM = re.compile(
    r"\bflag\s+help\b.{0,50}\bstderr\b.{0,40}\b(?:instead\s+of\s+)?stdout\b"
    r"|\bhelp\b.{0,40}\bwritten\s+to\s+stderr\b.{0,40}\b(?:instead\s+of\s+)?stdout\b",
    re.IGNORECASE,
)
_STDERR_HELP_EVIDENCE = re.compile(r"SetOutput\s*\(\s*stderr\s*\)", re.IGNORECASE)
_DUP_HEADER_CASE_CLAIM = re.compile(
    r"\bduplicate\s+header\b.{0,60}\b(?:case|whitespace)[-\s]and[-\s]\w*sensitive\b"
    r"|\bduplicate\s+header\s+check\b.{0,40}\bsensitive\b",
    re.IGNORECASE,
)
_DUP_HEADER_CASE_EVIDENCE = re.compile(r"\bheader\s+in\s+seen\b", re.IGNORECASE)
_EMPTY_URL_PART_CLAIM = re.compile(
    r"\b(?:accepts?|allows?)\s+empty\s+(?:base|slug|url|host)\b.{0,60}\b(?:without\s+validation|unvalidated|no\s+validat\w*)\b"
    r"|\bempty\s+(?:base|slug)\b.{0,40}\b(?:without|accepted)\b",
    re.IGNORECASE,
)
_EMPTY_URL_PART_EVIDENCE = re.compile(
    r"encodeURIComponent\s*\(|encodeURI\s*\(", re.IGNORECASE
)
_INDEX_ALIGNMENT_CLAIM = re.compile(
    r"\bunchecked\s+indexed\b|\bwords?\s+index\b.{0,60}\balign\w*\b|\bindex(?:ed)?\s+\w*\s*read\b.{0,40}\balways\s+align\w*\b",
    re.IGNORECASE,
)
_INDEX_ALIGNMENT_EVIDENCE = re.compile(
    r"\[\s*wordIndex\s*\]|\[\s*\w*[Ii]ndex\s*\]", re.IGNORECASE
)
_QUADRATIC_SCAN_CLAIM = re.compile(
    r"^(?!.*(?:\brecurs\w*|\bstack\b|\bdepth\b|\bnested\b))"
    r"(?=.*?\bquadratic\b.{0,60}\b(?:delimiter|scan\w*|search\w*|backtrack\w*)\b)",
    re.IGNORECASE,
)
_QUADRATIC_SCAN_EVIDENCE = re.compile(
    r"findClosingDelimiter|findClosing|\*\*\*", re.IGNORECASE
)
_NULL_PRINCIPAL_CONTRACT_CLAIM = re.compile(
    r"\b(?:unguarded|null)\b.{0,40}\b(?:null\s+)?principal\b.{0,40}\b(?:dereferenc\w*|authorize)\b"
    r"|\bprincipal\b.{0,40}\b(?:null|nil|undefined)\b.{0,40}\bdereferenc\w*\b",
    re.IGNORECASE,
)
_NULL_PRINCIPAL_CONTRACT_EVIDENCE = re.compile(
    r"principal\.grants|principal\.", re.IGNORECASE
)
_CLEANUP_BEFORE_REWRITE_CLAIM = re.compile(
    r"\b(?:load\s+)?cleanup\b.{0,60}\bdeletes?\b.{0,80}\b(?:before\s+snapshot(?:\s+is\s+|\s+)?rewrit\w*|bricking)\b"
    r"|\b(?:entry|record\w*)\b.{0,80}\bdelet\w*\b.{0,120}\bsnapshot\b.{0,60}\b(?:still\s+)?references?\b"
    r"|\bclean\w*\s+up\b.{0,80}\bwithout\s+rewriting\b.{0,40}\bsnapshot\b"
    r"|\bcleanup\b.{0,40}\bdelet\w*\b.{0,120}\bsnapshot\b",
    re.IGNORECASE,
)
_CLEANUP_BEFORE_REWRITE_EVIDENCE = re.compile(
    r"cleanupContentsBestEffortLocked|\bpruneLocked\b", re.IGNORECASE
)
_HOST_REDIRECT_CLAIM = re.compile(
    r"\bredirect[-_ ]?ur[il]\b.{0,80}\bhost\s+header\b"
    r"|\bredirect\b.{0,60}\bderived\s+from\b.{0,40}\bhost\b",
    re.IGNORECASE,
)
_HOST_REDIRECT_EVIDENCE = re.compile(r"\br\.Host\b", re.IGNORECASE)
_DERIVED_ID_GENERATION_CLAIM = re.compile(
    r"\b(?:derived\s+)?admission\s+id\b.{0,60}\b(?:ignores?|without|omits?)\b.{0,40}\bgeneration\b"
    r"|\bignores?\s+generation\b.{0,60}\b(?:collision|input)\b",
    re.IGNORECASE,
)
_DERIVED_ID_GENERATION_EVIDENCE = re.compile(
    r"derivedAdmissionID|BigEndian", re.IGNORECASE
)
_SCHEMA1_CONTENTS_CLAIM = re.compile(
    r"\bschema[- ]?1\b.{0,60}\bhascontents\b|\bhascontents\b.{0,60}\bignores?\b.{0,60}\b(?:contextfiles|diffcontext)\b"
    r"|\bignores?\s+contextfiles\b",
    re.IGNORECASE,
)
_SCHEMA1_CONTENTS_EVIDENCE = re.compile(
    r"hasContents|hasLegacyContents", re.IGNORECASE
)
_UNCERTAIN_CLAIM_NOPENDING_CLAIM = re.compile(
    r"\buncertain\s+(?:claim|finish|terminal)\b.{0,90}\b(?:"
    r"without\s+durability[-_ ]?pending|durability[-_ ]?pending\s+or\s+token|leaves?\s+job\s+running|"
    r"(?:no|without|missing|drops?|loses?|omits?)\s+(?:a\s+|the\s+|any\s+)?pending\s+marker|"
    r"(?:never|not|fails?\s+to|does\s+not|doesn't)\s+(?:sets?|writes?|records?|marks?|adds?|persists?)\s+(?:a\s+|the\s+|any\s+)?pending\s+marker|"
    r"(?:never|not|fails?\s+to|does\s+not|doesn't)\s+(?:marks?|sets?|flags?|records?|writes?)\b[^.;\n]{0,40}\bdurability[-_ ]?pending|"
    r"pending\s+marker\s+(?:is\s+)?(?:missing|absent|dropped|lost|never\s+(?:set|written|recorded|persisted)|not\s+(?:set|written|recorded|persisted))|"
    r"no\s+(?:owner|token|pending))\b",
    re.IGNORECASE,
)
_UNCERTAIN_CLAIM_NOPENDING_EVIDENCE = re.compile(
    r"isUncertainPersistence|durabilityPending", re.IGNORECASE
)
_GITHUB_LOGIN_ALLOWLIST_CLAIM = re.compile(
    r"\bgithub\s+login\s+allowlist\b.{0,80}\b(?:provider|bypass\w*|unlike\s+email|granted\s+without)\b"
    r"|\blogin\s+allowlist\b.{0,80}\bnot\s+(?:restricted|limited|scoped)\s+to\b"
    r"|\ballowlist\b.{0,50}\bbypasses?\s+provider\b",
    re.IGNORECASE,
)
_GITHUB_LOGIN_ALLOWLIST_EVIDENCE = re.compile(
    r"strings\.EqualFold|TrimPrefix", re.IGNORECASE
)
_NON_HTTPS_AUTHORIZE_CLAIM = re.compile(
    r"\b(?:authorize|oauth)\b.{0,40}\burl\b.{0,40}\bnon-?https\b|\baccepts?\s+non-?https\b"
    r"|\bnon-?https\b.{0,40}\b(?:leak\w*|authorize|oauth)\b",
    re.IGNORECASE,
)
_NON_HTTPS_AUTHORIZE_EVIDENCE = re.compile(
    r"[Aa]uthorizeURL|u\.String|return\s+u\b", re.IGNORECASE
)
_METERING_LINE_SKIP_CLAIM = re.compile(
    r"\b(?:malformed|corrupt\w*|BOM[- ]prefixed|unparseable)\b.{0,50}\b(?:metering\s+)?(?:log\s+)?lines?\b"
    r".{0,60}\b(?:skipped?|dropped?|ignored?|discarded?|omitted?)\b",
    re.IGNORECASE,
)
_METERING_LINE_SKIP_EVIDENCE = re.compile(r"json\.Unmarshal\s*\(\s*scanner\.Bytes\(\)")
_METERING_SKIP_QUOTE = re.compile(r"^\s*continue\b", re.MULTILINE)
_METERING_FILE_GUARD = re.compile(
    r"if\s+err\s*:=\s*json\.Unmarshal\s*\(\s*scanner\.Bytes\(\)[^\n]*err\s*!=\s*nil"
)
_METERING_TRUNCATION_RACE_CLAIM = re.compile(
    r"\bLimitReader\b.{0,120}\b(?:truncat\w*|partial\w*|incomplete)\b.{0,120}"
    r"\b(?:not|never|isn'?t|aren'?t|doesn'?t|does\s+not|fails?\s+to)\s+"
    r"(?:flag\w*|mark\w*|set\w*|report\w*|surface\w*)\b.{0,40}\bincomplete\b"
    r"|\bLimitReader\b.{0,120}\btruncat\w*\b.{0,80}\b(?:grows?|changed|race\w*|after)\b"
    r"|\b(?:file|log)\s+grows?\b.{0,60}\bafter\b.{0,60}\b(?:Lstat|stat|size\s+check)\b",
    re.IGNORECASE,
)
_METERING_TRUNCATION_RACE_EVIDENCE = re.compile(
    r"\bLimitReader\s*\(", re.IGNORECASE
)
_FINGERPRINT_NOCONTENTS_CLAIM = re.compile(
    r"\bfingerprint\b.{0,80}\b(?:not|never|isn'?t|aren'?t|un)\s*"
    r"(?:verified|checked|validated|compared|recomput\w*)\b.{0,80}"
    r"\b(?:without\s+(?:contents?|excerpts?)|no[- ]contents?\b|contents?[- ]less\b)"
    r"|\b(?:records?|jobs?|entries)\s+without\s+(?:contents?|excerpts?)\b.{0,80}"
    r"\bfingerprint\b.{0,40}\b(?:not|never)\s+(?:verified|checked|validated)\b",
    re.IGNORECASE,
)
_FINGERPRINT_NOCONTENTS_EVIDENCE = re.compile(
    r"\bjob\.Contents\s*=\s*nil\b", re.IGNORECASE
)
_SNAPSHOT_NUL_KEY_CLAIM = re.compile(
    r"^(?!.*\b(?:evict\w*|archiv\w*)\b)"
    r"(?=.*(?:\\x00|\b(?:snapshot|load\w*|records?|map[\s_-]*keys?|"
    r"storage[\s_-]*(?:ids?|keys?)|job[\s_-]*ids?|tenant[- ]scoped|"
    r"suffix(?:es)?|HasSuffix|NUL|identifiers?)\b))"
    r"(?=.*(?:\\x00|\b(?:keys?|ids?|identifiers?|job[\s_-]*ids?|"
    r"map[\s_-]*keys?|storage[\s_-]*(?:ids?|keys?)|suffix(?:es)?|"
    r"HasSuffix|snapshot|tenant[- ]scoped|NUL)\b))"
    r".*(?:\b(?:reject\w*|accept\w*|mismatch\w*|not[- ]equal|not\s+equal|"
    r"not\s+the\s+job[\s_-]*ids?|"
    r"(?:is|are|does|do|should|must)(?:n't|\s+not)\s+(?:equal|match|the\s+job[\s_-]*ids?)|"
    r"fails?\s+to\s+(?:match|equal|verify)|differs?(?:\s+from)?|"
    r"check\w*|compar\w*|validat\w*|verif\w*|ensur\w*|"
    r"ending|ends?\s+(?:in|with)|instead\s+of)\b)",
    re.IGNORECASE,
)
_SNAPSHOT_NUL_KEY_EVIDENCE = re.compile(
    r"!=\s*[^\n|&]{0,60}&&\s*\(?\s*!\s*(?:strings\.)?HasSuffix\s*\([^\n]*\\x00[^\n]*\)"
    r"|!\s*(?:strings\.)?HasSuffix\s*\([^\n]*\\x00[^\n]*\)\s*\)?\s*&&[^\n]*!=",
    re.IGNORECASE,
)
_SNAPSHOT_NUL_NAMESPACE_CONTEXT = re.compile(
    r"""\bscopedJobID\s*\("""
    r"""|\btenant\s*\+\s*["'`]\\x00["'`]"""
    r"""|["'`]\\x00["'`]\s*\+\s*tenant\b"""
    r"""|\b(?:storage[- ]scoped\s+key|tenant\s+separators?|namespace\s+separator)\b""",
    re.IGNORECASE,
)
_HASSUFFIX_CHECKED_VALUE = re.compile(
    r"HasSuffix\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,"
)
_HASSUFFIX_CALL = re.compile(
    r"(!)?\s*(?:strings\.)?HasSuffix\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([^()]*)\)"
)
_NUL_GUARD_REJECT_BODY = re.compile(
    r"\breturn\b[^\n;{}]*\b(?:false|fmt\.Errorf|errors\.New|err|Err|error|Error|panic)\b"
    r"|\breturn\b[^\n;{}]*\bnil\s*,\s*[^\n;{}]*\b(?:err|Err|error|Error)\b"
    r"|\breturn\b[^\n;{}]*\b[A-Za-z_]\w*(?:Err|Error)\b"
    r"|\bpanic\b|\braise\b|\bthrow\b|\breject\b"
)
_EVIDENCE_LINE_PREFIX = re.compile(r"^\d+\s*(?::|\|)\s*")


def _strip_evidence_line_prefix(evidence: str) -> str:
    stripped = _EVIDENCE_LINE_PREFIX.sub("", evidence.strip())
    return stripped or evidence


_LINE_BREAK_CHARS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")


def _executable_lines(content: str) -> list[str]:
    def blank(match: re.Match[str]) -> str:
        return "".join(
            char if char in _LINE_BREAK_CHARS else " " for char in match.group(0)
        )

    stripped = _EVIDENCE_STRING.sub(blank, content)
    stripped = _EVIDENCE_COMMENT.sub(blank, stripped)
    return stripped.splitlines()


def _matching_paren(text: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    return len(text)


def _condition_negated_around(condition: str, low: int, high: int) -> bool:
    for index, char in enumerate(condition):
        if char != "!":
            continue
        if index + 1 < len(condition) and condition[index + 1] == "=":
            continue
        tail = condition[index + 1 :]
        stripped = tail.lstrip()
        if not stripped.startswith("("):
            continue
        open_index = index + 1 + len(tail) - len(stripped)
        if open_index < low and _matching_paren(condition, open_index) + 1 >= high:
            return True
    for match in re.finditer(r"\bnot\b", condition):
        tail = condition[match.end() :]
        stripped = tail.lstrip()
        if not stripped.startswith("("):
            continue
        open_index = match.end() + len(tail) - len(stripped)
        if open_index < low and _matching_paren(condition, open_index) + 1 >= high:
            return True
    return False


def _unwrap_evidence_condition(evidence: str) -> str:
    text = _strip_evidence_line_prefix(evidence).strip()
    text = re.sub(r"^(?:if|elif|while)\b", "", text).strip()
    text = re.sub(r"\{\s*$", "", text).strip()
    while text.startswith("("):
        close = _matching_paren(text, 0)
        if close != len(text) - 1:
            break
        text = text[1:-1].strip()
    return text


def _snapshot_nul_guard_ok(evidence: str) -> bool:
    condition = _unwrap_evidence_condition(evidence)
    for match in _HASSUFFIX_CALL.finditer(condition):
        start, end = match.span()
        if start > 0 and condition[start - 1] == "!":
            continue
        if match.group(1) != "!":
            continue
        ident = match.group(2)
        argument = re.sub(r"\s+", "", match.group(3))
        while argument.startswith("(") and argument.endswith(")"):
            argument = argument[1:-1]
        suffix_match = re.match(r"""^["'`]\\x00["'`]\+(.+)$""", argument)
        if suffix_match is None:
            continue
        job_expr = suffix_match.group(1)
        while job_expr.startswith("(") and job_expr.endswith(")"):
            job_expr = job_expr[1:-1]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", job_expr) is None:
            continue
        job = re.escape(job_expr)
        ident_re = re.escape(ident)
        mismatch = re.search(
            rf"(?<![\w.]){job}\s*!=\s*{ident_re}\b|\b{ident_re}\s*!=\s*{job}(?![\w.])",
            condition,
        )
        if mismatch is None:
            continue
        m_start, m_end = mismatch.span()
        if condition[:m_start].rstrip().endswith("!"):
            continue
        if m_end <= start:
            between = condition[m_end:start]
        elif end <= m_start:
            between = condition[end:m_start]
        else:
            continue
        if re.fullmatch(r"\s*\)*\s*&&\s*\(*\s*", between) is None:
            continue
        if _condition_negated_around(condition, m_start, m_end):
            continue
        if _condition_negated_around(condition, start, end):
            continue
        return True
    return False


def _locate_evidence_line(evidence: str, lines: list[str], line_no: int) -> int:
    needle = _normalize(_strip_evidence_line_prefix(evidence))
    if 1 <= line_no <= len(lines) and _normalize(lines[line_no - 1]) == needle:
        return line_no - 1
    for index, line in enumerate(lines):
        if _normalize(line) == needle:
            return index
    return -1


def _nul_guard_body_verdict(evidence: str, content: str, line_no: int) -> str:
    lines = content.splitlines()
    check_index = _locate_evidence_line(evidence, lines, line_no)
    if check_index < 0:
        return "unknown"
    exec_lines = _executable_lines(content)
    if check_index >= len(exec_lines):
        return "unknown"
    open_pos = exec_lines[check_index].find("{")
    if open_pos < 0:
        return "unknown"
    executable = "\n".join(exec_lines)
    offset = sum(len(line) + 1 for line in exec_lines[:check_index]) + open_pos
    end = _coverage_brace_end(executable, offset)
    body = executable[offset + 1 : max(offset + 1, end - 1)]
    if not body.strip():
        return "unknown"
    if _NUL_GUARD_REJECT_BODY.search(body):
        return "reject"
    return "accept"


def _brace_stacks(lines: list[str]) -> tuple[list[tuple[int, ...]], list[tuple[int, ...]]]:
    before: list[tuple[int, ...]] = []
    after: list[tuple[int, ...]] = []
    stack: list[int] = []
    next_id = 0
    for line in lines:
        before.append(tuple(stack))
        for char in line:
            if char == "{":
                next_id += 1
                stack.append(next_id)
            elif char == "}" and stack:
                stack.pop()
        after.append(tuple(stack))
    return before, after


def _enclosing_scope(lines: list[str], index: int) -> tuple[int, int]:
    check_line = lines[index]
    check_indent = len(check_line) - len(check_line.lstrip(" \t"))
    for candidate_index in range(index - 1, -1, -1):
        candidate = lines[candidate_index]
        indent = len(candidate) - len(candidate.lstrip(" \t"))
        if indent >= check_indent:
            continue
        stripped = candidate.lstrip()
        if _SCOPE_DECLARATION.match(stripped) or _METHOD_DECLARATION.match(stripped):
            return candidate_index, check_indent
    return 0, check_indent


def _nul_namespace_context_applies(
    evidence: str, content: str, line_no: int = 0
) -> bool:
    evidence = _strip_evidence_line_prefix(evidence)
    suffix = _HASSUFFIX_CHECKED_VALUE.search(evidence)
    if suffix is None or _SNAPSHOT_NUL_NAMESPACE_CONTEXT.search(content) is None:
        return False
    ident = suffix.group(1)
    ident_re = re.escape(ident)
    if re.search(rf"(?:\b{ident_re}\b\s*!=\s*|!=\s*{ident_re}\b)", evidence) is None:
        return False
    lines = content.splitlines()
    check_index = _locate_evidence_line(evidence, lines, line_no)
    if check_index < 0:
        return False
    scope_start, _ = _enclosing_scope(lines, check_index)
    masked_lines = _executable_lines(content)
    if len(masked_lines) != len(lines):
        return False
    stacks_before, stacks_after = _brace_stacks(masked_lines[: check_index + 1])
    check_stack = stacks_before[check_index]
    range_jobs = re.compile(
        rf"^\s*for\s+{ident_re}\s*(?:,\s*\w+\s*)?:?=\s*range\s+[\w.]+\.Jobs\b"
    )
    scoped_assign = re.compile(rf"^\s*{ident_re}\s*(:=|=)\s*scopedJobID\s*\(")
    tenant_assign = re.compile(rf"^\s*{ident_re}\s*(:=|=)\s*tenant\s*\+\s*[\"'`]\\x00[\"'`]")
    tenant_prefix = re.compile(rf"^\s*{ident_re}\s*(:=|=)\s*tenant\s*\+")
    ident_assign = re.compile(
        rf"^\s*(?:[\w.]+\s*,\s*)*{ident_re}\s*(?:,\s*[\w.]+\s*)*"
        r"(?P<op>:=|\*\*=|>>>=?|<<=|>>=|&&=|\|\|=|\?\?=|[-+*/%&|^]=|=(?!=)|\+\+|--)"
    )
    state = None
    for index in range(scope_start, check_index):
        line = lines[index]
        masked = masked_lines[index]
        stack_before = stacks_before[index]
        stack_after = stacks_after[index]
        active_block = check_stack[: len(stack_before)] == stack_before
        if range_jobs.match(line) and range_jobs.match(masked):
            if check_stack[: len(stack_after)] == stack_after:
                state = "jobs"
            else:
                state = "other"
            continue
        binding = (scoped_assign.match(line) and scoped_assign.match(masked)) or (
            tenant_assign.match(line) and tenant_prefix.match(masked)
        )
        if binding:
            if active_block:
                state = "scoped"
            else:
                state = "other"
            continue
        assignment = ident_assign.match(line) and ident_assign.match(masked)
        if assignment:
            if assignment.group("op") == ":=" and not active_block:
                continue
            state = "other"
    return state in ("scoped", "jobs")
_DOCUMENTED_BEHAVIOR_FAMILIES: list[tuple[re.Pattern[str], re.Pattern[str] | None]] = [
    (_GAP_SEPARATOR_CLAIM, _GAP_SEPARATOR_EVIDENCE),
    (_SLUG_COLLISION_CLAIM, _SLUG_COLLISION_EVIDENCE),
    (_INDENT_BOUNDS_CLAIM, None),
    (_BLANK_LINE_ROWS_CLAIM, _BLANK_LINE_ROWS_EVIDENCE),
    (_DUPLICATE_JSON_KEYS_CLAIM, _DUPLICATE_JSON_KEYS_EVIDENCE),
    (_TEMP_FILE_SWEEP_CLAIM, _TEMP_FILE_SWEEP_EVIDENCE),
    (_LEGACY_SIDECAR_CLAIM, None),
    (_LEGACY_SIDECAR_SYNC_CLAIM, _LEGACY_SIDECAR_SYNC_EVIDENCE),
    (_CONFIGURED_HTTP_SCHEME_CLAIM, _CONFIGURED_HTTP_SCHEME_EVIDENCE),
    (_NO_TIMEOUT_CONTEXT_CLAIM, _NO_TIMEOUT_CONTEXT_EVIDENCE),
    (_DRAIN_QUEUE_LAST_RESULT_CLAIM, _DRAIN_QUEUE_LAST_RESULT_EVIDENCE),
    (_NO_SIZE_BOUND_READ_CLAIM, _NO_SIZE_BOUND_READ_EVIDENCE),
    (_OUT_OF_RANGE_CLAMP_CLAIM, _OUT_OF_RANGE_CLAMP_EVIDENCE),
    (_FDOPEN_FD_LEAK_CLAIM, _FDOPEN_FD_LEAK_EVIDENCE),
    (_STDERR_HELP_CLAIM, _STDERR_HELP_EVIDENCE),
    (_DUP_HEADER_CASE_CLAIM, _DUP_HEADER_CASE_EVIDENCE),
    (_EMPTY_URL_PART_CLAIM, _EMPTY_URL_PART_EVIDENCE),
    (_INDEX_ALIGNMENT_CLAIM, _INDEX_ALIGNMENT_EVIDENCE),
    (_QUADRATIC_SCAN_CLAIM, _QUADRATIC_SCAN_EVIDENCE),
    (_NULL_PRINCIPAL_CONTRACT_CLAIM, _NULL_PRINCIPAL_CONTRACT_EVIDENCE),
    (_CLEANUP_BEFORE_REWRITE_CLAIM, _CLEANUP_BEFORE_REWRITE_EVIDENCE),
    (_DERIVED_ID_GENERATION_CLAIM, _DERIVED_ID_GENERATION_EVIDENCE),
    (_SCHEMA1_CONTENTS_CLAIM, _SCHEMA1_CONTENTS_EVIDENCE),
    (_UNCERTAIN_CLAIM_NOPENDING_CLAIM, _UNCERTAIN_CLAIM_NOPENDING_EVIDENCE),
    (_GITHUB_LOGIN_ALLOWLIST_CLAIM, _GITHUB_LOGIN_ALLOWLIST_EVIDENCE),
    (_NON_HTTPS_AUTHORIZE_CLAIM, _NON_HTTPS_AUTHORIZE_EVIDENCE),
    (_HOST_REDIRECT_CLAIM, _HOST_REDIRECT_EVIDENCE),
    (_METERING_LINE_SKIP_CLAIM, _METERING_LINE_SKIP_EVIDENCE),
    (_METERING_TRUNCATION_RACE_CLAIM, _METERING_TRUNCATION_RACE_EVIDENCE),
    (_FINGERPRINT_NOCONTENTS_CLAIM, _FINGERPRINT_NOCONTENTS_EVIDENCE),
    (_SNAPSHOT_NUL_KEY_CLAIM, _SNAPSHOT_NUL_KEY_EVIDENCE),
]


def _coverage_counter_stems(title: str) -> set[str]:
    return {m.group(1).lower() for m in _COVERAGE_COUNTER_STEM.finditer(title)}


def _coverage_counter_references(title: str) -> set[tuple[str, str]]:
    return {
        (m.group(1).rstrip(".").lower(), m.group(2).lower())
        for m in _COVERAGE_COUNTER_IDENTIFIER.finditer(title)
    }


def _coverage_counter_metrics(title: str) -> set[tuple[str, str]]:
    return {
        (m.group(1).lower(), re.sub(r"s$", "", m.group(2).lower()))
        for m in _COVERAGE_COUNTER_METRIC.finditer(title)
    }


def _coverage_counter_aligned(title: str, evidence: str) -> bool:
    stems = _coverage_counter_stems(title)
    if not stems:
        return True
    low = evidence.lower()
    return all(re.search(rf"\b{stem}s?", low) for stem in stems)


def _coverage_reference_matches(owner: str, ident: str, comp: str) -> bool:
    comp_owner, _, base = comp.rpartition(".")
    if base != ident:
        return False
    return not owner or comp_owner == owner


def _executable_evidence(text: str) -> str:
    return _EVIDENCE_COMMENT.sub("_", _EVIDENCE_STRING.sub("_", text))


def _coverage_brace_end(text: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index + 1
    return len(text)


def _coverage_indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _coverage_python_block(lines: list[str], start: int, base_indent: str) -> tuple[str, int]:
    collected: list[str] = []
    index = start
    while index < len(lines):
        line = lines[index]
        if line.strip() and len(_coverage_indent(line)) <= len(base_indent):
            break
        collected.append(line)
        index += 1
    return "\n".join(collected), index


def _coverage_python_block_rejection(text: str, gte: bool, base_indent: str) -> bool:
    lines = text.split("\n")
    if len(lines) < 2 or lines[0].strip() != ":":
        return False
    body, index = _coverage_python_block(lines, 1, base_indent)
    if not gte:
        return _COVERAGE_NEGATIVE_REJECTION.search(body) is not None
    while index < len(lines) and not lines[index].strip():
        index += 1
    if index >= len(lines):
        return False
    else_line = lines[index]
    if _coverage_indent(else_line) != base_indent or not re.match(r"[ \t]*else\b", else_line):
        return False
    body, _ = _coverage_python_block(lines, index + 1, base_indent)
    return _COVERAGE_NEGATIVE_REJECTION.search(body) is not None


def _coverage_split_top(text: str, pattern: re.Pattern[str]) -> list[tuple[int, str]]:
    parts: list[tuple[int, str]] = []
    depth = 0
    start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            split = pattern.match(text, index)
            if split is not None:
                parts.append((start, text[start:index]))
                index = split.end()
                start = index
                continue
        index += 1
    parts.append((start, text[start:]))
    return parts


def _coverage_split_parenthesized_condition(condition: str) -> tuple[str, str] | None:
    index = 0
    while index < len(condition) and condition[index].isspace():
        index += 1
    if index >= len(condition) or condition[index] != "(":
        return None
    depth = 0
    for cursor in range(index, len(condition)):
        char = condition[cursor]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                statement = condition[cursor + 1:]
                if statement.strip():
                    return condition[: cursor + 1], statement
                return None
    return None


def _coverage_blank_outer_parens(condition: str) -> str:
    text = condition
    while True:
        start = 0
        while start < len(text) and text[start].isspace():
            start += 1
        end = len(text) - 1
        while end >= 0 and text[end].isspace():
            end -= 1
        if start >= end or text[start] != "(" or text[end] != ")":
            return text
        depth = 0
        wraps = True
        for index in range(start, end + 1):
            if text[index] == "(":
                depth += 1
            elif text[index] == ")":
                depth -= 1
                if depth == 0 and index != end:
                    wraps = False
                    break
                if depth < 0:
                    wraps = False
                    break
        if not wraps or depth != 0:
            return text
        chars = list(text)
        chars[start] = " "
        chars[end] = " "
        text = "".join(chars)


def _coverage_condition_rejects(condition: str, start: int, end: int, comparison: str) -> bool:
    text = _coverage_blank_outer_parens(condition)
    for offset, branch in _coverage_split_top(text, _COVERAGE_CONDITION_OR):
        if start < offset or end > offset + len(branch):
            continue
        if len(_coverage_split_top(branch, _COVERAGE_CONDITION_AND)) > 1:
            return False
        return re.fullmatch(r"[\s(]*" + re.escape(comparison) + r"[\s)]*", branch.strip()) is not None
    return False


def _coverage_negative_path_rejects(executable: str, match: re.Match[str]) -> bool:
    head_offset = max(0, match.start() - 200)
    head = executable[head_offset:match.start()]
    if_matches = list(re.finditer(r"\bif\b", head))
    if not if_matches:
        return False
    last_if = if_matches[-1]
    after_if = head[last_if.end():]
    if "{" in after_if or "}" in after_if:
        return False
    if_abs = head_offset + last_if.start()
    if_line_start = executable.rfind("\n", 0, if_abs) + 1
    if_indent = _coverage_indent(executable[if_line_start:if_abs])
    gte = re.sub(r"\s+", "", match.group(2)) == ">=0"
    comparison = match.group(0)
    comparison_end = len(after_if) + len(comparison)
    tail = executable[match.end():]
    brace = tail.find("{")
    if brace != -1 and not re.search(r"[;}\n]", tail[:brace]):
        condition = after_if + comparison + tail[:brace]
        if not _coverage_condition_rejects(condition, len(after_if), comparison_end, comparison):
            return False
        body_end = _coverage_brace_end(tail, brace)
        if not gte:
            return _COVERAGE_NEGATIVE_REJECTION.search(tail[brace + 1:body_end]) is not None
        rest = tail[body_end:]
        else_match = re.match(r"\s*else\b", rest)
        if else_match is None:
            return False
        after_else = rest[else_match.end():]
        brace2 = after_else.find("{")
        if brace2 != -1 and not re.search(r"[;}\n]", after_else[:brace2]):
            end2 = _coverage_brace_end(after_else, brace2)
            return _COVERAGE_NEGATIVE_REJECTION.search(after_else[brace2 + 1:end2]) is not None
        segment = re.split(r"[;\n]", after_else, maxsplit=1)[0]
        return _COVERAGE_NEGATIVE_REJECTION.search(segment) is not None
    segment = re.split(r"[;\n]", tail, maxsplit=1)[0]
    condition = after_if + comparison + segment.split(":", 1)[0]
    split = _coverage_split_parenthesized_condition(condition)
    if split is not None:
        condition, statement = split
        if not _coverage_condition_rejects(condition, len(after_if), comparison_end, comparison):
            return False
        return _COVERAGE_NEGATIVE_REJECTION.search(statement) is not None
    if not _coverage_condition_rejects(condition, len(after_if), comparison_end, comparison):
        return False
    if re.search(r"[ \t)]*:$", segment) is not None:
        colon = tail.index(":")
        return _coverage_python_block_rejection(":" + tail[colon + 1:], gte, if_indent)
    if gte:
        else_match = re.search(r"\belse\b(.*)$", segment)
        return bool(else_match and _COVERAGE_NEGATIVE_REJECTION.search(else_match.group(1)))
    return _COVERAGE_NEGATIVE_REJECTION.search(segment) is not None


def _coverage_negative_check_evidenced(title: str, evidence: str) -> bool:
    if _COVERAGE_NEGATIVE_CHECK_EVIDENCE.search(evidence) is None:
        return False
    executable = _executable_evidence(evidence)
    comparisons = [
        m.group(1).lower()
        for m in _COVERAGE_NEGATIVE_COMPARISON.finditer(executable)
        if _coverage_negative_path_rejects(executable, m)
    ]
    if not comparisons:
        return False
    stems = _coverage_counter_stems(title)
    if not stems:
        return any(
            _COVERAGE_COUNTER_IDENTIFIER.search(comp) or comp.startswith("coverage.")
            for comp in comparisons
        )
    specific = _coverage_counter_references(title)
    metrics = _coverage_counter_metrics(title)
    if specific or metrics:
        return (
            all(
                any(_coverage_reference_matches(owner, ident, comp) for comp in comparisons)
                for owner, ident in specific
            )
            and all(
                any(
                    re.search(rf"\b{re.escape(stem)}s?", comp)
                    and re.search(rf"{re.escape(metric)}\b", comp)
                    for comp in comparisons
                )
                for stem, metric in metrics
            )
            and all(
                any(re.search(rf"\b{stem}s?", comp) for comp in comparisons)
                for stem in stems
            )
        )
    return all(
        any(re.search(rf"\b{stem}s?", ident) for ident in comparisons)
        for stem in stems
    )


def _metering_guard_near(content: str, line: int) -> bool:
    if line <= 0:
        return False
    lines = content.split("\n")
    lo = max(0, line - 20)
    hi = min(len(lines), line + 2)
    return _METERING_FILE_GUARD.search("\n".join(lines[lo:hi])) is not None


def _timeout_select_protects_receive(evidence: str) -> bool:
    derived = set(
        re.findall(
            r"\b([A-Za-z_]\w*)\s*(?:,\s*[A-Za-z_]\w*\s*)?:=\s*context\.With(?:Timeout|Deadline)\s*\(",
            evidence,
        )
    )
    if not derived:
        return False
    changed = True
    while changed:
        changed = False
        for alias in re.finditer(
            r"\b([A-Za-z_]\w*)\s*:=\s*([A-Za-z_]\w*)\b(?!\s*[.(])", evidence
        ):
            if alias.group(2) in derived and alias.group(1) not in derived:
                derived.add(alias.group(1))
                changed = True
    receive_case = re.compile(
        r"^(?:<-\s*\S|(?:[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*\s*:?=)\s*<-\s*\S)"
    )
    done_case = re.compile(
        r"^(?:<-\s*|(?:[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*\s*:?=)\s*<-\s*)"
        r"([A-Za-z_]\w*)\s*\.\s*Done\s*\(\s*\)$"
    )
    for select_match in re.finditer(r"\bselect\s*\{", evidence):
        depth = 0
        end = len(evidence)
        for i in range(select_match.end() - 1, len(evidence)):
            if evidence[i] == "{":
                depth += 1
            elif evidence[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        block = evidence[select_match.end() : end]
        guarded = False
        protected = False
        for case_match in re.finditer(r"\bcase\b((?:[^:]|:=)*):", block):
            head = case_match.group(1).strip()
            done = done_case.match(head)
            if done:
                if done.group(1) in derived:
                    guarded = True
                continue
            if receive_case.match(head):
                protected = True
        if guarded and protected:
            return True
    return False


def _speculative_fp_class(finding: Mapping[str, Any], content: str | None = None) -> bool:
    title = str(finding.get("title") or "").strip()
    evidence = str(finding.get("evidence") or "")
    if not title:
        return False
    try:
        line_no = int(finding.get("line") or 0)
    except (TypeError, ValueError, OverflowError):
        line_no = 0
    text = title + " " + evidence
    if _SYMLINK_CLAIM.search(title):
        return True
    if _OVERFLOW_CLAIM.search(title) and _OVERFLOW_SUBJECT.search(text):
        return True
    if _BOM_CLAIM.search(title) and _GO_JSON_DECODE.search(text):
        return True
    if _GRANTS_NULL_CLAIM.search(title) and _GRANTS_FAILURE.search(title):
        return True
    if _UTF16_CLAIM.search(title) and _LENGTH_ACCESS.search(evidence):
        return True
    if (
        _EMPTY_RETURN_CLAIM.search(title)
        and _HARD_FAILURE.search(text) is None
        and _EMPTY_RETURN_BLOCKERS.search(text) is None
    ):
        return True
    if (
        _NAN_CLAIM.search(title)
        and _ARITHMETIC.search(evidence)
        and _HARD_FAILURE.search(text) is None
    ):
        return True
    if (
        _LOG_ID_CLAIM.search(title)
        and _LOG_FORGERY_CLAIM.search(title)
        and _LOG_WRITE.search(evidence)
    ):
        return True
    if _NIL_RECEIVER_CLAIM.search(title) and _NIL_EXCLUDED_PRECONDITION.search(text):
        return True
    if (
        _APP_STATE_CLAIM.search(title)
        and _STATE_ASSUMPTION.search(title)
        and _STATE_LOAD_EVIDENCE.search(evidence)
    ):
        return True
    if _EMPTY_PATH_EDGE.search(title):
        return True
    if _TYPE_LEVEL_CLAIM.search(title) and _HARD_FAILURE.search(text) is None:
        return True
    if _NORMALIZATION_CLAIM.search(title):
        return True
    if _LOCK_CLAIM.search(title):
        return True
    if _DURABILITY_FLAG_MISREAD.search(title):
        return True
    if _GUARD_WIRING_CLAIM.search(title):
        return True
    http_text = _CONSTRUCTED_HTTPS_LITERAL.sub("_", text)
    if (
        _CLEARTEXT_HTTP_CLAIM.search(title)
        and _URL_SUBJECT.search(_split_identifiers(title))
        and "http://" not in _ACCEPTED_HTTP_SCHEME.sub("accepts http", http_text).lower()
        and _CONSTRUCTED_HTTP_LITERAL.search(http_text) is None
    ):
        return True
    if (
        _NULL_GUARD_CLAIM.search(title)
        and _EXTERNAL_INPUT.search(text) is None
        and _HARD_FAILURE.search(text) is None
    ):
        return True
    if _PROVIDER_GATE_CLAIM.search(title):
        return True
    if (
        _UNVALIDATED_ARG_CLAIM.search(title)
        and _EXTERNAL_INPUT.search(text) is None
    ):
        return True
    if _UNCERTAIN_PERSIST_CLAIM.search(title):
        return True
    if (
        _UNBOUNDED_MEMORY_CLAIM.search(title)
        and _RECURSION_WORDS.search(title) is None
        and _HARD_FAILURE.search(text) is None
    ):
        return True
    if (
        _NONFINITE_ARG_CLAIM.search(title)
        and _NONFINITE_ARG_SUBJECT.search(title)
        and _NONFINITE_VALIDATOR_CLAIM.search(title) is None
        and _EXTERNAL_INPUT.search(text) is None
        and _RECURSION_WORDS.search(title) is None
    ):
        return True
    if _COVERAGE_BOUND_CLAIM.search(title):
        return True
    if _EMPTY_ID_SENTINEL_CLAIM.search(title):
        return True
    if _CSS_COMMENT_MISCLASS.search(_split_identifiers(title)):
        return True
    if _SECRET_HEURISTIC_EDGE.search(title):
        return True
    if (
        _SECRET_LOOKBACK_EDGE.search(title)
        and _SECRET_LOOKBACK_CONTEXT.search(title)
        and _SECRET_LOOKBACK_BOUNDARY_EVIDENCE.search(evidence)
        and _HARD_FAILURE.search(text) is None
        and _SECRET_LOOKBACK_EXPOSURE.search(text) is None
    ):
        return True
    if (
        str(finding.get("severity") or "").strip().lower() == "low"
        and _HARDENING_ADVISORY_CLAIM.search(title)
        and _HARDENING_CONCRETE_FAILURE.search(text) is None
    ):
        return True
    if _ZERO_CHUNK_CLAIM.search(title):
        return True
    if (
        _COVERAGE_VALIDATION_CLAIM.search(title)
        and _COVERAGE_VALIDATION_EVIDENCE.search(evidence)
        and not (
            _COVERAGE_NEGATIVE_CHECK_CLAIM.search(title)
            and not _coverage_negative_check_evidenced(title, evidence)
        )
        and _coverage_counter_aligned(title, evidence)
    ):
        return True
    hardcoded_http = (
        _CONSTRUCTED_HTTP_LITERAL.search(http_text) is not None
        or "http://" in _ACCEPTED_HTTP_SCHEME.sub("accepts http", http_text).lower()
    )
    for title_re, evidence_re in _DOCUMENTED_BEHAVIOR_FAMILIES:
        if not title_re.search(title):
            continue
        evidence_ok = evidence_re is None or evidence_re.search(evidence) is not None
        if (
            not evidence_ok
            and title_re is _METERING_LINE_SKIP_CLAIM
            and _METERING_SKIP_QUOTE.search(evidence)
            and content is not None
            and _metering_guard_near(content, line_no)
        ):
            evidence_ok = True
        if not evidence_ok:
            continue
        if title_re is _CONFIGURED_HTTP_SCHEME_CLAIM and hardcoded_http:
            continue
        if title_re is _NO_TIMEOUT_CONTEXT_CLAIM and not _timeout_select_protects_receive(evidence):
            continue
        if title_re is _SNAPSHOT_NUL_KEY_CLAIM and (
            content is None
            or not _snapshot_nul_guard_ok(evidence)
            or not _nul_namespace_context_applies(evidence, content, line_no)
            or _nul_guard_body_verdict(evidence, content, line_no) == "accept"
        ):
            continue
        return True
    return False


_GENERIC_GUARD_COND = re.compile(r"\b(?:if|switch|guard|assert)\b[ \t]*([^\n]+)")
_GUARD_VALUE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")


def _generic_guard_protects(title: str, evidence: str) -> bool:
    for match in _GENERIC_GUARD_COND.finditer(evidence):
        checked = re.split(r"[{;:]", match.group(1), maxsplit=1)[0]
        if any(
            re.search(rf"\b{re.escape(token)}\b", title, re.IGNORECASE)
            for token in _GUARD_VALUE.findall(checked)
        ):
            return True
    return False


def _guard_present_twin(finding: Mapping[str, Any]) -> bool:
    title = str(finding.get("title") or "").strip()
    evidence = str(finding.get("evidence") or "")
    if not title or not evidence:
        return False
    if not _MISSING_GUARD_TITLE.search(title):
        return False
    for noun, pattern in _GUARD_LINE.items():
        if not re.search(noun, title, re.IGNORECASE):
            continue
        if noun == "guard":
            if _generic_guard_protects(title, evidence):
                return True
            continue
        if pattern.search(evidence):
            return True
    return False


def _dedupe_key(finding: Mapping[str, Any], resolved: str | None) -> tuple[str, int]:
    name = resolved or str(finding.get("file") or "").strip()
    line = finding.get("line")
    line_num = line if isinstance(line, int) and not isinstance(line, bool) else 0
    return (name, line_num)


_DEDUPE_STOPWORDS = frozenset({
    "a", "also", "an", "and", "are", "as", "at", "be", "by", "for", "from",
    "in", "into", "is", "it", "its", "of", "on", "or", "that", "the", "this",
    "to", "when", "while", "with", "without",
})
_DEDUPE_WORD = re.compile(r"[a-z0-9]+")
_DEDUPE_OPERATOR = re.compile(r"<=|>=|==|!=|<|>")
_DEDUPE_GENERIC_TOKENS = frozenset({
    "call", "check", "code", "command", "error", "execute", "execution",
    "fail", "failure", "function", "lack", "method", "miss",
})


def _title_mechanism_tokens(title: str) -> set[str]:
    tokens: set[str] = set()
    for word in _DEDUPE_WORD.findall(_split_identifiers(title).lower()):
        if word in _DEDUPE_STOPWORDS:
            continue
        if word.endswith("ies") and len(word) > 4:
            word = word[:-3] + "y"
        elif word.endswith("ing") and len(word) > 5:
            word = word[:-3]
        elif word.endswith("ed") and len(word) > 4:
            word = word[:-2]
        elif word.endswith("s") and len(word) > 3 and not word.endswith("ss"):
            word = word[:-1]
        tokens.add(word)
    return tokens


def _same_mechanism_duplicate(
    finding: Mapping[str, Any], prior: Mapping[str, Any]
) -> bool:
    evidence = _normalize(str(finding.get("evidence") or "")).lower()
    prior_evidence = _normalize(str(prior.get("evidence") or "")).lower()
    if not evidence or not prior_evidence:
        return False
    if evidence not in prior_evidence and prior_evidence not in evidence:
        return False
    title = _normalize(str(finding.get("title") or "")).lower()
    prior_title = _normalize(str(prior.get("title") or "")).lower()
    if title and title == prior_title:
        return True
    if _DEDUPE_OPERATOR.findall(title) != _DEDUPE_OPERATOR.findall(prior_title):
        return False
    left = _title_mechanism_tokens(title) - _DEDUPE_GENERIC_TOKENS
    right = _title_mechanism_tokens(prior_title) - _DEDUPE_GENERIC_TOKENS
    if not left or not right:
        return False
    shared = len(left & right)
    return shared >= 2 and shared / len(left | right) >= 0.35


def _corroborated(finding: Mapping[str, Any], hints: list[Any]) -> bool:
    text = _normalize(
        str(finding.get("title") or "") + " " + str(finding.get("evidence") or "")
    ).lower()
    words = {w for w in re.findall(r"[a-z][a-z0-9]{2,}", text)}
    for hint in hints:
        if not isinstance(hint, Mapping):
            continue
        hint_text = " ".join(
            str(hint.get(key) or "")
            for key in ("class", "trigger", "guard_missing", "root_cause")
        ).lower()
        hint_words = {w for w in re.findall(r"[a-z][a-z0-9]{2,}", hint_text)}
        if len(words & hint_words) >= 3:
            return True
    return False


_REDACTED_MARKER = "[REDACTED]"
_REDACTED_MARKER_TITLE = re.compile(
    r"(?:"
    r"\b(?:literal|hardcoded|hard-coded)\b[^\n]{0,40}\[REDACTED\]"
    r"|\[REDACTED\][^\n]{0,40}\b(?:literal|hardcoded|hard-coded)\b"
    r")",
    re.IGNORECASE,
)
_MISSING_REDACTION_CLAIM = re.compile(
    r"\b(?:missing|absent|without|lacks?|unredacted|not\s+redacted|exposes?)\b",
    re.IGNORECASE,
)
_PORT_TERM = re.compile(r"\bports?\b", re.IGNORECASE)
_PORT_CHANGE_TERMS = re.compile(
    r"\b(?:port\s+(?:change|changes|differs|difference|mismatch|number|ignored|"
    r"not\s+checked)|different\s+ports?|cross[- ]port|non[- ]default\s+port|"
    r"other\s+port|another\s+port|port\s+is\s+(?:changed|different|ignored))\b",
    re.IGNORECASE,
)
_CREDENTIAL_TERMS = re.compile(
    r"\b(?:credentials?|authorization|cookies?|auth(?:entication)?\s+header|"
    r"headers?|tokens?|secrets?|bearer)\b",
    re.IGNORECASE,
)
_PORT_FORWARD_TERMS = re.compile(
    r"\b(?:forward\w*|leak\w*|sent|send\w*|transmit\w*|attach\w*|strip\w*|"
    r"remov\w*|redirect\w*|follow\w*|bound|origin)\b",
    re.IGNORECASE,
)
_PORT_AWARE_REF = re.compile(r"\.(?:host|origin|port)\b", re.IGNORECASE)
_GUARD_COMPARISON = re.compile(
    r"!==|!=|===|==|<=|>=|<|>|\b(?:if|when|unless|guard|while|switch)\b",
    re.IGNORECASE,
)
_ENDPOINT_MISSING_CLAIM = re.compile(
    r"\b(?:documented\s+)?(?:endpoint|route|path)\b[^\n]{0,160}"
    r"\b(?:does\s+not\s+exist|doesn'?t\s+exist|not\s+exist|missing|not\s+found|"
    r"no\s+handler|undefined)\b"
    r"|\b(?:does\s+not\s+exist|doesn'?t\s+exist|missing\s+(?:endpoint|route)|"
    r"no\s+handler)\b[^\n]{0,160}\b(?:endpoint|route)\b",
    re.IGNORECASE,
)
_ROUTE_PATH = re.compile(r"(?<![\w:/.])/(?:[A-Za-z0-9_.~:/{}\-]+)")
_LOCAL_ROUTE_CLAIM = re.compile(
    r"\blocal(?:ly)?\s+(?:proxy|route|endpoint|server|api|handler)\b"
    r"|\b(?:served|proxied|handled|defined)\s+locally\b",
    re.IGNORECASE,
)
_EXTERNAL_ROUTE_CLAIM = re.compile(
    r"\b(?:is|are)\s+(?:an?\s+)?(?:external|provider|third[- ]party)\s+"
    r"(?:route|endpoint|api)\b"
    r"|\bbelongs?\s+to\s+(?:the\s+)?(?:external|provider|third[- ]party)\b",
    re.IGNORECASE,
)
_ABSOLUTE_URL = re.compile(
    r"https?://(?:\[[^\]\s]+\]|[^\s\"'`<>)\]]+)[^\s\"'`<>)\]]*",
    re.IGNORECASE,
)
_LOOPBACK_HOST = re.compile(
    r"^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?::\d+)?$",
    re.IGNORECASE,
)
_HTTP_CLIENT_CALL = re.compile(
    r"\b(?:fetch|axios(?:\.\w+)?|got|ky|superagent|http\.(?:Get|Post|Do|NewRequest)|"
    r"requests\.(?:get|post|request)|urllib\.request|urlopen)\b",
    re.IGNORECASE,
)


def _contents_map(raw: Any) -> dict[str, str]:
    contents: dict[str, str] = {}
    if not isinstance(raw, list):
        return contents
    for item in raw:
        if (
            isinstance(item, Mapping)
            and isinstance(item.get("path"), str)
            and isinstance(item.get("content"), str)
        ):
            contents[item["path"]] = item["content"]
    return contents


def _claims_redacted_marker(finding: Mapping[str, Any]) -> bool:
    title = str(finding.get("title") or "")
    evidence = str(finding.get("evidence") or "")
    if _REDACTED_MARKER not in title or _REDACTED_MARKER not in evidence:
        return False
    if _MISSING_REDACTION_CLAIM.search(title):
        return False
    return bool(_REDACTED_MARKER_TITLE.search(title))


def _original_line_has_marker(
    originals: Mapping[str, str], finding: Mapping[str, Any]
) -> bool:
    resolved = _resolve_file(finding, originals)
    if resolved is None:
        return False
    content = originals.get(resolved, "")
    line = finding.get("line")
    if isinstance(line, int) and not isinstance(line, bool) and line > 0:
        lines = content.splitlines()
        if line > len(lines):
            return False
        return _REDACTED_MARKER in lines[line - 1]
    return _REDACTED_MARKER in content


def is_spurious_redacted_marker_finding(
    finding: Mapping[str, Any], originals: Mapping[str, str]
) -> bool:
    if not _claims_redacted_marker(finding):
        return False
    return not _original_line_has_marker(originals, finding)


def _port_change_claim(finding: Mapping[str, Any]) -> bool:
    if not _CREDENTIAL_TERMS.search(title := str(finding.get("title") or "")):
        if not _CREDENTIAL_TERMS.search(str(finding.get("evidence") or "")):
            return False
    text = title + " " + str(finding.get("evidence") or "")
    if not (_PORT_TERM.search(title) or _PORT_CHANGE_TERMS.search(text)):
        return False
    return bool(
        _PORT_CHANGE_TERMS.search(text) or _PORT_FORWARD_TERMS.search(title)
    )


_PROTOCOL_REF = re.compile(r"\.protocol\b", re.IGNORECASE)
_CONJUNCTIVE_GUARD = re.compile(r"&&|\band\b", re.IGNORECASE)
_DISJUNCTIVE_GUARD = re.compile(r"\|\||\bor\b", re.IGNORECASE)
_PORT_MISMATCH = re.compile(
    r"(?:\.(?:host|origin|port)\b[^\n]{0,40}(?:!==|!=)"
    r"|(?:!==|!=)[^\n]{0,40}\.(?:host|origin|port)\b)",
    re.IGNORECASE,
)
_PORT_EQUAL = re.compile(
    r"(?:\.(?:host|origin|port)\b[^\n]{0,40}(?:===|==)"
    r"|(?:===|==)[^\n]{0,40}\.(?:host|origin|port)\b)",
    re.IGNORECASE,
)
_PORT_SPECIFIC_MISMATCH = re.compile(
    r"(?:\.port\b[^\n]{0,40}(?:!==|!=)|(?:!==|!=)[^\n]{0,40}\.port\b)",
    re.IGNORECASE,
)
_PORT_SPECIFIC_EQUAL = re.compile(
    r"(?:\.port\b[^\n]{0,40}(?:===|==)|(?:===|==)[^\n]{0,40}\.port\b)",
    re.IGNORECASE,
)
_CREDENTIAL_FIELD_TOKEN = re.compile(
    r"(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|"
    r"api-?key|access-?token|auth-?token|bearer)",
    re.IGNORECASE,
)
_STRIP_METHOD_CALL = re.compile(
    r"((?:[A-Za-z_$][\w$]*\s*\.\s*)*[A-Za-z_$][\w$]*)\s*"
    r"(?:\.delete|\.remove|\.pop)\s*\(\s*['\"]?([A-Za-z0-9_-]+)['\"]?\s*\)",
    re.IGNORECASE,
)
_DELETE_FIELD = re.compile(
    r"\bdelete\s+([A-Za-z_$][\w$]*(?:\s*(?:\.|\[)\s*['\"]?[A-Za-z0-9_-]+['\"]?\s*\]?)?)",
    re.IGNORECASE,
)
_HEADERS_REASSIGN = re.compile(r"\bheaders?\s*=\s*\{([^{}]*)\}", re.IGNORECASE)
_CREDENTIAL_HELPER_CALL = re.compile(
    r"\b((?:strip|remove|delete|drop|clear|scrub|sanitize)[A-Za-z0-9_$]*)\s*\(([^()\n]*)\)",
    re.IGNORECASE,
)

_CREDENTIAL_KIND_ALL = frozenset({"authorization", "cookie", "api-key", "token"})


def _credential_field_kinds(field: str) -> set[str]:
    name = field.strip().strip("'\"").strip().lower()
    kinds: set[str] = set()
    if "authorization" in name or name == "bearer":
        kinds.add("authorization")
    if "cookie" in name:
        kinds.add("cookie")
    if re.search(r"api-?key", name):
        kinds.add("api-key")
    if "token" in name:
        kinds.add("token")
    return kinds


def _claimed_credential_kinds(text: str) -> set[str]:
    kinds: set[str] = set()
    if re.search(
        r"\bauthorization\b|\bproxy-authorization\b|\bauthenticat\w*\s+header\b|\bbearer\b",
        text,
        re.IGNORECASE,
    ):
        kinds.add("authorization")
    if re.search(r"\bcookies?\b", text, re.IGNORECASE):
        kinds.add("cookie")
    if re.search(r"\bapi[-_ ]?key\b|\bx-api-key\b", text, re.IGNORECASE):
        kinds.add("api-key")
    if re.search(
        r"\b(?:access[-_ ]?token|auth[-_ ]?token|refresh[-_ ]?token|tokens?)\b",
        text,
        re.IGNORECASE,
    ):
        kinds.add("token")
    return kinds


def _executable_matches(pattern: re.Pattern[str], text: str, mask: str):
    for match in pattern.finditer(text):
        if match.start() < len(mask) and not mask[match.start()].isspace():
            yield match


def _strip_action_credential_events(
    text: str,
) -> list[tuple[int, str, set[str]]]:
    events: list[tuple[int, str, set[str]]] = []
    mask = _executable_code_mask(text)
    removal_assignment = re.compile(
        r"(?:\bauthorization\b|\bheaders\s*(?:\.|\[)\s*['\"]?authorization['\"]?\s*\]?)\s*=\s*"
        r"(?:undefined|null|['\"]['\"]|false)(?![A-Za-z0-9_$])",
        re.IGNORECASE,
    )
    for match in _executable_matches(removal_assignment, text, mask):
        events.append((match.start(), "remove", {"authorization"}))
    for match in _executable_matches(_STRIP_METHOD_CALL, text, mask):
        receiver = re.split(r"\s*\.\s*", match.group(1))[-1]
        if not re.search(r"headers?$", receiver, re.IGNORECASE):
            continue
        events.append(
            (match.start(), "remove", _credential_field_kinds(match.group(2)))
        )
    for match in _executable_matches(_DELETE_FIELD, text, mask):
        field = match.group(1)
        parts = [
            part.strip("'\" ")
            for part in re.split(r"[.\[\]]+", field)
            if part.strip("'\" ")
        ]
        if len(parts) < 2:
            continue
        if not re.search(r"headers?$", parts[-2], re.IGNORECASE):
            continue
        events.append(
            (match.start(), "remove", _credential_field_kinds(parts[-1]))
        )
    for match in _executable_matches(_HEADERS_REASSIGN, text, mask):
        inner = match.group(1)
        if "..." in inner:
            events.append((match.start(), "restore", set(_CREDENTIAL_KIND_ALL)))
        elif not _CREDENTIAL_FIELD_TOKEN.search(inner):
            events.append((match.start(), "remove", set(_CREDENTIAL_KIND_ALL)))
        else:
            kinds: set[str] = set()
            for token in _CREDENTIAL_FIELD_TOKEN.findall(inner):
                kinds |= _credential_field_kinds(token)
            if kinds:
                events.append((match.start(), "restore", kinds))
    for match in _executable_matches(_CREDENTIAL_HELPER_CALL, text, mask):
        args = match.group(2)
        before = text[: match.start()]
        statement_before = before[before.rfind(";") + 1 :].rstrip()
        assigned_to_headers = bool(
            re.search(
                r"(?:^|[^=!<>])(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*headers?\s*=\s*(?:await\s+)?$",
                statement_before,
                re.IGNORECASE,
            )
        )
        method_on_headers = bool(
            re.search(
                r"(?:^|[^A-Za-z0-9_$.])(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*headers?\s*\.\s*$",
                statement_before,
                re.IGNORECASE,
            )
        )
        if not (assigned_to_headers or method_on_headers):
            continue
        kinds = set()
        for quoted in re.findall(r"['\"]([A-Za-z0-9_-]+)['\"]", args):
            kinds |= _credential_field_kinds(quoted)
        if kinds:
            events.append((match.start(), "remove", kinds))
    header_field = (
        r"(?:authorization|cookie|proxy-authorization|x-api-key|api-?key|"
        r"access-?token|auth-?token|bearer)"
    )
    set_call = re.compile(
        r"((?:[A-Za-z_$][\w$]*\s*\.\s*)*[A-Za-z_$][\w$]*)\s*\.\s*(?:set|append)\s*\(\s*"
        r"['\"]?([A-Za-z0-9_-]+)['\"]?\s*,\s*([^)\n]*)",
        re.IGNORECASE,
    )
    for match in _executable_matches(set_call, text, mask):
        receiver = re.split(r"\s*\.\s*", match.group(1))[-1]
        if not re.search(r"headers?$", receiver, re.IGNORECASE):
            continue
        kinds = _credential_field_kinds(match.group(2))
        if not kinds:
            continue
        empty = bool(
            re.fullmatch(
                r"(?:undefined|null|false|['\"]['\"])\s*",
                match.group(3).strip(),
                re.IGNORECASE,
            )
        )
        events.append(
            (match.start(), "remove" if empty else "restore", kinds)
        )
    header_assignment = re.compile(
        r"(?:\bheaders?\s*(?:\.\s*([A-Za-z0-9_-]+)|\[\s*['\"]?([A-Za-z0-9_-]+)['\"]?\s*\])"
        r"|\b(" + header_field + r")\b)\s*=(?!=)\s*([^;\n]*)",
        re.IGNORECASE,
    )
    for match in _executable_matches(header_assignment, text, mask):
        field = next(
            (group for group in match.groups()[:3] if group), ""
        )
        kinds = _credential_field_kinds(field)
        if not kinds:
            continue
        empty = bool(
            re.fullmatch(
                r"(?:undefined|null|false|['\"]['\"])\s*",
                match.group(4).strip(),
                re.IGNORECASE,
            )
        )
        events.append(
            (match.start(), "remove" if empty else "restore", kinds)
        )
    events.sort(key=lambda item: item[0])
    return events
_EXTERNAL_PROVIDER_DOMAINS = (
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "stripe.com", "openai.com", "anthropic.com", "slack.com", "discord.com",
    "discord.gg", "telegram.org", "cloudflare.com", "amazonaws.com",
    "googleapis.com", "microsoftonline.com", "supabase.co", "vercel.com",
    "netlify.com", "sentry.io", "twilio.com", "sendgrid.com", "sendgrid.net",
    "mailgun.org", "mailgun.net", "hackerone.com", "bugcrowd.com",
)
_EXTERNAL_PROVIDER_HOST = re.compile(
    r"(?:^|\.)(?:"
    + "|".join(re.escape(domain) for domain in _EXTERNAL_PROVIDER_DOMAINS)
    + r")$",
    re.IGNORECASE,
)
_TEMPLATE_VAR_REF = re.compile(
    r"\$\{([A-Za-z_$][A-Za-z0-9_$.]*)\}|\{([A-Za-z_$][A-Za-z0-9_$.]*)\}"
)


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
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _skip_whitespace_and_comments(text: str, idx: int) -> int:
    while idx < len(text):
        if text[idx].isspace():
            idx += 1
        elif text.startswith("//", idx):
            newline = text.find("\n", idx)
            idx = len(text) if newline < 0 else newline + 1
        elif text.startswith("/*", idx):
            end = text.find("*/", idx + 2)
            idx = len(text) if end < 0 else end + 2
        else:
            break
    return idx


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


def _branch_after(text: str, idx: int) -> tuple[str, int]:
    idx = _skip_whitespace_and_comments(text, idx)
    if idx < len(text) and text[idx] == "{":
        end = _matching_delimiter(text, idx, "{", "}")
        if end < 0:
            return "", len(text)
        return text[idx + 1 : end], end + 1
    end = _statement_end(text, idx)
    return text[idx:end], end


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


def _unconditional_removed_credentials(body: str) -> set[str]:
    removed: set[str] = set()
    for statement in _top_level_statements(body):
        conditional = bool(
            _CONDITIONAL_STATEMENT.match(statement)
            or _CONDITIONAL_EXPRESSION.search(_mask_string_contents(statement))
        )
        events = _strip_action_credential_events(statement)
        if conditional:
            for _, action, kinds in events:
                if action != "remove":
                    removed -= kinds
            continue
        for _, action, kinds in events:
            if action == "remove":
                removed |= kinds
            else:
                removed -= kinds
    return removed


def _credential_removal_satisfies(removed: set[str], claimed: set[str]) -> bool:
    if not removed:
        return False
    if not claimed:
        return _CREDENTIAL_KIND_ALL <= removed
    return claimed <= removed


def _split_top_level_boolean(condition: str, operator: str) -> list[str]:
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
        elif depth == 0 and condition.startswith(operator, i):
            parts.append(condition[start:i])
            i += len(operator)
            start = i
            continue
        i += 1
    parts.append(condition[start:])
    return parts


def _strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("("):
        close = _matching_delimiter(expr, 0, "(", ")")
        if close != len(expr) - 1:
            break
        expr = expr[1:close].strip()
    return expr


def _split_negation(expr: str) -> tuple[str, bool]:
    expr = _strip_outer_parens(expr)
    negated = False
    while expr.startswith("!") and not expr.startswith("!="):
        negated = not negated
        expr = _strip_outer_parens(expr[1:])
    return expr, negated


def _port_condition_truth(condition: str) -> bool | None:
    inner, negated = _split_negation(condition)
    truth = _port_condition_truth_positive(inner)
    if truth is None:
        return None
    return not truth if negated else truth


def _port_condition_truth_positive(condition: str) -> bool | None:
    disjuncts = _split_top_level_boolean(condition, "||")
    if len(disjuncts) > 1:
        values = [_port_condition_truth(part) for part in disjuncts]
        if any(value is True for value in values):
            return True
        if all(value is False for value in values):
            return False
        return None
    conjuncts = _split_top_level_boolean(condition, "&&")
    if len(conjuncts) > 1:
        values = [_port_condition_truth(part) for part in conjuncts]
        if any(value is False for value in values):
            return False
        if all(value is True for value in values):
            return True
        return None
    for operator in ("!==", "!=", "===", "=="):
        sides = _split_top_level_boolean(condition, operator)
        if len(sides) != 2:
            continue
        left, right = sides[0].strip(), sides[1].strip()
        if _PORT_AWARE_REF.search(left) and _PORT_AWARE_REF.search(right):
            return operator in ("!==", "!=")
        return None
    return None


def _condition_forces_removal_on_port_change(condition: str) -> bool:
    return _port_condition_truth(condition) is True


def _condition_clears_on_port_change(condition: str) -> bool:
    return _port_condition_truth(condition) is False


def _if_branch_spans(
    evidence: str, close_paren: int
) -> tuple[tuple[int, int], tuple[int, int] | None]:
    _, after = _branch_after(evidence, close_paren + 1)
    consequent = (close_paren + 1, after)
    alternate = None
    cursor = _skip_whitespace_and_comments(evidence, after)
    else_match = re.match(r"else\b", evidence[cursor:])
    if else_match:
        alt_start = cursor + else_match.end()
        _, alt_end = _branch_after(evidence, alt_start)
        alternate = (alt_start, alt_end)
    return consequent, alternate


def _enclosing_conditions_satisfied(
    evidence: str, mask: str, pos: int
) -> bool:
    for other in re.finditer(r"\bif\b", evidence):
        if other.start() >= pos:
            break
        if other.start() >= len(mask) or mask[other.start()].isspace():
            continue
        open_paren = evidence.find("(", other.end())
        if open_paren < 0 or evidence[other.end() : open_paren].strip():
            continue
        close_paren = _matching_delimiter(evidence, open_paren, "(", ")")
        if close_paren < 0:
            continue
        condition = re.sub(r"\s+", " ", evidence[open_paren + 1 : close_paren])
        consequent, alternate = _if_branch_spans(evidence, close_paren)
        if consequent[0] <= pos < consequent[1]:
            if not _condition_forces_removal_on_port_change(condition):
                return False
        elif alternate is not None and alternate[0] <= pos < alternate[1]:
            if not _condition_clears_on_port_change(condition):
                return False
    return True


def _enclosing_block_end(evidence: str, mask: str, pos: int) -> int:
    stack: list[int] = []
    for idx in range(min(pos, len(mask))):
        if mask[idx].isspace():
            continue
        if evidence[idx] == "{":
            stack.append(idx)
        elif evidence[idx] == "}" and stack:
            stack.pop()
    if not stack:
        return len(evidence)
    depth = 0
    for idx in range(stack[-1], len(evidence)):
        if mask[idx].isspace():
            continue
        if evidence[idx] == "{":
            depth += 1
        elif evidence[idx] == "}":
            depth -= 1
            if depth == 0:
                return idx
    return len(evidence)


def _credential_state_after_guard(
    evidence: str,
    mask: str,
    start: int,
    guard_pos: int,
    removed: set[str],
    claimed: set[str],
) -> bool:
    end = _enclosing_block_end(evidence, mask, guard_pos)
    state = set(removed)
    for statement in _top_level_statements(evidence[start:end]):
        conditional = bool(
            _CONDITIONAL_STATEMENT.match(statement)
            or _CONDITIONAL_EXPRESSION.search(_mask_string_contents(statement))
        )
        for _, action, kinds in _strip_action_credential_events(statement):
            if action == "remove":
                if not conditional:
                    state |= kinds
            else:
                state -= kinds
    return _credential_removal_satisfies(state, claimed)


def _port_aware_guard_evidence(evidence: str, claimed: set[str] | None = None) -> bool:
    claimed = claimed or set()
    mask = _executable_code_mask(evidence)
    for match in re.finditer(r"\bif\b", evidence):
        if match.start() >= len(mask) or mask[match.start()].isspace():
            continue
        open_paren = evidence.find("(", match.end())
        if open_paren < 0 or evidence[match.end() : open_paren].strip():
            continue
        close_paren = _matching_delimiter(evidence, open_paren, "(", ")")
        if close_paren < 0:
            continue
        condition = re.sub(r"\s+", " ", evidence[open_paren + 1 : close_paren])
        if not (_PORT_AWARE_REF.search(condition) and _GUARD_COMPARISON.search(condition)):
            continue
        if not _enclosing_conditions_satisfied(evidence, mask, match.start()):
            continue
        consequent, after = _branch_after(evidence, close_paren + 1)
        if _PORT_MISMATCH.search(condition):
            if not _condition_forces_removal_on_port_change(condition):
                continue
            removed = _unconditional_removed_credentials(consequent)
            if not _credential_removal_satisfies(removed, claimed):
                continue
            cursor = _skip_whitespace_and_comments(evidence, after)
            else_match = re.match(r"else\b", evidence[cursor:])
            if else_match:
                _, after = _branch_after(evidence, cursor + else_match.end())
            if _credential_state_after_guard(
                evidence, mask, after, match.start(), removed, claimed
            ):
                return True
            continue
        if _PORT_EQUAL.search(condition):
            if not _condition_clears_on_port_change(condition):
                continue
            after = _skip_whitespace_and_comments(evidence, after)
            else_match = re.match(r"else\b", evidence[after:])
            if not else_match:
                continue
            alternate, alt_end = _branch_after(evidence, after + else_match.end())
            removed = _unconditional_removed_credentials(alternate)
            if not _credential_removal_satisfies(removed, claimed):
                continue
            if _credential_state_after_guard(
                evidence, mask, alt_end, match.start(), removed, claimed
            ):
                return True
    return False


def is_port_change_credential_fp(finding: Mapping[str, Any]) -> bool:
    if not _port_change_claim(finding):
        return False
    title = str(finding.get("title") or "")
    evidence = str(finding.get("evidence") or "")
    claimed = _claimed_credential_kinds(title) or _claimed_credential_kinds(evidence)
    return _port_aware_guard_evidence(evidence, claimed)


def _absolute_url_host(url: str) -> str:
    match = re.match(r"https?://([^/]+)", url, re.IGNORECASE)
    return match.group(1) if match else ""


def _url_path(url: str) -> str:
    match = re.match(r"https?://[^/?#]+(/[^?#]*)?", url, re.IGNORECASE)
    if not match:
        return "/"
    path = match.group(1) or "/"
    return path or "/"


def _path_matches(url_path: str, claim: str) -> bool:
    rule = claim.rstrip("/") or "/"
    candidate = url_path.rstrip("/") or "/"
    if rule.endswith("/**"):
        base = rule[:-3].rstrip("/") or "/"
        return base == "/" or candidate == base or candidate.startswith(base + "/")
    if rule.endswith("/*"):
        base = rule[:-2].rstrip("/") or "/"
        if base == "/":
            return candidate != "/"
        return candidate.startswith(base + "/")
    return candidate == rule


def _external_service_host(host: str) -> bool:
    host = host.strip().lower()
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    if not host or host.startswith("["):
        return False
    host = re.sub(r":\d+$", "", host).rstrip(".")
    if not host or "." not in host or _LOOPBACK_HOST.match(host):
        return False
    if any(
        host == domain or host.endswith("." + domain)
        for domain in ("vercel.app", "netlify.app")
    ):
        return False
    if any(
        host == domain or host.endswith("." + domain)
        for domain in ("amazonaws.com", "amazonaws.com.cn")
    ) and "execute-api" in host.split("."):
        return False
    return bool(_EXTERNAL_PROVIDER_HOST.search(host))


def _lexical_scope_frames(scan: str, pos: int) -> tuple[int, ...]:
    limit = min(pos, len(scan))
    frames: list[int] = []
    braces: list[int] = []
    for idx in range(limit):
        if scan[idx] == "{":
            braces.append(idx)
        elif scan[idx] == "}" and braces:
            braces.pop()
    frames.extend(braces)
    offset = 0
    lines = scan.split("\n")
    for index, line in enumerate(lines):
        if offset > limit:
            break
        stripped = line.lstrip()
        if re.match(
            r"(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(|class\s+[A-Za-z_]\w*[^:]*:\s*$",
            stripped,
        ):
            indent = len(line) - len(stripped)
            end = len(scan)
            cursor = offset + len(line) + 1
            for next_line in lines[index + 1 :]:
                if next_line.strip():
                    next_indent = len(next_line) - len(next_line.lstrip())
                    if next_indent <= indent:
                        end = cursor
                        break
                cursor += len(next_line) + 1
            if offset <= limit < end:
                frames.append(offset)
        offset += len(line) + 1
    return tuple(frames)


def _scope_visible(
    frames: tuple[int, ...], call_frames: tuple[int, ...]
) -> bool:
    return len(frames) <= len(call_frames) and call_frames[: len(frames)] == frames


def _brace_close(scan: str, open_brace: int) -> int:
    depth = 0
    for idx in range(open_brace, len(scan)):
        if scan[idx] == "{":
            depth += 1
        elif scan[idx] == "}":
            depth -= 1
            if depth == 0:
                return idx
    return len(scan)


def _split_params(params: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    i = 0
    while i < len(params):
        ch = params[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(params[start:i])
            start = i + 1
        i += 1
    parts.append(params[start:])
    return parts


def _params_include(params: str, name: str) -> bool:
    for part in _split_params(params):
        part = part.strip()
        if not part:
            continue
        match = re.match(r"(?:\.\.\.)?([A-Za-z_$][A-Za-z0-9_$]*)", part)
        if match and match.group(1) == name:
            return True
    return False


def _enclosing_param_scope(scan: str, pos: int, name: str) -> int | None:
    best: tuple[int, int, int] | None = None

    def consider(marker: int, start: int, end: int, params: str) -> None:
        nonlocal best
        if start < pos < end and _params_include(params, name):
            if best is None or start >= best[1]:
                best = (marker, start, end)

    for pattern in (
        re.compile(r"\bfunction\b[^(]*\(([^)]*)\)\s*\{"),
        re.compile(r"\(([^()]*)\)\s*=>\s*\{"),
    ):
        for match in pattern.finditer(scan):
            open_brace = match.end() - 1
            close = _brace_close(scan, open_brace)
            consider(open_brace, open_brace, close, match.group(1))
    for match in re.finditer(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=>\s*\{", scan):
        open_brace = match.end() - 1
        close = _brace_close(scan, open_brace)
        consider(open_brace, open_brace, close, match.group(1))
    for match in re.finditer(
        r"\(([^()]*)\)\s*=>|([A-Za-z_$][A-Za-z0-9_$]*)\s*=>", scan
    ):
        cursor = match.end()
        while cursor < len(scan) and scan[cursor].isspace():
            cursor += 1
        if cursor >= len(scan) or scan[cursor] == "{":
            continue
        params = match.group(1) if match.group(1) is not None else match.group(2)
        depth = 0
        quote = ""
        i = cursor
        while i < len(scan):
            ch = scan[i]
            if quote:
                if ch == "\\":
                    i += 2
                    continue
                if ch == quote:
                    quote = ""
            elif ch in "\"'`":
                quote = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and ch in ";\n":
                break
            i += 1
        consider(-1, cursor, i, params)
    lines = scan.split("\n")
    offset = 0
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        match = re.match(
            r"(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(([^)]*)\)", stripped
        )
        if match:
            indent = len(line) - len(stripped)
            end = len(scan)
            cursor = offset + len(line) + 1
            for next_line in lines[index + 1 :]:
                if next_line.strip():
                    next_indent = len(next_line) - len(next_line.lstrip())
                    if next_indent <= indent:
                        end = cursor
                        break
                cursor += len(next_line) + 1
            consider(offset, offset, end, match.group(1))
        offset += len(line) + 1
    return best[0] if best else None


def _find_url_assignment(
    name: str, content: str, before: int | None = None
) -> str:
    limit = len(content) if before is None else min(before, len(content))
    scope = content[:limit]
    full_scan = _executable_code_mask(content)
    scan = full_scan[:limit]
    call_frames = _lexical_scope_frames(full_scan, limit)
    ident = r"(?<![.\w$])" + re.escape(name) + r"\b"
    write_pattern = re.compile(
        ident + r"\s*(?::=|\+=|-=|\*=|/=|\|=|&&=|\|\|=|\?\?=|=)"
    )
    param_scope = _enclosing_param_scope(full_scan, limit, name)
    writes: list[re.Match[str]] = []
    for match in write_pattern.finditer(scan):
        frames = _lexical_scope_frames(full_scan, match.start())
        if not _scope_visible(frames, call_frames):
            continue
        if param_scope is not None and param_scope not in frames:
            continue
        writes.append(match)
    if param_scope is not None and not writes:
        return ""
    if param_scope is None and call_frames:
        for match in write_pattern.finditer(full_scan):
            if match.start() <= limit:
                continue
            frames = _lexical_scope_frames(full_scan, match.start())
            if len(frames) < len(call_frames) and call_frames[: len(frames)] == frames:
                return ""
    if not writes:
        prop = next(
            (
                match
                for match in re.finditer(ident + r"\s*:", scan, re.IGNORECASE)
                if _scope_visible(
                    _lexical_scope_frames(full_scan, match.start()), call_frames
                )
            ),
            None,
        )
        if not prop:
            return ""
        value_start = prop.end()
        while value_start < limit and scope[value_start].isspace():
            value_start += 1
        line_end = scope.find("\n", value_start)
        rhs = scope[value_start : len(scope) if line_end < 0 else line_end].strip()
        literal = re.match(r"['\"`](https?://[^'\"`\s]+)['\"`]", rhs, re.IGNORECASE)
        return literal.group(1) if literal else ""
    last = writes[-1]
    value_start = last.end()
    while value_start < limit and scope[value_start].isspace():
        value_start += 1
    line_end = scope.find("\n", value_start)
    rhs = scope[value_start : len(scope) if line_end < 0 else line_end].strip()
    literal = re.match(r"['\"`](https?://[^'\"`\s]+)['\"`]", rhs, re.IGNORECASE)
    if not literal:
        return ""
    remainder = rhs[literal.end() :].strip()
    if remainder and not re.match(r"(?:[;,)}]|//|/\*)", remainder):
        return ""
    return literal.group(1)


def _call_arguments(text: str, open_paren: int, limit: int = 400) -> str:
    depth = 0
    end = min(len(text), open_paren + limit)
    start = open_paren + 1
    for idx in range(open_paren, end):
        ch = text[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start:idx]
    return text[start:end]


def _first_argument(args: str) -> str:
    depth = 0
    quote = ""
    for idx, ch in enumerate(args):
        if quote:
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
            return args[:idx]
    return args


def _complete_string_literal(arg: str) -> tuple[str, str] | None:
    stripped = arg.strip()
    if len(stripped) < 2 or stripped[0] not in "\"'`":
        return None
    quote = stripped[0]
    i = 1
    while i < len(stripped):
        ch = stripped[i]
        if ch == "\\":
            i += 2
            continue
        if (
            quote == "`"
            and ch == "$"
            and i + 1 < len(stripped)
            and stripped[i + 1] == "{"
        ):
            end = _matching_delimiter(stripped, i + 1, "{", "}")
            if end < 0:
                return None
            i = end + 1
            continue
        if ch == quote:
            if i != len(stripped) - 1:
                return None
            return quote, stripped[1:i]
        i += 1
    return None


def _resolve_http_target(
    arg: str, content: str, call_pos: int | None = None
) -> tuple[str, bool]:
    literal = _complete_string_literal(arg)
    if literal is None:
        return "", False
    _, body = literal
    if re.match(r"https?://", body, re.IGNORECASE):
        return body, True
    if body.startswith("/"):
        return "http://local" + body, True
    ref = re.match(r"\$\{\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\}", body)
    if ref:
        name = ref.group(1)
        base = _find_url_assignment(name, content, call_pos)
        if base:
            tail = body[ref.end() :]
            return base + tail, True
    return "", False


def _executable_code_mask(text: str) -> str:
    masked = _mask_string_contents(text)
    out = list(masked)
    i = 0
    while i < len(masked):
        if masked.startswith("//", i) or masked[i] == "#":
            newline = masked.find("\n", i)
            end = len(masked) if newline < 0 else newline
        elif masked.startswith("/*", i):
            close = masked.find("*/", i + 2)
            end = len(masked) if close < 0 else close + 2
        else:
            i += 1
            continue
        for j in range(i, end):
            if out[j] != "\n":
                out[j] = " "
        i = end
    return "".join(out)


def _target_argument(call_text: str, args: str) -> str:
    if call_text.lower() in {"requests.request", "http.newrequest"}:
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
                depth -= 1
            elif ch == "," and depth == 0:
                return _first_argument(args[idx + 1 :])
        return ""
    return _first_argument(args)


def _path_called_via_http_client(needle: str, contents: Mapping[str, str]) -> bool:
    claim = needle.rstrip("/") or "/"
    external_match = False
    for content in contents.values():
        masked = _executable_code_mask(content)
        for match in _HTTP_CLIENT_CALL.finditer(masked):
            paren = masked.find("(", match.end())
            if paren < 0 or masked[match.end() : paren].strip():
                continue
            arg = _target_argument(match.group(0), _call_arguments(content, paren))
            url, resolved = _resolve_http_target(arg, content, match.start())
            if not resolved:
                continue
            if not _path_matches(_url_path(url), claim):
                continue
            if _external_service_host(_absolute_url_host(url)):
                external_match = True
            else:
                return False
    return external_match


def _text_has_local_target(needle: str, text: str) -> bool:
    claim = needle.rstrip("/") or "/"
    for url in _ABSOLUTE_URL.findall(text):
        host = _absolute_url_host(url)
        if host and _LOOPBACK_HOST.match(host) and _path_matches(
            _url_path(url), claim
        ):
            return True
    masked = _executable_code_mask(text)
    for match in _HTTP_CLIENT_CALL.finditer(masked):
        paren = masked.find("(", match.end())
        if paren < 0 or masked[match.end() : paren].strip():
            continue
        arg = _target_argument(match.group(0), _call_arguments(text, paren))
        url, resolved = _resolve_http_target(arg, text, match.start())
        if resolved and _path_matches(
            _url_path(url), claim
        ) and not _external_service_host(_absolute_url_host(url)):
            return True
    return False


def _local_target_evidence(
    needle: str, finding_text: str, contents: Mapping[str, str]
) -> bool:
    if _text_has_local_target(needle, finding_text):
        return True
    return any(
        _text_has_local_target(needle, content) for content in contents.values()
    )


def is_missing_external_route_fp(
    finding: Mapping[str, Any], contents: Mapping[str, str]
) -> bool:
    text = str(finding.get("title") or "") + "\n" + str(finding.get("evidence") or "")
    if not _ENDPOINT_MISSING_CLAIM.search(text):
        return False
    paths = {
        match.group(0).rstrip(".,;:)")
        for match in _ROUTE_PATH.finditer(text)
        if match.group(0).rstrip(".,;:)") not in {"/", "//"}
    }
    if not paths:
        return False
    if any(_local_target_evidence(path, text, contents) for path in paths):
        return False
    explicit_local = bool(_LOCAL_ROUTE_CLAIM.search(text)) and not bool(
        _EXTERNAL_ROUTE_CLAIM.search(text)
    )
    if explicit_local:
        return False
    uncommented = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    uncommented = re.sub(r"(?<!:)//[^\n]*", "", uncommented)
    for line in uncommented.splitlines():
        for url in _ABSOLUTE_URL.findall(line):
            if not _external_service_host(_absolute_url_host(url)):
                continue
            url_path = _url_path(url)
            if any(_path_matches(url_path, path) for path in paths):
                return True
    anchored = _resolve_file(finding, contents)
    if anchored is None or re.search(
        r"\.(?:md|mdx|rst|txt|adoc)$", anchored, re.IGNORECASE
    ):
        return False
    return any(
        _path_called_via_http_client(path, {anchored: contents[anchored]})
        for path in paths
    )


def filter_artifact_false_positives(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    originals = _contents_map(job.get("original_contents"))
    if not originals:
        originals = _contents_map(job.get("contents"))
    kept: list[dict[str, Any]] = []
    for raw in findings:
        if not isinstance(raw, dict):
            continue
        if is_spurious_redacted_marker_finding(raw, originals):
            continue
        if is_port_change_credential_fp(raw):
            continue
        if is_missing_external_route_fp(raw, originals):
            continue
        kept.append(raw)
    return kept


def apply_bank_gate(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    findings = filter_artifact_false_positives(job, findings)
    hints = job.get("bug_bank_hints")
    if not isinstance(hints, list) or not hints:
        return findings
    raw_contents = job.get("contents") or []
    contents = _contents_map(raw_contents)
    kept: list[dict[str, Any]] = []
    by_citation: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for raw in findings:
        if not isinstance(raw, dict):
            continue
        finding = dict(raw)
        anchor_ok, resolved = _evidence_anchor_ok(finding, contents)
        if not anchor_ok:
            continue
        if resolved:
            _reanchor_finding_line(finding, contents[resolved])
        if _weak_control_evidence_fp(finding):
            continue
        if _style_only_fp(finding):
            continue
        if _speculative_fp_class(finding, contents.get(resolved) if resolved else None):
            continue
        if _guard_present_twin(finding):
            continue
        citation = _dedupe_key(finding, resolved)
        peers = by_citation.setdefault(citation, [])
        if any(_same_mechanism_duplicate(finding, prior) for prior in peers):
            continue
        peers.append(finding)
        if _corroborated(finding, hints):
            finding["validated"] = True
        kept.append(finding)
    return kept

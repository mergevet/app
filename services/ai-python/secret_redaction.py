"""Comprehensive secret redaction for provider-bound and published text.

This module is the second layer behind the sensitive-name assignment
redaction in ``review_pipeline.redact_sensitive``. It masks secrets that
carry no sensitive variable name at all:

* known credential formats (provider API keys, GitHub/GitLab/Slack/AWS/
  Stripe/Google tokens, JWTs, PEM private keys, URL userinfo passwords,
  webhook URLs) wherever they appear, quoted or not;
* plain string literals whose content is secret-shaped: high Shannon
  entropy with mixed character classes, a secret-bearing substring
  (including leetspeak spellings such as ``s3cr3t``), or a moderately
  random literal in an authentication-flavoured context;
* unquoted high-entropy tokens in prose, comments, and diffs.

Placeholder and environment-lookup traps are preserved verbatim so a
reviewer can still see that the code is safe: ``os.environ["API_KEY"]``,
``process.env.API_TOKEN``, ``"your-api-key-here"``, ``"changeme"``,
``"<insert-token>"``, ``"${API_KEY}"`` and similar values are not masked.

Honest limits: a low-entropy passphrase with spaces assigned to an
innocuous name, a short PIN-like literal, a hex string that is
indistinguishable from a digest, or a secret split across concatenated
fragments with no secret-shaped fragment cannot be recognised by shape
alone. Sensitive-name assignments are still masked regardless of shape
by the caller. Treat review inputs as external transit and keep real
production secrets out of submitted code.
"""

from __future__ import annotations

import math
import re
from collections import Counter

REDACTED = "[REDACTED]"

# ---------------------------------------------------------------------------
# Placeholder / environment traps
# ---------------------------------------------------------------------------

_PLACEHOLDER_EXACT = {
    "",
    "changeme",
    "change-me",
    "change_me",
    "placeholder",
    "redacted",
    "[redacted]",
    "none",
    "null",
    "undefined",
    "true",
    "false",
    "your-key",
    "your-token",
    "your-secret",
    "your-password",
    "insert-key",
    "insert-token",
    "replace-me",
    "replace_me",
    "xxx",
    "xxxx",
    "xxxxxxxx",
    "***",
    "...",
    "n/a",
    "na",
    "not-set",
    "not_set",
    "unset",
}

_PLACEHOLDER_PREFIX = re.compile(
    r"^(?:your[-_]|example[-_]|"
    r"placeholder[-_]|replace[-_]|insert[-_]|enter[-_]|put[-_]your[-_]|"
    r"change[-_]?me\b|todo\b|<|\$\{|{{|%[sd]|\{\d+\})",
    re.I,
)
_PLACEHOLDER_WORD = re.compile(
    r"(?:placeholder|changeme|change[-_]me|(?:fake|dummy|sample|test)[-_](?:api[-_]?key|token|secret|password|key|credential)|your[-_](?:api[-_]?key|token|secret|password|key)|"
    r"replace[-_]with|insert[-_](?:your|api|token|secret|key)|example\.com)",
    re.I,
)
_REPEATED_CHAR = re.compile(r"^(.)\1{3,}$")
_ONLY_X_OR_STAR = re.compile(r"^[xX*._-]{3,}$")
_TEMPLATE_EXPR = re.compile(r"\$\{[^{}\s]{1,128}\}|\{\{[^{}\s]{1,128}\}\}")
_TEMPLATE_REFERENCE = re.compile(
    r"^[A-Za-z_$][A-Za-z0-9_$]*"
    r"(?:(?:\??\.[A-Za-z_$][A-Za-z0-9_$]*)|(?:\[\s*['\"][^'\"\n]{1,64}['\"]\s*\]))*$"
)
_ROUTE_TEMPLATE_CHARS = re.compile(r"^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*$")
_COMMAND_LABEL = re.compile(r"^[a-z][a-z0-9-]*(?::[a-z][a-z0-9-]*)+$")
_COMMAND_LABEL_CONTEXT = re.compile(
    r"\b(?:cmd|commands?|scripts?|exec\w*|shell|bash|zsh|sh|npm|pnpm|yarn|npx|run|cli)\b",
    re.IGNORECASE,
)
_CREDENTIAL_OPTION_ARGUMENT = re.compile(
    r"(?:^|[\s,(\[])(?:['\"])?"
    r"(?:-u|-U|-p|-H|--user|--proxy-user|--password|--pass|--passwd|--token|--secret|--api-key|--auth|--header)"
    r"(?:['\"])?\s*(?:,|:|=)?\s*$",
    re.IGNORECASE,
)
_SCHEME_ONLY = re.compile(r"(?:bearer|basic|token|negotiate|oauth|digest)\s*", re.I)


def is_safe_template_reference(expr: str) -> bool:
    """Return True when a template expression body is a variable or dotted
    (or bracket-indexed) reference rather than an embedded literal."""
    return bool(_TEMPLATE_REFERENCE.match(expr.strip()))


def is_scheme_only_value(value: str) -> bool:
    """Return True for a bare authentication scheme word."""
    return bool(_SCHEME_ONLY.fullmatch(value.strip()))


def has_unsafe_template_expr(value: str) -> bool:
    """Return True when any ``${...}``/``{{...}}`` in *value* embeds
    something other than a plain reference (for example a quoted literal)."""
    for match in _TEMPLATE_EXPR.finditer(value):
        token = match.group(0)
        body = token[2:-1] if token.startswith("${") else token[2:-2]
        if not is_safe_template_reference(body):
            return True
    return False


def is_placeholder_value(value: str) -> bool:
    """Return True for obvious placeholder / template values (traps)."""
    inner = value.strip().strip("\"'`").strip()
    if not inner:
        return True
    if has_quoted_template_literal(inner):
        return False
    low = inner.lower()
    if low in _PLACEHOLDER_EXACT:
        return True
    if _REPEATED_CHAR.match(inner) or _ONLY_X_OR_STAR.match(inner):
        return True
    if inner.startswith("<") and inner.endswith(">"):
        return True
    if inner.startswith("${") and inner.endswith("}"):
        return is_safe_template_reference(inner[2:-1])
    if inner.startswith("{{") and inner.endswith("}}"):
        return is_safe_template_reference(inner[2:-2])
    if _PLACEHOLDER_PREFIX.match(inner):
        return True
    # A placeholder phrase embedded in a short template value, e.g.
    # "sk-your-api-key-here" or "replace-with-a-generated-secret".
    if len(inner) <= 64 and _PLACEHOLDER_WORD.search(inner):
        return True
    return False


_ENV_REFERENCE = re.compile(
    r"""(?:os\.environ(?:\.get)?\s*(?:\[\s*["'][^"']+["']\s*\]|\(\s*["'][^"']+["']\s*(?:\)|,))"""
    r"""|os\.getenv\s*\(\s*["'][^"']+["']\s*(?:\)|,)"""
    r"""|process\.env(?:\.[A-Za-z_][A-Za-z0-9_]*|\[\s*["'][^"']+["']\s*\])"""
    r"""|Deno\.env\.get\s*\(\s*["'][^"']+["']\s*(?:\)|,)"""
    r"""|System\.getenv\s*\(\s*["'][^"']+["']\s*\)"""
    r"""|(?:getenv|env)\s*\(\s*["'][^"']+["']\s*(?:\)|,)"""
    r"""|ENV\s*\[\s*["'][^"']+["']\s*\]"""
    r"""|\$_ENV\s*\[\s*["'][^"']+["']\s*\]"""
    r"""|\$\{[A-Za-z_][A-Za-z0-9_]*\}"""
    r"""|\$[A-Z][A-Z0-9_]{2,})""",
)
# A dotted attribute reference carries no literal secret value, e.g.
# ``settings.db_password`` or ``config.api.key``. A bare word does not
# qualify: in prose ``password = topsecretpw456`` must stay masked.
_DOTTED_REFERENCE = re.compile(
    r"^(?:settings|config|configuration|self|cls|env|options|opts|props|state|store|vault|secrets|credentials)"
    r"(?:\.[A-Za-z_][A-Za-z0-9_]*)+$"
    r"|^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
    r"\.(?:[A-Za-z0-9_]*?(?:secret|token|credential|password|passwd|api[_-]?key|private[_-]?key|access[_-]?key)[A-Za-z0-9_]*)$",
    re.I,
)
_BARE_SAFE_VALUE = re.compile(r"^(?:None|null|undefined|True|False|true|false|nil)$")


def env_reference_span(text: str, start: int = 0) -> int:
    """Return the end offset of an env lookup at *start*, or -1."""
    match = _ENV_REFERENCE.match(text, start)
    return match.end() if match else -1


def is_safe_template_literal(
    value: str, *, route_templates: bool = True, allow_scheme: bool = False
) -> bool:
    """Return True for a backtick template of route text, placeholders,
    or an auth scheme plus interpolations.

    ``headers.Authorization = `Bearer ${token}``` and
    ``url: `/v1/programs/${id}``` contain no literal secret; masking the
    whole template hides ordinary source structure from the reviewer.
    Sensitive assignments pass ``route_templates=False`` so a route-shaped
    template can never smuggle a literal credential past masking.
    """
    stripped = value.strip()
    if len(stripped) < 3 or stripped[0] != "`" or stripped[-1] != "`":
        return False
    inner = stripped[1:-1]
    if not _TEMPLATE_EXPR.search(inner):
        return False
    if has_unsafe_template_expr(inner):
        return False
    literal = _TEMPLATE_EXPR.sub("", inner).strip()
    if not literal or (allow_scheme and _SCHEME_ONLY.fullmatch(literal)) or is_placeholder_value(literal):
        return True
    if not route_templates:
        return False
    substituted = _TEMPLATE_EXPR.sub("x", inner).strip()
    if any(ch.isspace() for ch in substituted):
        return False
    if _PATH_LIKE.match(substituted):
        return True
    return bool(_ROUTE_TEMPLATE_CHARS.match(substituted))


def is_safe_assignment_value(value: str, *, allow_scheme: bool = False) -> bool:
    """Return True when a sensitive assignment value is a trap to preserve.

    Covers quoted/bare placeholders, environment lookups, empty and
    null-like values, template references, route templates, and dotted
    attribute references. An auth scheme word is only a safe value when
    *allow_scheme* is set (authorization headers); under any other
    sensitive assignment key it is masked. Anything else assigned to a
    sensitive name is masked by the caller regardless of shape.
    """
    stripped = value.strip().rstrip(",;)")
    if not stripped:
        return True
    if _BARE_SAFE_VALUE.match(stripped):
        return True
    if env_reference_span(stripped) == len(stripped):
        return True
    if _DOTTED_REFERENCE.match(stripped):
        return True
    if len(stripped) >= 2 and stripped[0] in "\"'`" and stripped[-1] == stripped[0]:
        inner = stripped[1:-1]
        if stripped[0] == "`":
            if is_safe_template_literal(
                stripped, route_templates=False, allow_scheme=allow_scheme
            ):
                return True
            # A backtick template that failed the template check must not
            # fall back to the "${...}" placeholder exemption: a trailing
            # literal such as `${prefix}hunter2` is a credential.
            if _TEMPLATE_EXPR.search(inner):
                return False
            return is_placeholder_value(inner)
        if allow_scheme and is_scheme_only_value(inner):
            return True
        return is_placeholder_value(inner)
    return is_placeholder_value(stripped)


# ---------------------------------------------------------------------------
# Known credential formats
# ---------------------------------------------------------------------------

_PEM_BLOCK = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----)"
    r"([\s\S]*?)"
    r"(-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----|$)"
)
_URL_USERINFO = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]{0,31}://[^\s/@:\"'?#]{0,128}:)([^\s/@\"'?#]{1,256})(@)"
)
_KNOWN_TOKEN = re.compile(
    r"(?:"
    r"sk-ant-(?:api03-)?[A-Za-z0-9_-]{20,}"
    r"|sk-proj-[A-Za-z0-9_-]{20,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-[A-Za-z0-9-]{10,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|whsec_[A-Za-z0-9_-]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{30,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|vf_(?:live|test)_[A-Za-z0-9_-]{12,}"
    r"|dop_v1_[a-f0-9]{64}"
    r"|shpat_[a-fA-F0-9]{32}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{58}"
    r"|eyJ[A-Za-z0-9_-]{10,256}\.[A-Za-z0-9_-]{10,256}\.[A-Za-z0-9_-]{10,256}"
    r"|https://hooks\.slack\.com/services/[A-Za-z0-9/._-]{20,}"
    r"|https://(?:discord\.com|discordapp\.com)/api/webhooks/[0-9]+/[A-Za-z0-9_-]{20,}"
    r")"
)
_LINE_BREAK = re.compile(r"\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]")


def _preserved_breaks(text: str) -> str:
    return "".join(
        match.group(0)
        for match in re.finditer(r"\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]", text)
    )


def redact_known_secrets(text: str) -> str:
    """Mask PEM blocks, URL passwords, and known token formats anywhere."""

    def mask_pem(match: re.Match[str]) -> str:
        begin, body, end = match.groups()
        return begin + REDACTED + _preserved_breaks(body) + end

    def mask_url(match: re.Match[str]) -> str:
        prefix, password, at = match.groups()
        if is_placeholder_value(password):
            return match.group(0)
        return prefix + REDACTED + at

    def mask_token(match: re.Match[str]) -> str:
        if is_placeholder_value(match.group(0)):
            return match.group(0)
        return REDACTED

    result = _PEM_BLOCK.sub(mask_pem, text)
    result = _URL_USERINFO.sub(mask_url, result)
    return _KNOWN_TOKEN.sub(mask_token, result)


# ---------------------------------------------------------------------------
# Entropy / context literal detection
# ---------------------------------------------------------------------------

_QUOTED_LITERAL = re.compile(
    r"(?<![A-Za-z0-9_])(?P<prefix>[rRbBfFuU]{0,2})"
    r"(?P<quote>\"\"\"|'''|\"|'|`)"
    r"(?P<inner>(?:\\[\s\S]|(?!(?P=quote))[^\\])*?)"
    r"(?P=quote)"
)
_UNQUOTED_TOKEN = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9][A-Za-z0-9_+/=-]{23,}")
_HEX_DIGEST = re.compile(r"^(?:0x)?[0-9a-fA-F]{16,128}$")
_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SEMVER_OR_DATE = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?$|^\d{4}-\d{2}-\d{2}(?:[T ].*)?$")
_IP_OR_HOST = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?$|^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?(?:/.*)?$", re.I)
_KEBAB_OR_SNAKE = re.compile(r"^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)+$")
_CAMEL_WORD = re.compile(r"^[a-z]+(?:[A-Z][a-z]+)+[0-9]*$|^[A-Z][a-z]+(?:[A-Z][a-z]+)*[0-9]*$")
_WORD_WITH_DIGIT_SUFFIX = re.compile(r"^[A-Za-z]+[0-9]{1,4}$")
_PATH_LIKE = re.compile(r"^(?:[A-Za-z]:)?[./~]?[\w.-]+(?:/[\w.-]+)+/?$|^\.?[\w-]+\.[A-Za-z0-9]{1,8}$")
_EMAIL_LIKE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CSS_COLOR = re.compile(r"^#[0-9a-fA-F]{3,8}$")
_ENV_NAME_CONTEXT = re.compile(
    r"(?:environ(?:\.get)?|getenv|LookupEnv|process\.env|Deno\.env(?:\.get)?|ENV|\$_ENV|env)\s*(?:\(|\[)\s*$", re.I
)
_AUTH_CONTEXT = re.compile(
    r'(?:auth|login|logon|connect|credential|session|cookie|bearer|signing|'
    r'encrypt|decrypt|vault|passwd|password|secret|token|api[_-]?key|'
    r'private[_-]?key|access[_-]?key|header)',
    re.I,
)
_GENERIC_ASSIGNMENT = re.compile(
    r"\b(?:const|let|var|val|x|y|z|k|v|s|cfg|config|value|data|item|thing|key|auth|cred|"
    r"settings|options|opts)\b[^=\n]{0,24}(?:[:=]|:=|=>)\s*$",
    re.I,
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_SECRET_SUBSTRING = re.compile(
    r"(?:secret|password|passwd|credential|apikey|privatekey|accesstoken|authtoken|token)"
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _character_classes(value: str) -> int:
    classes = 0
    if any(ch.islower() for ch in value):
        classes += 1
    if any(ch.isupper() for ch in value):
        classes += 1
    if any(ch.isdigit() for ch in value):
        classes += 1
    if any(not ch.isalnum() for ch in value):
        classes += 1
    return classes


def _is_word_like(value: str) -> bool:
    return bool(
        _KEBAB_OR_SNAKE.match(value)
        or _CAMEL_WORD.match(value)
        or _WORD_WITH_DIGIT_SUFFIX.match(value)
    )


def has_quoted_template_literal(value: str) -> bool:
    """Return True when a template interpolation embeds a quoted or
    backtick literal, which can carry a credential; ordinary computed
    expressions such as ``${id+1}`` are not flagged."""
    for match in _TEMPLATE_EXPR.finditer(value):
        token = match.group(0)
        body = token[2:-1] if token.startswith("${") else token[2:-2]
        if is_safe_template_reference(body):
            continue
        if re.search(r"['\"`]", body):
            return True
    return False


def is_secret_shaped_literal(inner: str, context_before: str = "", context_after: str = "") -> bool:
    """Return True when a plain string literal looks like a secret value.

    ``context_before`` is the text preceding the literal on its line;
    ``context_after`` is the short text following it. Placeholder, env,
    path, URL, digest, UUID, version, and ordinary identifier literals
    are preserved.
    """
    value = inner.strip()
    if len(value) < 8 or len(value) > 4096:
        return False
    if is_placeholder_value(value):
        return False
    if _TEMPLATE_EXPR.search(value) and has_quoted_template_literal(value):
        return True
    if any(ch.isspace() for ch in value):
        # Passphrases with spaces are only recognised under a sensitive
        # name (masked by the caller) or as a known format / PEM block.
        return False
    # A quoted dict/object key or header name is a label, not a value.
    if context_after.lstrip().startswith(":") and re.fullmatch(r"[A-Za-z0-9_-]+", value):
        return False
    # A header name in a header lookup is a label, not a value.
    if "header" in context_before.lower() and re.fullmatch(
        r"[A-Za-z]+(?:-[A-Za-z]+)+", value
    ):
        return False
    # An uppercase snake identifier is an environment variable name
    # (a label), wherever it appears.
    if re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", value):
        return False
    # An environment variable name inside a lookup is a label.
    if _ENV_NAME_CONTEXT.search(context_before) and re.fullmatch(r"[A-Z][A-Z0-9_]*", value):
        return False
    if "://" in value:
        # URL credentials are masked by redact_known_secrets; the URL
        # itself stays visible for review context.
        return False
    if _TEMPLATE_EXPR.search(value):
        substituted = _TEMPLATE_EXPR.sub("x", value)
        if _PATH_LIKE.match(substituted) or _ROUTE_TEMPLATE_CHARS.match(substituted):
            # Route/URL templates such as `/v1/programs/${id}` carry no
            # literal secret in the expressions; the literal segments
            # must still pass the same secret checks as plain literals.
            literal = _TEMPLATE_EXPR.sub("", value)
            if not literal.strip():
                return False
            return is_secret_shaped_literal(literal, context_before, context_after)
    if (
        _UUID.match(value)
        or _SEMVER_OR_DATE.match(value)
        or _IP_OR_HOST.match(value)
        or _EMAIL_LIKE.match(value)
        or _CSS_COLOR.match(value)
        or _PATH_LIKE.match(value)
    ):
        return False

    entropy = shannon_entropy(value)
    classes = _character_classes(value)
    auth_context = bool(_AUTH_CONTEXT.search(context_before[-120:]))
    generic_assignment = bool(_GENERIC_ASSIGNMENT.search(context_before[-80:]))
    without_block_comments = re.sub(
        r"/\*.*?\*/", " ", context_before, flags=re.DOTALL
    )

    def strip_line_comment(match: re.Match[str]) -> str:
        if re.search(
            r"[A-Za-z][A-Za-z0-9+.-]*:$",
            without_block_comments[: match.start()],
        ):
            return match.group(0)
        return " "

    option_context = re.sub(
        r"//[^\n]*", strip_line_comment, without_block_comments
    )[-120:]

    if _HEX_DIGEST.match(value):
        # Indistinguishable from a digest/checksum unless the context
        # says it is being used as a credential.
        return auth_context and len(value) >= 24

    normalized = value.lower().translate(_LEET).replace("-", "").replace("_", "")
    if (
        _SECRET_SUBSTRING.search(normalized)
        and not _is_word_like(value)
        and not (
            _COMMAND_LABEL.match(value)
            and not auth_context
            and not _CREDENTIAL_OPTION_ARGUMENT.search(option_context)
            and _COMMAND_LABEL_CONTEXT.search(
                context_before[-160:] + " " + context_after[:80]
            )
        )
    ):
        # e.g. "s3cr3tvalue", "dev-secret-123", "myPasswordValue1".
        # Pure labels such as "secret" / "token" are placeholders above
        # or too short; kebab/snake identifiers such as "secret-leak"
        # (a pattern class name) stay visible. Colon-joined command
        # labels such as "verify:secrets" stay visible only in command
        # or script context outside an authentication context;
        # "account:secret" passed to login() is still treated as a
        # credential candidate, as is btoa("alice:supersecret") with
        # no command context.
        if any(ch.isdigit() for ch in value) or len(value) >= 14:
            return True

    # Authentication-flavoured context outranks word-like shape: a
    # word-plus-digits literal passed to login/connect is a credential
    # candidate even though the same shape is a harmless label elsewhere.
    if auth_context and len(value) >= 10 and entropy >= 3.0 and classes >= 3:
        return True

    if _is_word_like(value):
        return False

    # High-entropy literal anywhere: random token assigned to an
    # innocuous name, passed as an argument, or sitting in a list.
    if len(value) >= 20 and entropy >= 4.0 and classes >= 3:
        return True
    if len(value) >= 16 and entropy >= 3.7 and classes >= 3 and any(ch.isdigit() for ch in value):
        return True
    if auth_context and len(value) >= 16 and entropy >= 3.4 and classes >= 2:
        return True
    # Generic assignment (const x = "...", cfg = "...") with a
    # moderately random value whose digits are interleaved, not a
    # word-plus-year label such as "Dashboard2026".
    if generic_assignment and len(value) >= 12 and entropy >= 3.5 and classes >= 3:
        return True
    if generic_assignment and len(value) >= 10 and entropy >= 3.6 and classes >= 2:
        return True
    return False


def redact_secret_literals(text: str) -> str:
    """Mask secret-shaped quoted literals and unquoted random tokens."""

    def mask_quoted(match: re.Match[str]) -> str:
        quote = match.group("quote")
        inner = match.group("inner")
        start = match.start()
        window = text[max(0, start - 160) : start]
        context_before = window.rsplit("\n", 1)[-1]
        context_after = text[match.end() : match.end() + 24]
        if quote in ("'", '"') and ("\n" in inner or "\r" in inner):
            return "\n".join(
                redact_secret_literals(line)
                for line in re.split(r"\r\n|\r|\n", match.group(0))
            )
        if len(inner) > 4096:
            return match.group(0)
        # Unescape only for shape analysis; replacement is wholesale.
        analysis = re.sub(r"\\(.)", r"\1", inner, flags=re.S)
        if is_secret_shaped_literal(analysis, context_before, context_after):
            return match.group("prefix") + quote + REDACTED + _preserved_breaks(inner) + quote
        return match.group(0)

    result = _QUOTED_LITERAL.sub(mask_quoted, text)

    def mask_unquoted(match: re.Match[str]) -> str:
        token = match.group(0)
        if len(token) > 512 or token == REDACTED or is_placeholder_value(token):
            return token
        start = match.start()
        window = result[max(0, start - 160) : start]
        context_before = window.rsplit("\n", 1)[-1]
        if len(token) >= 24 and is_secret_shaped_literal(token, context_before):
            # is_secret_shaped_literal already requires high entropy
            # for context-free values; keep the length floor so long
            # identifiers in prose are not churned.
            if shannon_entropy(token) >= 4.0:
                return REDACTED
        return token

    return _UNQUOTED_TOKEN.sub(mask_unquoted, result)



_ENV_FALLBACK = re.compile(
    r'(?P<prefix>(?:os\.environ(?:\.get)?|os\.getenv'
    r'|process\.env(?:\.[A-Za-z_][A-Za-z0-9_]*|\[\s*["\'][^"\']+["\']\s*\])'
    r'|Deno\.env\.get|System\.getenv|(?:getenv|env))\s*'
    r'(?:\[\s*["\'][^"\']+["\']\s*\]\s*)?'
    r'(?:\(\s*["\'][^"\']+["\']\s*\)\s*(?:\|\||\?\?|\bor\b)'
    r'|(?:\(\s*["\'][^"\']+["\']\s*)?(?:,|\|\||\?\?|\bor\b))\s*)'
    r'(?P<quote>\"\"\"|' + "'''" + r'|["\'`])(?P<inner>(?:\\.|(?!\2)[^\\])*?)(?P=quote)'
)


def redact_env_fallbacks(text: str) -> str:
    """Mask a literal fallback after an environment lookup.

    The lookup stays visible (trap); the fallback is a real
    hardcoded secret whatever its shape, unless it is itself a
    placeholder.
    """

    if "env" not in text.lower():
        return text

    def mask(match: re.Match[str]) -> str:
        if is_placeholder_value(match.group('inner')):
            return match.group(0)
        quote = match.group('quote')
        return (
            match.group('prefix')
            + quote
            + REDACTED
            + _preserved_breaks(match.group('inner'))
            + quote
        )

    return _ENV_FALLBACK.sub(mask, text)


def redact_comprehensive(text: str) -> str:
    """Mask known formats plus secret-shaped literals in *text*."""
    return redact_secret_literals(redact_env_fallbacks(redact_known_secrets(text)))

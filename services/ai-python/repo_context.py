"""Deterministic, offline repository-context packs for review jobs.

Given a unified diff and a local repository root, this module builds the
code context a reviewer needs around the changed lines:

* the changed files and hunks, parsed from the diff itself;
* the symbols the diff touches: names defined on added lines and referenced
  names whose definitions exist in the repository;
* the repository definitions of those symbols;
* caller and callee relations — Python is resolved with ``ast``; Go,
  TypeScript/JavaScript, Rust and Java use bounded regular-expression
  heuristics over definitions and call-shaped occurrences;
* the surrounding function (or class) bodies that contain changed lines,
  plus padded regions for module-level changes;
* the imports of the changed files;
* test files that reference the changed symbols or the changed files.

Everything is packed into a token budget split 1:1 between changed code
(surrounding-function regions) and context (callers, definitions, callees,
tests). Each half is capped at half the budget; unused capacity on one side
does not spill into the other.

The pack is fully deterministic: the same diff and repository state always
produce the same output. There is no network I/O and no global state; the
only inputs are the diff text and files under the repository root. Scanning
is bounded (file count, total bytes, per-file bytes) so a huge repository
cannot make the builder unbounded.

Failure policy is fail-soft: files that are missing, unreadable, too large
or of an unsupported language never raise — they are recorded in
``RepoContext.warnings`` and simply contribute less context. Deleted files
are expected to be absent on disk and produce no warning. Only programming
errors raise: a non-string diff, a non-path repository root, or an invalid
``RepoContextConfig``.

The disk state is treated as the post-change (head) state of the diff:
added line numbers from hunks index into the current file contents.
"""

from __future__ import annotations

import ast
import dataclasses
import math
import os
import re
from typing import Any

__all__ = [
    "BudgetReport",
    "ChangedFile",
    "ContextSnippet",
    "Definition",
    "DiffHunk",
    "ImportRef",
    "Relation",
    "RepoContext",
    "RepoContextConfig",
    "SymbolRef",
    "build_repo_context",
    "estimate_tokens",
]

# Rough characters-per-token for code text; only used for budgeting.
_TOKEN_CHARS = 4
_MIN_HALF_TOKENS = 16

_REGION_FALLBACK_PAD = 5
_CALLER_PAD = 20
_BRACE_SCAN_LINES = 400
_MAX_IMPORTS_PER_FILE = 200
_MAX_CALLER_EDGES = 256
_MAX_CALLEE_EDGES = 256
_MAX_WARNINGS = 200

_IGNORED_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", ".github", ".gitlab", ".idea", ".vscode",
        ".circleci", "__pycache__", ".mypy_cache", ".pytest_cache",
        ".ruff_cache", ".tox", ".venv", "venv", "node_modules", "vendor",
        "dist", "build", "target", "out", "coverage", ".next", ".nuxt",
        "obj", "bin",
    }
)

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_PY_DEF_LINE_RES = (
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)"),
    re.compile(r"^\s*class\s+([A-Za-z_]\w*)"),
)
_GO_DEF_LINE_RES = (
    re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("),
    re.compile(r"^type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b"),
)
_TS_DEF_LINE_RES = (
    re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("),
    re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)"),
    re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?="
        r"\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"
    ),
    re.compile(
        r"^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?"
        r"(?:public\s+|private\s+|protected\s+|static\s+|readonly\s+|async\s+)*"
        r"([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^;{)]*\)\s*(?::\s*[^{;]+)?\{"
    ),
)
_RUST_DEF_LINE_RES = (
    re.compile(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:unsafe\s+)?"
        r"(?:extern\s+(?:\"[^\"]*\"\s+)?)?(?:async\s+)?fn\s+([A-Za-z_]\w*)"
    ),
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_]\w*)"),
)
_JAVA_DEF_LINE_RES = (
    re.compile(
        r"^\s*(?:(?:public|private|protected|static|final|abstract|"
        r"synchronized|native|default|strictfp)\s+)*(?:<[^>]+>\s*)?"
        r"[\w<>\[\],.?\s]*?([A-Za-z_]\w*)\s*\([^;)]*\)\s*"
        r"(?:throws\s+[\w.,\s]+)?\{"
    ),
    re.compile(r"\b(?:class|interface|enum)\s+([A-Za-z_]\w*)"),
)

_DEF_LINE_RES = {
    "python": _PY_DEF_LINE_RES,
    "go": _GO_DEF_LINE_RES,
    "typescript": _TS_DEF_LINE_RES,
    "javascript": _TS_DEF_LINE_RES,
    "rust": _RUST_DEF_LINE_RES,
    "java": _JAVA_DEF_LINE_RES,
}

_GO_FUNC_RE = re.compile(r"^func\s+(?:\(([^)]*)\)\s*)?([A-Za-z_]\w*)\s*\(")
_GO_TYPE_RE = re.compile(r"^type\s+([A-Za-z_]\w*)\s+(struct|interface)\b")
_RUST_FN_RE = _RUST_DEF_LINE_RES[0]
_RUST_TYPE_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(struct|enum|trait)\s+([A-Za-z_]\w*)")
_RUST_IMPL_RE = re.compile(r"^\s*impl(?:<[^>]*>)?\s+(?:[\w:]*::)?([A-Za-z_]\w*)")
_JAVA_METHOD_RE = _JAVA_DEF_LINE_RES[0]
_JAVA_CLASS_RE = re.compile(r"\b(?:class|interface|enum)\s+([A-Za-z_]\w*)")

_PY_KEYWORDS = frozenset(
    "False None True and as assert async await break class continue def del "
    "elif else except finally for from global if import in is lambda nonlocal "
    "not or pass raise return try while with yield match case type self cls "
    "_ soft".split()
)
_PY_BUILTINS = frozenset(
    "abs all any ascii bin bool bytearray bytes callable chr classmethod "
    "compile complex delattr dict dir divmod enumerate eval exec filter float "
    "format frozenset getattr globals hasattr hash help hex id input int "
    "isinstance issubclass iter len list locals map max min next object oct "
    "open ord pow print property range repr reversed round set setattr slice "
    "sorted staticmethod str sum super tuple type vars zip Exception "
    "ValueError TypeError KeyError IndexError RuntimeError OSError "
    "AttributeError StopIteration NameError ArithmeticError LookupError".split()
)
_GO_KEYWORDS = frozenset(
    "break case chan const continue default defer else fallthrough for func "
    "go goto if import interface map package range return select struct switch "
    "type var make new len cap append copy delete panic recover print println "
    "close nil true false iota error string int int8 int16 int32 int64 uint "
    "uint8 uint32 uint64 bool byte rune float32 float64 complex64 complex128 "
    "any comparable".split()
)
_TS_KEYWORDS = frozenset(
    "abstract any as async await bigint boolean break case catch class const "
    "constructor continue debugger declare default delete do else enum export "
    "extends false finally for from function get if implements import in "
    "infer instanceof interface keyof let namespace never new null number "
    "object of package private protected public readonly return set static "
    "string super switch symbol this throw true try type typeof undefined "
    "unique unknown var void while with yield require".split()
)
_RUST_KEYWORDS = frozenset(
    "as async await break const continue crate dyn else enum extern false fn "
    "for if impl in let loop match mod move mut pub ref return self Self "
    "static struct super trait true type union unsafe use where while".split()
)
_JAVA_KEYWORDS = frozenset(
    "abstract assert boolean break byte case catch char class const continue "
    "default do double else enum extends final finally float for goto if "
    "implements import instanceof int interface long native new package "
    "private protected public return short static strictfp super switch "
    "synchronized this throw throws transient try void volatile while var "
    "record sealed yield true false null".split()
)

_KEYWORDS = {
    "python": _PY_KEYWORDS,
    "go": _GO_KEYWORDS,
    "typescript": _TS_KEYWORDS,
    "javascript": _TS_KEYWORDS,
    "rust": _RUST_KEYWORDS,
    "java": _JAVA_KEYWORDS,
}

_PY_IMPORT_NAMES = _PY_BUILTINS | _PY_KEYWORDS

_GO_BLOCK_IMPORT_RE = re.compile(r"\"([^\"]+)\"")
_GO_SINGLE_IMPORT_RE = re.compile(r"^\s*import\s+(?:([A-Za-z_]\w*|\.)\s+)?\"([^\"]+)\"")
_TS_IMPORT_RE = re.compile(
    r"(?:\bimport\s+(?:[\w*${}\s,]+\s+from\s+)?|\bexport\s+(?:[\w*${}\s,]+\s+from\s+)?"
    r"|\brequire\s*\(\s*)['\"]([^'\"]+)['\"]"
)
_RUST_USE_RE = re.compile(r"^\s*use\s+([A-Za-z_][\w:]*)")
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*)")


def estimate_tokens(text: str) -> int:
    """Estimate the token count of ``text`` (about four characters per token)."""

    if not text:
        return 0
    return max(1, math.ceil(len(text) / _TOKEN_CHARS))


def _cut_text(content: str, max_chars: int) -> str:
    """Slice ``content`` to at most ``max_chars`` characters without
    splitting a surrogate pair at the cut point."""

    if max_chars <= 0:
        return ""
    if len(content) <= max_chars:
        return content
    cut = content[:max_chars]
    if "\ud800" <= cut[-1] <= "\udbff":
        cut = cut[:-1]
    return cut


@dataclasses.dataclass(frozen=True)
class RepoContextConfig:
    """Bounds for context building. All values must be positive integers."""

    max_total_tokens: int = 12_000
    max_snippet_tokens: int = 2_000
    max_scan_files: int = 2_000
    max_scan_bytes: int = 24_000_000
    max_file_bytes: int = 256_000
    max_callers_per_symbol: int = 8
    max_definitions_per_symbol: int = 4
    max_tests: int = 6

    def __post_init__(self) -> None:
        names = (
            "max_total_tokens", "max_snippet_tokens", "max_scan_files",
            "max_scan_bytes", "max_file_bytes", "max_callers_per_symbol",
            "max_definitions_per_symbol", "max_tests",
        )
        for name in names:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.max_total_tokens < 2 * _MIN_HALF_TOKENS:
            raise ValueError(
                f"max_total_tokens must be at least {2 * _MIN_HALF_TOKENS}"
            )


@dataclasses.dataclass(frozen=True)
class DiffHunk:
    """One ``@@`` hunk of the diff with 1-based added-line numbers."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    added_lines: tuple[int, ...]
    removed_count: int
    # Head-side line of the first removed line's position in the surviving
    # file (None when the hunk removes nothing). A removal-only hunk can
    # start inside the preceding function, so anchoring at new_start alone
    # would attach the change to the wrong function.
    removed_anchor: int | None = None


@dataclasses.dataclass(frozen=True)
class ChangedFile:
    """One file touched by the diff, with its hunks and change counts."""

    path: str
    language: str
    status: str  # "added" | "modified" | "deleted"
    added_count: int
    removed_count: int
    hunks: tuple[DiffHunk, ...]


@dataclasses.dataclass(frozen=True)
class SymbolRef:
    """A symbol the diff touches: a definition added on a changed line, or a
    reference whose definition exists somewhere in the repository."""

    name: str
    kind: str  # "definition" | "reference"
    path: str
    line: int
    language: str


@dataclasses.dataclass(frozen=True)
class Definition:
    """A definition found in the repository, indexed by simple name."""

    name: str
    qualified: str
    kind: str  # "function" | "method" | "class" | "func" | "type" | ...
    path: str
    line: int
    end_line: int
    language: str
    signature: str


@dataclasses.dataclass(frozen=True)
class Relation:
    """A caller or callee edge between changed code and its definition."""

    kind: str  # "caller" | "callee"
    symbol: str
    caller_path: str
    caller_line: int
    caller_symbol: str
    target_path: str
    target_line: int


@dataclasses.dataclass(frozen=True)
class ContextSnippet:
    """A budgeted source region included in the pack."""

    role: str  # "code" | "context"
    source: str  # "changed_region" | "caller" | "definition" | "callee" | "test"
    path: str
    start_line: int
    end_line: int
    content: str
    tokens: int
    truncated: bool
    symbol: str = ""
    # Head-side line the window centers on when the snippet must shrink
    # again at fill time.
    anchor_line: int | None = None


@dataclasses.dataclass(frozen=True)
class ImportRef:
    """An import statement of a changed file."""

    path: str
    module: str
    line: int


@dataclasses.dataclass(frozen=True)
class BudgetReport:
    """How the 1:1 token budget was spent."""

    max_total_tokens: int
    half_tokens: int
    code_tokens: int
    context_tokens: int
    total_tokens: int
    code_omitted: int
    context_omitted: int


@dataclasses.dataclass(frozen=True)
class RepoContext:
    """The full, deterministic context pack for one diff against one repo."""

    files: tuple[ChangedFile, ...]
    changed_symbols: tuple[SymbolRef, ...]
    definitions: tuple[Definition, ...]
    relations: tuple[Relation, ...]
    snippets: tuple[ContextSnippet, ...]
    imports: tuple[ImportRef, ...]
    budget: BudgetReport
    warnings: tuple[str, ...]

    @property
    def code_snippets(self) -> tuple[ContextSnippet, ...]:
        return tuple(s for s in self.snippets if s.role == "code")

    @property
    def context_snippets(self) -> tuple[ContextSnippet, ...]:
        return tuple(s for s in self.snippets if s.role == "context")

    @property
    def tests(self) -> tuple[ContextSnippet, ...]:
        return tuple(s for s in self.snippets if s.source == "test")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict with deterministic field order."""

        return {
            "files": [dataclasses.asdict(f) for f in self.files],
            "changed_symbols": [dataclasses.asdict(s) for s in self.changed_symbols],
            "definitions": [dataclasses.asdict(d) for d in self.definitions],
            "relations": [dataclasses.asdict(r) for r in self.relations],
            "snippets": [dataclasses.asdict(s) for s in self.snippets],
            "tests": [dataclasses.asdict(s) for s in self.tests],
            "imports": [dataclasses.asdict(i) for i in self.imports],
            "budget": dataclasses.asdict(self.budget),
            "warnings": list(self.warnings),
        }


@dataclasses.dataclass(frozen=True)
class _CallSite:
    name: str
    line: int
    enclosing: str
    root: str = ""


@dataclasses.dataclass
class _ChangedEntry:
    file: ChangedFile
    source: str | None = None
    lines: list[str] = dataclasses.field(default_factory=list)
    defs: tuple[Definition, ...] = ()
    calls: tuple[_CallSite, ...] = ()
    tree: Any = None
    import_targets: dict[str, list[str]] = dataclasses.field(default_factory=dict)


class _RepoIndex:
    """Bounded scan of the repository: sources, definitions, Python calls."""

    def __init__(self) -> None:
        self.sources: dict[str, str] = {}
        self.defs: dict[str, tuple[Definition, ...]] = {}
        self.calls: dict[str, tuple[_CallSite, ...]] = {}
        self.paths: list[str] = []


@dataclasses.dataclass(frozen=True)
class _Cand:
    role: str
    source: str
    path: str
    start_line: int
    end_line: int
    content: str
    tokens: int
    truncated: bool
    symbol: str = ""
    # Head-side line the window centers on when the snippet must shrink
    # again at fill time.
    anchor_line: int | None = None


def _language_for_path(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".py":
        return "python"
    if ext == ".go":
        return "go"
    if ext in (".ts", ".tsx", ".mts", ".cts"):
        return "typescript"
    if ext in (".js", ".jsx", ".mjs", ".cjs"):
        return "javascript"
    if ext == ".rs":
        return "rust"
    if ext == ".java":
        return "java"
    return "text"


def _safe_rel_path(path: str, warnings: list[str]) -> str | None:
    """Normalize a diff path; reject absolute paths, traversal and NUL bytes."""

    if not path or "\x00" in path or path.startswith("/") or path.startswith("\\"):
        warnings.append(f"unsafe diff path skipped: {path}")
        return None
    parts = path.replace("\\", "/").split("/")
    if any(part == ".." for part in parts):
        warnings.append(f"unsafe diff path skipped: {path}")
        return None
    return "/".join(parts)


def _strip_diff_prefix(path: str) -> str:
    if path.startswith("a/") or path.startswith("b/"):
        return path[2:]
    return path


def _decode_git_path(path: str) -> str:
    """Decode Git's C-style path quoting before prefix stripping.

    Git quotes paths with unusual bytes (``"b/caf\\303\\251.py"``);
    keeping quotes and escapes breaks prefix stripping and language
    detection, so the quoted file silently contributes no code context.
    Octal escapes are raw bytes and decode through UTF-8.
    """
    cleaned = path.strip()
    if len(cleaned) >= 2 and cleaned.startswith('"') and cleaned.endswith('"'):
        inner = cleaned[1:-1]
        decoded = bytearray()
        i = 0
        while i < len(inner):
            char = inner[i]
            if char == "\\" and i + 1 < len(inner):
                triple = inner[i + 1 : i + 4]
                if len(triple) == 3 and all(digit in "01234567" for digit in triple):
                    decoded += bytes([int(triple, 8) & 0xFF])
                    i += 4
                    continue
                escapes = {
                    "a": "\a", "b": "\b", "f": "\f", "n": "\n",
                    "r": "\r", "t": "\t", "v": "\v",
                    '"': '"', "\\": "\\",
                }
                decoded += escapes.get(inner[i + 1], inner[i + 1]).encode("utf-8")
                i += 2
                continue
            decoded += char.encode("utf-8")
            i += 1
        cleaned = bytes(decoded).decode("utf-8", "replace")
    return cleaned


def _parse_diff(diff: str, warnings: list[str]) -> tuple[ChangedFile, ...]:
    """Parse a unified diff into changed files. Fail-soft: malformed input
    yields fewer or empty entries, never an exception."""

    files: list[ChangedFile] = []
    current: dict[str, Any] | None = None

    def finalize() -> None:
        nonlocal current
        if current is None:
            return
        if current["path"] is None:
            current = None
            return
        hunks = tuple(
            DiffHunk(
                old_start=h["old_start"],
                old_count=h["old_count"],
                new_start=h["new_start"],
                new_count=h["new_count"],
                added_lines=tuple(h["added_lines"]),
                removed_count=h["removed"],
                removed_anchor=h.get("removed_anchor"),
            )
            for h in current["hunks"]
        )
        files.append(
            ChangedFile(
                path=current["path"],
                language=_language_for_path(current["path"]),
                # A header-only change (e.g. a mode-only Git patch with no
                # +++ line) leaves the status unknown; the contract only
                # allows added/modified/deleted.
                status="modified" if current["status"] == "unknown" else current["status"],
                added_count=current["added"],
                removed_count=current["removed"],
                hunks=hunks,
            )
        )
        current = None

    for raw_line in diff.splitlines():
        line = raw_line.rstrip("\r")

        # Inside a hunk, lines that carry content belong to the hunk even
        # when they look like headers (a removed line reading "--- x").
        # Hunk line counts flip ``in_hunk`` off exactly when the hunk ends.
        if current is not None and current["in_hunk"] and (line[:1] in (" ", "+", "-", "\\") or line == ""):
            hunk = current["hunks"][-1]
            tag = line[:1]
            if tag == "+":
                hunk["added_lines"].append(hunk["new_line"])
                hunk["new_line"] += 1
                hunk["new_seen"] += 1
                current["added"] += 1
            elif tag == "-":
                # The head-side position of the removed content is where the
                # new-side pointer currently stands; a removal-only hunk can
                # start inside the preceding function, so this - not the
                # hunk start - is the anchor for the changed region.
                if hunk["removed_anchor"] is None:
                    hunk["removed_anchor"] = hunk["new_line"]
                hunk["removed"] += 1
                hunk["old_seen"] += 1
                current["removed"] += 1
            elif tag == "\\":
                pass
            else:  # context line, or a truly empty context line
                hunk["new_line"] += 1
                hunk["new_seen"] += 1
                hunk["old_seen"] += 1
            if hunk["old_seen"] >= hunk["old_count"] and hunk["new_seen"] >= hunk["new_count"]:
                current["in_hunk"] = False
            continue

        if current is not None and current["in_hunk"] and line.startswith(
            ("index ", "similarity ", "dissimilarity ", "rename ", "old mode ", "new mode ", "copy ")
        ):
            current["in_hunk"] = False

        if line.startswith("diff --git "):
            finalize()
            rest = line[len("diff --git "):]
            marker = rest.find(" b/")
            if marker > 0:
                # The " b/" slice already removes the b/ metadata prefix;
                # stripping again would corrupt paths that start with "a/".
                safe = _safe_rel_path(_decode_git_path(rest[marker + 3:]), warnings)
                current = _new_entry(safe)
            else:
                current = _new_entry(None)
            continue
        if line.startswith("--- "):
            old_side = _decode_git_path(line[4:].split("\t")[0])
            if (
                current is not None
                and current["path"] is not None
                and current["saw_header"]
            ):
                # A plain unified diff has no "diff --git" header between
                # file sections; the next "---" finalizes the previous one
                # so its hunks cannot attach to the following file. A Git
                # diff just opened this entry (diff --git already set the
                # path; mode metadata may have set the status but the
                # section's own --- header has not arrived yet), so it must
                # not be split here.
                finalize()
                current = _new_entry(None)
            if current is None:
                current = _new_entry(None)
            if old_side == "/dev/null":
                # A plain unified diff marks an addition with --- /dev/null;
                # it needs no "new file mode" metadata line.
                current["a_is_null"] = True
            elif current["path"] is None:
                safe = _safe_rel_path(_strip_diff_prefix(old_side), warnings)
                current["path"] = safe
            current["saw_header"] = True
            continue
        if line.startswith("+++ "):
            new_side = _decode_git_path(line[4:].split("\t")[0])
            if current is None:
                current = _new_entry(None)
            if new_side == "/dev/null":
                current["status"] = "deleted"
            else:
                # The +++ side is the authoritative post-change path.
                safe = _safe_rel_path(_strip_diff_prefix(new_side), warnings)
                current["path"] = safe
                if current["status"] == "unknown":
                    current["status"] = "added" if current["a_is_null"] else "modified"
            continue
        if line.startswith("new file mode"):
            if current is not None:
                current["status"] = "added"
                current["a_is_null"] = True
            continue
        if line.startswith("deleted file mode"):
            if current is not None:
                current["status"] = "deleted"
            continue
        if line.startswith("GIT binary patch") or line.startswith("Binary files"):
            if current is not None:
                current["binary"] = True
            continue
        match = _HUNK_RE.match(line)
        if match:
            if current is None:
                continue
            current["hunks"].append(
                {
                    "old_start": int(match.group(1)),
                    "old_count": int(match.group(2) or "1"),
                    "new_start": int(match.group(3)),
                    "new_count": int(match.group(4) or "1"),
                    "new_line": int(match.group(3)),
                    "old_seen": 0,
                    "new_seen": 0,
                    "added_lines": [],
                    "removed": 0,
                    "removed_anchor": None,
                }
            )
            current["in_hunk"] = True
            continue
    finalize()

    if diff.strip() and not files:
        warnings.append("diff contained no recognizable file headers")

    return tuple(files)


def _new_entry(path: str | None) -> dict[str, Any]:
    return {
        "path": path,
        "status": "unknown",
        "a_is_null": False,
        "binary": False,
        "in_hunk": False,
        "saw_header": False,
        "added": 0,
        "removed": 0,
        "hunks": [],
    }


def _read_source(abs_path: str, config: RepoContextConfig) -> str | None:
    try:
        with open(abs_path, "rb") as fh:
            raw = fh.read(config.max_file_bytes + 1)
    except OSError:
        return None
    # The byte cap is enforced before any decoding: a multibyte file could
    # otherwise decode past the intended limit.
    return raw.decode("utf-8", "replace")


def _is_inside_root(abs_path: str, root: str) -> bool:
    root_real = os.path.realpath(root)
    path_real = os.path.realpath(abs_path)
    return path_real == root_real or path_real.startswith(root_real + os.sep)


def _changed_source(
    rel: str,
    index: _RepoIndex,
    root: str,
    config: RepoContextConfig,
    warnings: list[str],
) -> str | None:
    source = index.sources.get(rel)
    if source is not None:
        return source
    abs_path = os.path.join(root, rel)
    if not _is_inside_root(abs_path, root):
        warnings.append(f"changed file outside repository root: {rel}")
        return None
    source = _read_source(abs_path, config)
    if source is None:
        warnings.append(f"changed file not readable: {rel}")
        return None
    if len(source) > config.max_file_bytes:
        warnings.append(f"changed file too large: {rel}")
        return None
    return source


def _signature(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:160]
    return ""


def _python_parse(source: str, rel: str) -> tuple[tuple[Definition, ...], tuple[_CallSite, ...], Any]:
    """Parse one Python file into definitions and call sites.

    RecursionError from a deeply nested tree (parse or traversal) degrades
    to the same fail-soft result as a syntax error: one hostile file must
    never abort the whole scan.
    """

    try:
        return _python_parse_inner(source, rel)
    except RecursionError:
        return (), (), None


def _python_parse_inner(source: str, rel: str) -> tuple[tuple[Definition, ...], tuple[_CallSite, ...], Any]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, MemoryError, ValueError):
        return (), (), None

    defs: list[Definition] = []
    lines = source.splitlines()

    def visit(node: Any, prefix: str, parent_is_class: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = child.lineno
                if child.decorator_list:
                    start = min([start] + [d.lineno for d in child.decorator_list])
                end = getattr(child, "end_lineno", None) or child.lineno
                kind = "method" if parent_is_class else "function"
                defs.append(
                    Definition(
                        name=child.name,
                        qualified=prefix + child.name,
                        kind=kind,
                        path=rel,
                        line=start,
                        end_line=end,
                        language="python",
                        signature=_signature(lines, child.lineno),
                    )
                )
                visit(child, prefix + child.name + ".", False)
            elif isinstance(child, ast.ClassDef):
                start = child.lineno
                if child.decorator_list:
                    start = min([start] + [d.lineno for d in child.decorator_list])
                end = getattr(child, "end_lineno", None) or child.lineno
                defs.append(
                    Definition(
                        name=child.name,
                        qualified=prefix + child.name,
                        kind="class",
                        path=rel,
                        line=start,
                        end_line=end,
                        language="python",
                        signature=_signature(lines, child.lineno),
                    )
                )
                visit(child, prefix + child.name + ".", True)
            else:
                visit(child, prefix, False)

    visit(tree, "", False)

    calls: list[_CallSite] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            name = func.id
            root = func.id
        elif isinstance(func, ast.Attribute):
            name = func.attr
            root = func.attr
            chain = func.value
            while isinstance(chain, ast.Attribute):
                chain = chain.value
            if isinstance(chain, ast.Name):
                root = chain.id
        else:
            continue
        line = getattr(node, "lineno", 0) or 0
        calls.append(_CallSite(name=name, line=line, enclosing=_enclosing_name(defs, line), root=root))

    return tuple(defs), tuple(calls), tree


def _python_import_targets(tree: Any, rel: str) -> dict[str, list[str]]:
    """Map bound import names to repo-relative module file candidates.

    ``from pkg.helpers import fmt`` binds ``fmt`` to ``pkg/helpers.py``;
    ``import pkg.helpers as ph`` binds ``ph`` to ``pkg/helpers.py``. Only
    candidates that exist in the scanned repository survive (pruned by the
    caller), so standard-library imports resolve to nothing.
    """

    out: dict[str, list[str]] = {}
    own_parts = os.path.dirname(rel).split("/") if os.path.dirname(rel) else []

    def add(bound: str, candidate: str) -> None:
        if not candidate:
            return
        bucket = out.setdefault(bound, [])
        if candidate not in bucket:
            bucket.append(candidate)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                add(bound, alias.name.replace(".", "/") + ".py")
        elif isinstance(node, ast.ImportFrom):
            base_parts: list[str] = []
            if node.level:
                strip = node.level - 1
                if strip <= len(own_parts):
                    base_parts = own_parts[: len(own_parts) - strip]
            if node.module:
                base_parts = base_parts + node.module.split(".")
            base = "/".join(base_parts)
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                if base:
                    add(bound, base + ".py")
                    add(bound, base + "/" + alias.name + ".py")
                else:
                    add(bound, alias.name + ".py")
    return out


def _enclosing_name(defs: tuple[Definition, ...], line: int) -> str:
    best: Definition | None = None
    for d in defs:
        if d.line <= line <= d.end_line:
            if best is None or d.line > best.line or (d.line == best.line and d.end_line < best.end_line):
                best = d
    return best.qualified if best else ""


def _brace_end(lines: list[str], start_idx: int) -> int | None:
    """Find the 1-based line where the brace opened on ``start_idx`` closes."""

    depth = 0
    opened = False
    last = min(len(lines), start_idx + _BRACE_SCAN_LINES)
    for idx in range(start_idx, last):
        line = lines[idx]
        depth += line.count("{") - line.count("}")
        if "{" in line:
            opened = True
        if opened and depth <= 0:
            return idx + 1
    return None


def _regex_definitions(source: str, rel: str, language: str) -> tuple[Definition, ...]:
    lines = source.splitlines()
    out: list[Definition] = []
    impl_name: str | None = None
    current_class: str | None = None
    depth = 0

    for idx, line in enumerate(lines):
        if language == "rust":
            if impl_name is not None and depth <= 0:
                impl_name = None
            match = _RUST_IMPL_RE.match(line)
            if match and impl_name is None:
                impl_name = match.group(1)
        if language == "java":
            match = _JAVA_CLASS_RE.search(line)
            if match:
                current_class = match.group(1)

        def add(
            name: str,
            qualified: str,
            kind: str,
            end: int | None = None,
        ) -> None:
            if end is None:
                end = _brace_end(lines, idx) or (idx + 1)
            out.append(
                Definition(
                    name=name,
                    qualified=qualified,
                    kind=kind,
                    path=rel,
                    line=idx + 1,
                    end_line=end,
                    language=language,
                    signature=line.strip()[:160],
                )
            )

        def _ts_expression_end(from_idx: int) -> int:
            # Brace-free expression body: stop at the first terminating
            # semicolon within a couple of lines, or at the declaration line.
            for probe in range(from_idx + 1, min(len(lines), from_idx + 3)):
                stripped = lines[probe].rstrip()
                if stripped.endswith(";"):
                    return probe + 1
                if _TS_DEF_LINE_RES[0].search(lines[probe]) or re.search(
                    r"\bclass\s+[A-Za-z_$][\w$]*", lines[probe]
                ):
                    return from_idx + 1
            return from_idx + 1

        if language == "go":
            match = _GO_FUNC_RE.match(line)
            if match:
                receiver = match.group(1) or ""
                parts = _IDENT_RE.findall(receiver)
                qualified = f"{parts[-1]}.{match.group(2)}" if parts else match.group(2)
                add(match.group(2), qualified, "func")
            match = _GO_TYPE_RE.match(line)
            if match:
                add(match.group(1), match.group(1), "type")
        elif language in ("typescript", "javascript"):
            match = re.search(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(", line)
            if match:
                add(match.group(1), match.group(1), "function")
            else:
                match = re.search(r"\bclass\s+([A-Za-z_$][\w$]*)", line)
                if match:
                    add(match.group(1), match.group(1), "class")
                else:
                    match = _TS_DEF_LINE_RES[2].search(line)
                    if match:
                        after = line[match.end():]
                        if "{" in after:
                            add(match.group(1), match.group(1), "function")
                        else:
                            add(
                                match.group(1),
                                match.group(1),
                                "function",
                                end=_ts_expression_end(idx),
                            )
                    else:
                        match = _TS_DEF_LINE_RES[3].match(line)
                        if match and match.group(1) not in _TS_KEYWORDS:
                            add(match.group(1), match.group(1), "method")
        elif language == "rust":
            match = _RUST_FN_RE.match(line)
            if match:
                name = match.group(1)
                qualified = f"{impl_name}::{name}" if (impl_name and depth > 0) else name
                end = idx + 1 if line.rstrip().endswith(";") else None
                add(name, qualified, "function", end=end)
            else:
                match = _RUST_TYPE_RE.match(line)
                if match:
                    end = idx + 1 if line.rstrip().endswith(";") else None
                    add(match.group(2), match.group(2), match.group(1), end=end)
        elif language == "java":
            match = _JAVA_METHOD_RE.match(line)
            if match and match.group(1) not in _JAVA_KEYWORDS:
                name = match.group(1)
                qualified = f"{current_class}.{name}" if current_class else name
                add(name, qualified, "method")
            else:
                match = _JAVA_CLASS_RE.search(line)
                if match:
                    add(match.group(1), match.group(1), match.group(0).split()[0])

        depth += line.count("{") - line.count("}")

    return tuple(out)


_MAX_SCAN_ENTRIES = 200_000
_MAX_SCAN_DIRS = 20_000


def _scan_repository(
    root: str, config: RepoContextConfig, warnings: list[str]
) -> _RepoIndex:
    index = _RepoIndex()
    files_seen = 0
    bytes_seen = 0
    visited_entries = 0
    visited_dirs = 0
    stopped = False
    stop_reason = ""

    def warn(message: str) -> None:
        # Bound warning accumulation during collection; _clean_warnings
        # caps the final pack as well.
        if len(warnings) < _MAX_WARNINGS:
            warnings.append(message)

    for dirpath, dirnames, filenames in os.walk(root):
        visited_dirs += 1
        if visited_dirs > _MAX_SCAN_DIRS:
            stopped = True
            stop_reason = "directory limit"
            break
        dirnames[:] = sorted(
            d for d in dirnames if d not in _IGNORED_DIRS and not d.startswith(".")
        )
        for filename in sorted(filenames):
            # Bound traversal itself, not only successfully read sources:
            # unsupported, oversized and unreadable entries must not let a
            # tree defeat the scan bounds.
            visited_entries += 1
            if visited_entries > _MAX_SCAN_ENTRIES:
                stopped = True
                stop_reason = "entry limit"
                break
            if filename.startswith("."):
                continue
            abs_path = os.path.join(dirpath, filename)
            rel = os.path.relpath(abs_path, root).replace(os.sep, "/")
            if os.path.islink(abs_path):
                # A symlink whose target resolves outside the repository
                # must not become a read path: repo data never selects what
                # leaves the checkout (CWE-22). Compare canonical paths:
                # the root itself may be reached through a symlinked path.
                try:
                    resolved = os.path.realpath(abs_path)
                except OSError:
                    resolved = abs_path
                if not resolved.startswith(os.path.realpath(root).rstrip(os.sep) + os.sep):
                    warn(f"symlink escapes repository root, skipped: {rel}")
                    continue
            if _language_for_path(rel) == "text":
                continue
            try:
                size = os.path.getsize(abs_path)
            except OSError:
                warn(f"file size unavailable, skipped: {rel}")
                continue
            if size > config.max_file_bytes:
                warn(f"file too large, skipped: {rel}")
                continue
            if files_seen >= config.max_scan_files or bytes_seen + size > config.max_scan_bytes:
                stopped = True
                stop_reason = "source limit"
                break
            source = _read_source(abs_path, config)
            if source is None:
                warn(f"file not readable: {rel}")
                continue
            files_seen += 1
            bytes_seen += size
            index.sources[rel] = source
            language = _language_for_path(rel)
            if language == "python":
                defs, calls, tree = _python_parse(source, rel)
                if tree is None:
                    warn(f"python file failed to parse: {rel}")
                index.defs[rel] = defs
                index.calls[rel] = calls
            else:
                index.defs[rel] = _regex_definitions(source, rel, language)
            index.paths.append(rel)
        if stopped:
            break

    if stopped:
        warn(
            f"repository scan stopped early at {stop_reason} after "
            f"{visited_entries} entries / {files_seen} files / {bytes_seen} bytes"
        )
    index.paths.sort()
    return index


def _build_def_index(index: _RepoIndex) -> dict[str, list[Definition]]:
    by_name: dict[str, list[Definition]] = {}
    for path in index.paths:
        for d in index.defs.get(path, ()):
            by_name.setdefault(d.name, []).append(d)
    for defs in by_name.values():
        defs.sort(key=lambda d: (d.path, d.line))
    return by_name


def _added_lines(entry: _ChangedEntry) -> list[int]:
    numbers: set[int] = set()
    for hunk in entry.file.hunks:
        numbers.update(hunk.added_lines)
    return sorted(numbers)


def _change_anchors(entry: _ChangedEntry) -> list[int]:
    """Head-side line anchors of the change, including removal-only hunks.

    A hunk that only deletes lines has no added line numbers, but the
    surviving head-side lines around the deletion still anchor the changed
    region: the surrounding function and its callers are exactly the
    context a reviewer needs to judge a removed guard.
    """
    anchors = set(_added_lines(entry))
    total = len(entry.lines)
    for hunk in entry.file.hunks:
        if hunk.removed_count and hunk.removed_anchor:
            # A hunk that both adds and removes lines may move code out of
            # one position and into another; the removal position anchors
            # the changed region too.
            anchors.add(min(max(hunk.removed_anchor, 1), max(total, 1)))
    return sorted(a for a in anchors if 1 <= a <= total)


def _extract_changed_symbols(
    entries: list[_ChangedEntry],
    defs_by_name: dict[str, list[Definition]],
) -> tuple[SymbolRef, ...]:
    symbols: list[SymbolRef] = []
    for entry in entries:
        f = entry.file
        if f.status == "deleted" or f.language == "text" or entry.source is None:
            continue
        added = _change_anchors(entry)
        if not added:
            continue
        keywords = _KEYWORDS[f.language]
        def_names: dict[str, int] = {}
        for line_no in added:
            if not (1 <= line_no <= len(entry.lines)):
                continue
            text = entry.lines[line_no - 1]
            for rx in _DEF_LINE_RES[f.language]:
                match = rx.match(text)
                if match:
                    name = match.group(1)
                    if name not in keywords and len(name) >= 2:
                        def_names.setdefault(name, line_no)
        references: dict[str, int] = {}
        for line_no in added:
            if not (1 <= line_no <= len(entry.lines)):
                continue
            for name in _IDENT_RE.findall(entry.lines[line_no - 1]):
                if len(name) < 2 or name in keywords:
                    continue
                if f.language == "python" and name in _PY_IMPORT_NAMES:
                    continue
                if name in def_names:
                    continue
                if name in defs_by_name:
                    references.setdefault(name, line_no)
        for name in sorted(def_names):
            symbols.append(
                SymbolRef(
                    name=name, kind="definition", path=f.path,
                    line=def_names[name], language=f.language,
                )
            )
        for name in sorted(references):
            symbols.append(
                SymbolRef(
                    name=name, kind="reference", path=f.path,
                    line=references[name], language=f.language,
                )
            )
    symbols.sort(key=lambda s: (s.name, s.kind, s.path, s.line))
    return tuple(symbols)


def _resolve_definitions(
    symbols: tuple[SymbolRef, ...],
    defs_by_name: dict[str, list[Definition]],
    config: RepoContextConfig,
) -> tuple[Definition, ...]:
    names = sorted({s.name for s in symbols})
    out: list[Definition] = []
    for name in names:
        out.extend(defs_by_name.get(name, ())[: config.max_definitions_per_symbol])
    out.sort(key=lambda d: (d.name, d.path, d.line))
    return tuple(out)


def _def_line_map(index: _RepoIndex, rel: str) -> dict[str, set[int]]:
    lines: dict[str, set[int]] = {}
    for d in index.defs.get(rel, ()):
        lines.setdefault(d.name, set()).add(d.line)
    return lines


def _find_relations(
    entries: list[_ChangedEntry],
    definitions: tuple[Definition, ...],
    defs_by_name: dict[str, list[Definition]],
    index: _RepoIndex,
    config: RepoContextConfig,
) -> tuple[Relation, ...]:
    changed_paths = {e.file.path for e in entries if e.file.status != "deleted"}

    relations: set[Relation] = set()
    caller_count = 0
    defs_in_changed = sorted(
        (d for d in definitions if d.path in changed_paths),
        key=lambda d: (d.name, d.path, d.line),
    )
    for d in defs_in_changed:
        if caller_count >= _MAX_CALLER_EDGES:
            break
        found: list[tuple[int, str, int, str]] = []
        for path in index.paths:
            calls = index.calls.get(path)
            if calls is not None:
                for call in calls:
                    if call.name != d.name:
                        continue
                    if path == d.path and call.line == d.line:
                        continue
                    found.append((0 if path != d.path else 1, path, call.line, call.enclosing))
                continue
            source = index.sources.get(path)
            if source is None or d.name not in source:
                continue
            def_lines = _def_line_map(index, path).get(d.name, set())
            spans = index.defs.get(path, ())
            for line_no, text in enumerate(source.splitlines(), 1):
                if line_no in def_lines:
                    continue
                for match in _CALL_RE.finditer(text):
                    if match.group(1) == d.name:
                        found.append(
                            (0 if path != d.path else 1, path, line_no, _enclosing_name(spans, line_no))
                        )
        found.sort()
        for cross, path, line_no, enclosing in found[: config.max_callers_per_symbol]:
            if caller_count >= _MAX_CALLER_EDGES:
                break
            relations.add(
                Relation(
                    kind="caller",
                    symbol=d.name,
                    caller_path=path,
                    caller_line=line_no,
                    caller_symbol=enclosing,
                    target_path=d.path,
                    target_line=d.line,
                )
            )
            caller_count += 1

    callee_count = 0
    for entry in entries:
        f = entry.file
        if f.status == "deleted" or f.language == "text" or entry.source is None:
            continue
        added = set(_change_anchors(entry))
        if not added:
            continue
        keywords = _KEYWORDS[f.language]
        own_defs: dict[str, set[int]] = {}
        for d in entry.defs:
            own_defs.setdefault(d.name, set()).add(d.line)
        spans = entry.defs
        if f.language == "python":
            candidates = [
                (call.line, call.name, call.enclosing, call.root)
                for call in entry.calls
                if call.line in added
            ]
        else:
            candidates = []
            for line_no in sorted(added):
                if not (1 <= line_no <= len(entry.lines)):
                    continue
                for match in _CALL_RE.finditer(entry.lines[line_no - 1]):
                    candidates.append(
                        (line_no, match.group(1), _enclosing_name(spans, line_no), "")
                    )
        for line_no, name, enclosing, root_name in sorted(candidates):
            if callee_count >= _MAX_CALLEE_EDGES:
                break
            if len(name) < 2 or name in keywords:
                continue
            if f.language == "python" and name in _PY_IMPORT_NAMES:
                continue
            if line_no in own_defs.get(name, set()):
                continue
            all_targets = list(defs_by_name.get(name, ()))
            if f.language == "python":
                # Resolve the call through the caller's import bindings and
                # scope, never by path order: an ambiguous unresolved name
                # must not produce an arbitrary definitive edge.
                binding = entry.import_targets.get(root_name or name, ())
                local = [d for d in all_targets if d.path in binding]
                same_file = [d for d in all_targets if d.path == f.path]
                if local:
                    targets = local
                elif binding:
                    targets = []
                elif same_file:
                    targets = same_file
                elif len(all_targets) == 1:
                    targets = all_targets
                else:
                    targets = []
            else:
                targets = all_targets[:1]
            if not targets:
                continue
            target = targets[0]
            relations.add(
                Relation(
                    kind="callee",
                    symbol=name,
                    caller_path=f.path,
                    caller_line=line_no,
                    caller_symbol=enclosing,
                    target_path=target.path,
                    target_line=target.line,
                )
            )
            callee_count += 1

    return tuple(sorted(
        relations,
        # target_line completes the key: same-named overloads in one file
        # produce relations equal on every other field, and set iteration
        # order must not leak into the output.
        key=lambda r: (r.kind, r.symbol, r.caller_path, r.caller_line, r.target_path, r.target_line),
    ))


def _group_regions(
    spans: tuple[Definition, ...],
    added_lines: list[int],
    total_lines: int,
    pad: int,
) -> list[tuple[int, int, str]]:
    """Merge changed lines into regions: enclosing defs plus padded leftovers."""

    valid = [n for n in added_lines if 1 <= n <= total_lines]
    if not valid:
        return []
    chosen: set[tuple[int, int, str]] = set()
    for line in valid:
        best: tuple[int, int, str] | None = None
        for d in spans:
            if d.line <= line <= d.end_line:
                if best is None or d.line > best[0] or (d.line == best[0] and d.end_line < best[1]):
                    best = (d.line, d.end_line, d.qualified)
        if best is not None:
            chosen.add(best)

    def merge(regions: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
        merged: list[tuple[int, int, str]] = []
        for region in sorted(regions):
            if merged and region[0] <= merged[-1][1] + 1:
                prev = merged[-1]
                smaller = region if (region[1] - region[0]) < (prev[1] - prev[0]) else prev
                name = region[2] if smaller is region else prev[2]
                merged[-1] = (prev[0], max(prev[1], region[1]), name)
            else:
                merged.append(region)
        return merged

    regions = merge(sorted(chosen))
    covered = [(s, e) for (s, e, _n) in regions]
    groups: list[tuple[int, int]] = []
    for line in valid:
        if any(s <= line <= e for (s, e) in covered):
            continue
        if groups and line - groups[-1][1] <= 2:
            groups[-1] = (groups[-1][0], line)
        else:
            groups.append((line, line))
    leftovers = [
        (max(1, g0 - pad), min(total_lines, g1 + pad), "") for (g0, g1) in groups
    ]
    return merge(regions + leftovers)


def _slice_lines(lines: list[str], start: int, end: int) -> str:
    return "\n".join(lines[start - 1 : end])


def _make_cand(
    role: str,
    source: str,
    path: str,
    start: int,
    end: int,
    content: str,
    symbol: str,
    config: RepoContextConfig,
    anchors: tuple[int, ...] = (),
) -> _Cand | None:
    tokens = estimate_tokens(content)
    truncated = False
    if tokens > config.max_snippet_tokens:
        # A changed-code region larger than the per-snippet budget is cut as
        # a window around its change anchors, not from the top: a blind
        # prefix cut can retain only a huge function's unchanged beginning
        # and drop every line the diff actually touched.
        if anchors and role == "code":
            body_lines = content.split("\n")
            budget = config.max_snippet_tokens * _TOKEN_CHARS
            center = min(max(min(anchors) - start, 0), max(len(body_lines) - 1, 0))
            # Grow a line window around the change anchor until the
            # character budget is used, so the cut keeps the changed lines.
            lo = center
            hi = center + 1
            used = len(body_lines[center].encode("utf-8", "surrogatepass")) if center < len(body_lines) else 0
            while (lo > 0 or hi < len(body_lines)) and used < budget:
                left = len(body_lines[lo - 1].encode("utf-8", "surrogatepass")) + 1 if lo > 0 else budget + 1
                right = len(body_lines[hi].encode("utf-8", "surrogatepass")) + 1 if hi < len(body_lines) else budget + 1
                if left <= right and lo > 0:
                    lo -= 1
                    used += left
                elif hi < len(body_lines):
                    hi += 1
                    used += right
                else:
                    lo -= 1
                    used += left
            cut = "\n".join(body_lines[lo:hi])
            # The grown window can still exceed the character budget by a
            # line; drop a line at the far edge (away from the anchor),
            # never the anchor side.
            while cut and len(cut) > config.max_snippet_tokens * _TOKEN_CHARS and len(body_lines) > 1:
                if lo < center:
                    lo += 1
                elif hi - 1 > center and hi > 1:
                    hi -= 1
                else:
                    break
                cut = "\n".join(body_lines[lo:hi])
            start = start + lo
        else:
            cut = _cut_text(content, config.max_snippet_tokens * _TOKEN_CHARS)
            newline = cut.rfind("\n")
            if newline > 0:
                cut = cut[:newline]
        content = cut
        tokens = estimate_tokens(content)
        truncated = True
        # The retained text ends where it ends: keeping the original end
        # line would make the snippet claim lines its content does not
        # include.
        kept_lines = content.count("\n") + (1 if content and not content.endswith("\n") else 0)
        end = start + max(kept_lines, 1) - 1
    if tokens <= 0:
        return None
    return _Cand(
        role=role,
        source=source,
        path=path,
        start_line=start,
        end_line=end,
        content=content,
        tokens=tokens,
        truncated=truncated,
        symbol=symbol,
        anchor_line=min(anchors) if anchors else None,
    )


def _code_candidates(entries: list[_ChangedEntry], config: RepoContextConfig) -> list[_Cand]:
    cands: list[_Cand] = []
    for entry in entries:
        f = entry.file
        if f.status == "deleted" or f.language == "text" or entry.source is None:
            continue
        added = _change_anchors(entry)
        if not added:
            continue
        lines = entry.lines
        total = len(lines)
        if f.status == "added":
            cand = _make_cand("code", "changed_region", f.path, 1, total, entry.source, "", config)
            if cand:
                cands.append(cand)
            continue
        regions = _group_regions(entry.defs, added, total, _REGION_FALLBACK_PAD)
        for start, end, name in regions:
            # A window centers on the anchors of THIS region; an anchor from
            # another region would drag the cut towards unrelated code.
            region_anchors = tuple(a for a in added if start <= a <= end)
            cand = _make_cand(
                "code", "changed_region", f.path, start, end,
                _slice_lines(lines, start, end), name, config,
                anchors=region_anchors,
            )
            if cand:
                cands.append(cand)
    return cands


def _is_test_path(path: str, language: str) -> bool:
    base = os.path.basename(path)
    lowered = base.lower()
    if "/tests/" in f"/{path.lower()}" or "/__tests__/" in f"/{path.lower()}":
        return True
    if language == "python":
        return lowered.startswith("test_") and lowered.endswith(".py")
    if language == "go":
        return lowered.endswith("_test.go")
    if language in ("typescript", "javascript"):
        return lowered.endswith((".test.ts", ".test.tsx", ".test.js", ".test.jsx",
                                 ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx"))
    if language == "rust":
        return "/tests/" in f"/{path.lower()}"
    if language == "java":
        return lowered.endswith(("test.java", "tests.java", "it.java"))
    return False


def _test_candidates(
    entries: list[_ChangedEntry],
    symbols: tuple[SymbolRef, ...],
    index: _RepoIndex,
    config: RepoContextConfig,
) -> list[_Cand]:
    changed_paths = {e.file.path for e in entries if e.file.status != "deleted"}
    changed_bases = {os.path.basename(p) for p in changed_paths}
    symbol_names = sorted({s.name for s in symbols})
    scored: list[tuple[int, int, str]] = []
    for path in index.paths:
        if not _is_test_path(path, _language_for_path(path)):
            continue
        source = index.sources.get(path)
        if source is None:
            continue
        in_diff = path in changed_paths
        matched = sum(1 for name in symbol_names if name in source)
        # Only tests that touch the change belong in the pack: a changed
        # test file, a changed-symbol reference, or a changed file name.
        if not (in_diff or matched > 0 or any(base in source for base in changed_bases)):
            continue
        scored.append((0 if in_diff else 1, -matched, path))
    scored.sort()
    cands: list[_Cand] = []
    for _diff_flag, _neg, path in scored[: config.max_tests]:
        source = index.sources[path]
        total = len(source.splitlines())
        cand = _make_cand("context", "test", path, 1, total, source, "", config)
        if cand:
            cands.append(cand)
    return cands


def _contained(path: str, start: int, end: int, chosen: list[tuple[str, int, int]]) -> bool:
    return any(p == path and s <= start and end <= e for (p, s, e) in chosen)


def _context_candidates(
    entries: list[_ChangedEntry],
    relations: tuple[Relation, ...],
    definitions: tuple[Definition, ...],
    symbols: tuple[SymbolRef, ...],
    index: _RepoIndex,
    config: RepoContextConfig,
    chosen_regions: list[tuple[str, int, int]],
) -> list[_Cand]:
    ordered: list[_Cand] = []
    seen: set[tuple[str, int, int]] = set()

    def add(cand: _Cand | None) -> None:
        if cand is None:
            return
        key = (cand.path, cand.start_line, cand.end_line)
        if key in seen:
            return
        if _contained(cand.path, cand.start_line, cand.end_line, chosen_regions):
            return
        seen.add(key)
        ordered.append(cand)

    for rel in relations:
        if rel.kind != "caller":
            continue
        source = index.sources.get(rel.caller_path)
        if source is None:
            continue
        lines = source.splitlines()
        spans = index.defs.get(rel.caller_path, ())
        regions = _group_regions(spans, [rel.caller_line], len(lines), _CALLER_PAD)
        for start, end, name in regions[:1]:
            add(
                _make_cand(
                    "context", "caller", rel.caller_path, start, end,
                    _slice_lines(lines, start, end), rel.symbol, config,
                )
            )

    for d in definitions:
        source = index.sources.get(d.path)
        if source is None:
            continue
        lines = source.splitlines()
        end = min(d.end_line, len(lines))
        add(
            _make_cand(
                "context", "definition", d.path, d.line, end,
                _slice_lines(lines, d.line, end), d.qualified, config,
            )
        )

    for rel in relations:
        if rel.kind != "callee":
            continue
        # The relation carries the exact resolved target; the published
        # `definitions` list is capped per symbol, so the resolved callee
        # may not be in it. Look the target up in the full repo index.
        target_defs = [
            d for d in index.defs.get(rel.target_path, ())
            if d.name == rel.symbol and d.line == rel.target_line
        ] or [
            d for d in definitions
            if d.name == rel.symbol and d.path == rel.target_path and d.line == rel.target_line
        ]
        for d in target_defs:
            source = index.sources.get(d.path)
            if source is None:
                continue
            lines = source.splitlines()
            end = min(d.end_line, len(lines))
            add(
                _make_cand(
                    "context", "callee", d.path, d.line, end,
                    _slice_lines(lines, d.line, end), d.qualified, config,
                )
            )

    for cand in _test_candidates(entries, symbols, index, config):
        add(cand)

    return ordered


def _fill_window(cand: _Cand, budget_chars: int) -> str:
    """Shrink a candidate to *budget_chars*, keeping its change anchor.

    A second cut at fill time must not discard the lines the diff touched:
    when the candidate carries an anchor, grow a line window around it
    (same shape as the _make_cand cut) instead of slicing from the top.
    """
    content = cand.content
    if len(content) <= budget_chars:
        return content
    if cand.anchor_line is None:
        cut = _cut_text(content, budget_chars)
        newline = cut.rfind("\n")
        if newline > 0:
            cut = cut[:newline]
        return cut
    body_lines = content.split("\n")
    center = min(
        max(cand.anchor_line - cand.start_line, 0), max(len(body_lines) - 1, 0)
    )
    lo = center
    hi = center + 1
    used = len(body_lines[center].encode("utf-8", "surrogatepass")) if center < len(body_lines) else 0
    while (lo > 0 or hi < len(body_lines)) and used < budget_chars:
        left = len(body_lines[lo - 1].encode("utf-8", "surrogatepass")) + 1 if lo > 0 else budget_chars + 1
        right = len(body_lines[hi].encode("utf-8", "surrogatepass")) + 1 if hi < len(body_lines) else budget_chars + 1
        if left <= right and lo > 0:
            lo -= 1
            used += left
        elif hi < len(body_lines):
            hi += 1
            used += right
        else:
            lo -= 1
            used += left
    cut = "\n".join(body_lines[lo:hi])
    while cut and len(cut) > budget_chars and len(body_lines) > 1:
        if lo < center:
            lo += 1
        elif hi - 1 > center and hi > 1:
            hi -= 1
        else:
            break
        cut = "\n".join(body_lines[lo:hi])
    return cut


def _fill(
    cands: list[_Cand], half_tokens: int
) -> tuple[tuple[ContextSnippet, ...], int, int]:
    chosen: list[ContextSnippet] = []
    used = 0
    omitted = 0
    for cand in cands:
        remaining = half_tokens - used
        if remaining < _MIN_HALF_TOKENS:
            omitted += 1
            continue
        if cand.tokens <= remaining:
            chosen.append(
                ContextSnippet(
                    role=cand.role,
                    source=cand.source,
                    path=cand.path,
                    start_line=cand.start_line,
                    end_line=cand.end_line,
                    content=cand.content,
                    tokens=cand.tokens,
                    truncated=cand.truncated,
                    symbol=cand.symbol,
                )
            )
            used += cand.tokens
            continue
        content = _fill_window(cand, remaining * _TOKEN_CHARS)
        tokens = estimate_tokens(content)
        if tokens <= 0 or tokens > remaining:
            omitted += 1
            continue
        chosen.append(
            ContextSnippet(
                role=cand.role,
                source=cand.source,
                path=cand.path,
                start_line=cand.start_line,
                end_line=cand.start_line + content.count("\n"),
                content=content,
                tokens=tokens,
                truncated=True,
                symbol=cand.symbol,
            )
        )
        used += tokens
    return tuple(chosen), used, omitted


def _extract_imports(entries: list[_ChangedEntry]) -> tuple[ImportRef, ...]:
    out: list[ImportRef] = []
    for entry in entries:
        f = entry.file
        if f.status == "deleted" or f.language == "text" or entry.source is None:
            continue
        per_file: list[ImportRef] = []
        if f.language == "python":
            if entry.tree is None:
                continue
            for node in ast.walk(entry.tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        per_file.append(ImportRef(f.path, alias.name, node.lineno))
                elif isinstance(node, ast.ImportFrom):
                    base = "." * (node.level or 0) + (node.module or "")
                    for alias in node.names:
                        module = f"{base}.{alias.name}" if base and not base.endswith(".") else f"{base}{alias.name}"
                        per_file.append(ImportRef(f.path, module, node.lineno))
        else:
            lines = entry.source.splitlines()
            in_go_block = False
            for line_no, text in enumerate(lines, 1):
                if f.language == "go":
                    if re.match(r"^\s*import\s+\(", text):
                        in_go_block = True
                        continue
                    if in_go_block:
                        if text.strip().startswith(")"):
                            in_go_block = False
                        else:
                            for match in _GO_BLOCK_IMPORT_RE.finditer(text):
                                per_file.append(ImportRef(f.path, match.group(1), line_no))
                        continue
                    match = _GO_SINGLE_IMPORT_RE.match(text)
                    if match:
                        per_file.append(ImportRef(f.path, match.group(2), line_no))
                elif f.language in ("typescript", "javascript"):
                    match = _TS_IMPORT_RE.search(text)
                    if match:
                        per_file.append(ImportRef(f.path, match.group(1), line_no))
                elif f.language == "rust":
                    match = _RUST_USE_RE.match(text)
                    if match:
                        per_file.append(ImportRef(f.path, match.group(1), line_no))
                elif f.language == "java":
                    match = _JAVA_IMPORT_RE.match(text)
                    if match:
                        per_file.append(ImportRef(f.path, match.group(1), line_no))
        per_file.sort(key=lambda i: (i.line, i.module))
        out.extend(per_file[:_MAX_IMPORTS_PER_FILE])

    deduped: list[ImportRef] = []
    seen: set[tuple[str, str, int]] = set()
    for ref in sorted(out, key=lambda i: (i.path, i.line, i.module)):
        key = (ref.path, ref.module, ref.line)
        if key not in seen:
            seen.add(key)
            deduped.append(ref)
    return tuple(deduped)


def _empty_context(
    files: tuple[ChangedFile, ...], config: RepoContextConfig, warnings: list[str]
) -> RepoContext:
    half = config.max_total_tokens // 2
    budget = BudgetReport(
        max_total_tokens=config.max_total_tokens,
        half_tokens=half,
        code_tokens=0,
        context_tokens=0,
        total_tokens=0,
        code_omitted=0,
        context_omitted=0,
    )
    return RepoContext(
        files=files,
        changed_symbols=(),
        definitions=(),
        relations=(),
        snippets=(),
        imports=(),
        budget=budget,
        warnings=_clean_warnings(warnings),
    )


def _clean_warnings(warnings: list[str]) -> tuple[str, ...]:
    deduped = list(dict.fromkeys(warnings))
    return tuple(deduped[:_MAX_WARNINGS])


def build_repo_context(
    diff: str,
    repo_root: str | os.PathLike[str],
    *,
    config: RepoContextConfig | None = None,
) -> RepoContext:
    """Build the deterministic repo-context pack for ``diff`` against ``repo_root``.

    Raises ``TypeError`` for non-string diffs or non-path roots, and
    ``ValueError`` for an invalid config. Everything else — missing files,
    unreadable files, unsupported languages — is recorded in the pack's
    ``warnings`` instead of raising.
    """

    if not isinstance(diff, str):
        raise TypeError("diff must be a string")
    if config is None:
        config = RepoContextConfig()
    elif not isinstance(config, RepoContextConfig):
        raise TypeError("config must be a RepoContextConfig")
    root = os.fspath(repo_root)
    if not isinstance(root, str):
        raise TypeError("repo_root must be a filesystem path")

    warnings: list[str] = []
    files = _parse_diff(diff, warnings)
    if not os.path.isdir(root):
        warnings.append(f"repository root not found: {root}")
        return _empty_context(files, config, warnings)

    index = _scan_repository(root, config, warnings)
    defs_by_name = _build_def_index(index)

    entries: list[_ChangedEntry] = []
    for f in files:
        if f.status == "deleted" or f.language == "text":
            entries.append(_ChangedEntry(file=f))
            continue
        source = _changed_source(f.path, index, root, config, warnings)
        if source is None:
            entries.append(_ChangedEntry(file=f))
            continue
        entry = _ChangedEntry(file=f, source=source, lines=source.splitlines())
        if f.language == "python":
            defs, calls, tree = _python_parse(source, f.path)
            if tree is None:
                warnings.append(f"python file failed to parse: {f.path}")
            entry.defs = defs
            entry.calls = calls
            entry.tree = tree
            targets_map = _python_import_targets(tree, f.path) if tree is not None else {}
            entry.import_targets = {
                bound: [p for p in paths if p in index.sources]
                for bound, paths in targets_map.items()
            }
            entry.import_targets = {
                bound: paths for bound, paths in entry.import_targets.items() if paths
            }
        else:
            entry.defs = _regex_definitions(source, f.path, f.language)
        entries.append(entry)

    symbols = _extract_changed_symbols(entries, defs_by_name)
    definitions = _resolve_definitions(symbols, defs_by_name, config)
    relations = _find_relations(entries, definitions, defs_by_name, index, config)
    imports = _extract_imports(entries)

    half = config.max_total_tokens // 2
    code_cands = _code_candidates(entries, config)
    code_snippets, code_used, code_omitted = _fill(code_cands, half)
    chosen_regions = [(c.path, c.start_line, c.end_line) for c in code_cands]
    context_cands = _context_candidates(
        entries, relations, definitions, symbols, index, config, chosen_regions
    )
    context_snippets, context_used, context_omitted = _fill(context_cands, half)

    budget = BudgetReport(
        max_total_tokens=config.max_total_tokens,
        half_tokens=half,
        code_tokens=code_used,
        context_tokens=context_used,
        total_tokens=code_used + context_used,
        code_omitted=code_omitted,
        context_omitted=context_omitted,
    )

    snippets = tuple(
        sorted(code_snippets + context_snippets, key=lambda s: (s.role, s.path, s.start_line, s.end_line, s.source))
    )

    return RepoContext(
        files=files,
        changed_symbols=symbols,
        definitions=definitions,
        relations=relations,
        snippets=snippets,
        imports=imports,
        budget=budget,
        warnings=_clean_warnings(warnings),
    )

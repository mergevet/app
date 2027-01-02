"""Deterministic static-analysis runner for linters and SAST tools.

The runner detects locally installed tools (ruff, semgrep, eslint, biome,
go vet, cargo clippy, shellcheck, gitleaks) with ``shutil.which`` (falling
back to ``python -m`` for the two Python-based tools), runs each one only
on the files changed in the review job under a per-tool timeout, and
normalizes every tool's output into the shared finding shape used by the
postfinders (``severity``/``file``/``line``/``title``/``evidence``/
``validated`` plus ``tool`` and ``code``).

Every failure mode fails open and never raises: a tool that is absent, is
not applicable to any changed file, exits with an error status, prints
unparseable output, or exceeds its timeout is simply skipped and recorded
in the report's ``missing``/``failed`` lists.  Findings are deduplicated
per ``(file, line, tool, code, evidence)`` and pre-existing issues are
suppressed when no diff-added line lies within ``proximity`` lines of the
finding, so only findings that sit on or next to the changed lines reach
the review pipeline.  Static analysis is a hint source only: it never
promotes a finding by itself.
"""

from __future__ import annotations

import importlib.util
import json
import os
import posixpath
import re
import shutil
import signal
import subprocess
import sys
import tempfile

__all__ = [
    "TOOL_SPECS",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_PROXIMITY",
    "MAX_FINDINGS",
    "detect_tools",
    "dedupe_findings",
    "parse_unified_diff_lines",
    "run_static_analysis",
    "suppress_by_diff_proximity",
]

DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_PROXIMITY = 3
MAX_FINDINGS = 200
MAX_FILES_PER_TOOL = 500
_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_GOVET_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+):(?:(?P<col>\d+):)? (?P<msg>.*)$")


def _decode_git_path(path: str) -> str:
    """Decode Git's C-style path quoting (``"b/caf\\303\\251.py"``).

    Git quotes paths containing unusual bytes; without decoding, the
    quotes survive into the normalized name, the escape backslashes turn
    into separators, and the changed file no longer matches its own diff
    entry (extension filter, contents key, proximity scope).
    """
    cleaned = str(path).strip()
    if len(cleaned) >= 2 and cleaned.startswith('"') and cleaned.endswith('"'):
        inner = cleaned[1:-1]
        decoded = bytearray()
        i = 0
        while i < len(inner):
            char = inner[i]
            if char == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                triple = inner[i + 1 : i + 4]
                if triple.isdigit() and len(triple) == 3:
                    # Git emits octal byte escapes for non-ASCII path bytes;
                    # they are raw bytes (\303\251 = UTF-8 'é'), not code points.
                    decoded += bytes([int(triple, 8) & 0xFF])
                    i += 4
                    continue
                escapes = {
                    "a": "\a", "b": "\b", "f": "\f", "n": "\n",
                    "r": "\r", "t": "\t", "v": "\v",
                    '"': '"', "\\": "\\",
                }
                decoded += escapes.get(nxt, nxt).encode("utf-8")
                i += 2
                continue
            decoded += char.encode("utf-8")
            i += 1
        cleaned = bytes(decoded).decode("utf-8", "replace")
    return cleaned


def _normalize_path(path: str) -> str:
    cleaned = _decode_git_path(str(path)).replace("\\", "/").strip()
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = posixpath.normpath(cleaned)
    return "" if cleaned in (".", "") else cleaned


def _relativize(path: str, root: str | None) -> str:
    cleaned = _normalize_path(path)
    if root and os.path.isabs(cleaned):
        try:
            cleaned = os.path.relpath(cleaned, root).replace(os.sep, "/")
        except ValueError:
            return cleaned
    return _normalize_path(cleaned)


def _truncate(text: str, limit: int = 300) -> str:
    text = str(text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _coerce_line(value) -> int:
    try:
        line = int(value)
    except (TypeError, ValueError):
        return 0
    return line if line > 0 else 0


def _make_finding(
    tool: str, file: str, line: int, code: str, message: str, severity: str
) -> dict:
    return {
        "severity": severity if severity in _SEVERITY_RANK else "low",
        "file": file,
        "line": _coerce_line(line),
        "title": _truncate(message, 140),
        "evidence": _truncate(message),
        "validated": False,
        "tool": tool,
        "code": str(code) if code else "",
    }


def _has_any_json_line(stdout: str) -> bool:
    return any(_json_or_none(raw) is not None for raw in stdout.splitlines())


def _json_or_none(text: str):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def _parse_ruff(stdout: str, contents: dict) -> list[dict]:
    data = _json_or_none(stdout)
    if not isinstance(data, list):
        return None
    findings = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        location = entry.get("location") or {}
        findings.append(
            _make_finding(
                "ruff",
                entry.get("filename", ""),
                location.get("row", 0),
                entry.get("code", ""),
                entry.get("message", ""),
                _ruff_severity(entry.get("code")),
            )
        )
    return findings


def _ruff_severity(code) -> str:
    code = str(code or "")
    if code == "E501":
        return "low"
    if code[:1] in ("F", "B", "S"):
        return "high"
    if code[:1] == "E":
        return "medium"
    return "low"


def _parse_semgrep(stdout: str, contents: dict) -> list[dict]:
    data = _json_or_none(stdout)
    if not isinstance(data, dict):
        return None
    findings = []
    for result in data.get("results") or []:
        if not isinstance(result, dict):
            continue
        start = result.get("start") or {}
        extra = result.get("extra") or {}
        findings.append(
            _make_finding(
                "semgrep",
                result.get("path", ""),
                start.get("line", 0),
                result.get("check_id", ""),
                extra.get("message", ""),
                _semgrep_severity(extra.get("severity")),
            )
        )
    return findings


def _semgrep_severity(level) -> str:
    return {"ERROR": "high", "WARNING": "medium"}.get(str(level or "").upper(), "low")


def _parse_eslint(stdout: str, contents: dict) -> list[dict]:
    data = _json_or_none(stdout)
    if not isinstance(data, list):
        return None
    findings = []
    for report in data:
        if not isinstance(report, dict):
            continue
        for message in report.get("messages") or []:
            if not isinstance(message, dict):
                continue
            findings.append(
                _make_finding(
                    "eslint",
                    report.get("filePath", ""),
                    message.get("line", 0),
                    message.get("ruleId") or "",
                    message.get("message", ""),
                    "high" if message.get("severity") == 2 else "medium",
                )
            )
    return findings


def _parse_biome(stdout: str, contents: dict) -> list[dict]:
    data = _json_or_none(stdout)
    if not isinstance(data, dict):
        return None
    findings = []
    for diagnostic in data.get("diagnostics") or []:
        if not isinstance(diagnostic, dict):
            continue
        location = diagnostic.get("location") or {}
        if not isinstance(location, dict):
            location = {}
        raw_path = location.get("path") or ""
        if isinstance(raw_path, dict):
            raw_path = raw_path.get("file") or ""
        path = str(raw_path or "")
        line = _coerce_line(diagnostic.get("line", 0))
        if not line and isinstance(location.get("start"), dict):
            line = _coerce_line(location["start"].get("line", 0))
        if not line:
            span = location.get("span") or [None]
            line = _line_from_span(contents.get(_normalize_path(path)), span[0])
        severity = str(diagnostic.get("severity") or "info").lower()
        findings.append(
            _make_finding(
                "biome",
                path,
                line,
                diagnostic.get("category", ""),
                diagnostic.get("description") or diagnostic.get("message", ""),
                {"error": "high", "warning": "medium"}.get(severity, "low"),
            )
        )
    return findings


def _line_from_span(content, byte_offset) -> int:
    """Biome spans are byte offsets into the file; map one to a line number.

    Returns 0 when the source text or the span is unavailable: an unknown
    line must stay unknown, otherwise a guessed line 1 can be suppressed
    by diff-proximity filtering even though the real changed line is
    elsewhere in the file.
    """
    if not isinstance(content, str) or not isinstance(byte_offset, int) or byte_offset < 0:
        return 0
    return content.encode("utf-8")[:byte_offset].count(b"\n") + 1


def _parse_govet(stdout: str, contents: dict, *, govet_failed: bool = False) -> list[dict]:
    findings = []
    for raw in stdout.splitlines():
        match = _GOVET_RE.match(raw.strip())
        if not match:
            continue
        findings.append(
            _make_finding(
                "go vet",
                match.group("file"),
                int(match.group("line")),
                "govet",
                match.group("msg"),
                "medium",
            )
        )
    # go vet exits 1 both for reported diagnostics and for setup errors
    # ("go: go.mod file not found ...") that match no diagnostic line; a
    # failing run with no parsed diagnostics is a failed scan, not a clean
    # one.
    if govet_failed and not findings:
        return None
    return findings


def _parse_clippy(stdout: str, contents: dict, *, clippy_failed: bool = False) -> list[dict]:
    findings = []
    saw_diagnostics = False
    for raw in stdout.splitlines():
        entry = _json_or_none(raw)
        if entry is None:
            continue
        if entry.get("reason") != "compiler-message":
            continue
        saw_diagnostics = True
        message = entry.get("message") or {}
        level = str(message.get("level") or "")
        if not level.startswith(("error", "warning")):
            continue
        span = _primary_span(message.get("spans") or [])
        if span is None:
            continue
        code = (message.get("code") or {}).get("code", "clippy")
        findings.append(
            _make_finding(
                "cargo clippy",
                span.get("file_name", ""),
                span.get("line_start", 0),
                code,
                message.get("message", ""),
                "high" if level.startswith("error") else "medium",
            )
        )
    # Output that carries no parseable JSON at all is not clippy output;
    # structured messages without diagnostics (compiler-artifact,
    # build-finished with success=true) are a clean scan.
    if stdout.strip() and not _has_any_json_line(stdout):
        return None
    # Exit status 101 is cargo's "failed to complete". A run that ended in
    # that status without producing any compiler-message JSON is a setup or
    # build failure, not a clean scan: returning [] would record it as a
    # successful empty scan, so the parser rejects instead and the caller
    # records the tool under "failed". A build-finished event with
    # success=false is cargo's own report of the same thing even when other
    # JSON lines were present.
    build_failed = False
    for raw in stdout.splitlines():
        entry = _json_or_none(raw)
        if isinstance(entry, dict) and entry.get("reason") == "build-finished":
            build_failed = entry.get("success") is False
    if (clippy_failed and not saw_diagnostics) or (build_failed and not saw_diagnostics):
        return None
    return findings


def _primary_span(spans: list) -> dict | None:
    if not isinstance(spans, list):
        return None
    for span in spans:
        if isinstance(span, dict) and span.get("is_primary"):
            return span
    return spans[0] if spans and isinstance(spans[0], dict) else None


def _parse_shellcheck(stdout: str, contents: dict) -> list[dict]:
    data = _json_or_none(stdout)
    if not isinstance(data, list):
        return None
    findings = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        findings.append(
            _make_finding(
                "shellcheck",
                entry.get("file", ""),
                entry.get("line", 0),
                f"SC{entry.get('code', '')}",
                entry.get("message", ""),
                {"error": "high", "warning": "medium"}.get(
                    str(entry.get("level") or "").lower(), "low"
                ),
            )
        )
    return findings


def _parse_gitleaks(report_text: str, contents: dict) -> list[dict]:
    if not str(report_text or "").strip():
        return []
    data = _json_or_none(report_text)
    if data is None:
        return None
    if data == [] or data == {}:
        return []
    if not isinstance(data, list):
        return None
    findings = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        findings.append(
            _make_finding(
                "gitleaks",
                entry.get("File", ""),
                entry.get("StartLine", 0),
                entry.get("RuleID", ""),
                entry.get("Description", ""),
                _gitleaks_severity(entry.get("Severity")),
            )
        )
    return findings


def _gitleaks_severity(level) -> str:
    level = str(level or "").upper()
    if level.startswith("MED"):
        return "medium"
    if level.startswith("LOW"):
        return "low"
    return "high"


TOOL_SPECS = {
    "ruff": {
        "names": ("ruff",),
        "module": "ruff",
        "extensions": (".py",),
        "cmd": ("check", "--output-format", "json", "--no-cache", "--exit-zero", "{files}"),
        "accepted_exit": (0, 1),
        "parser": _parse_ruff,
    },
    "semgrep": {
        "names": ("semgrep",),
        "module": "semgrep",
        "extensions": (
            ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".rb",
            ".php", ".c", ".cc", ".cpp", ".cs", ".rs",
        ),
        "cmd": ("scan", "--json", "--metrics=off", "--config=p/default", "{files}"),
        "accepted_exit": (0, 1),
        "parser": _parse_semgrep,
    },
    "eslint": {
        "names": ("eslint",),
        "extensions": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
        "cmd": ("--format", "json", "--no-error-on-unmatched-pattern", "{files}"),
        "accepted_exit": (0, 1),
        "parser": _parse_eslint,
    },
    "biome": {
        "names": ("biome",),
        "extensions": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json"),
        "cmd": ("check", "--reporter=json", "--no-errors-on-unmatched", "{files}"),
        "accepted_exit": (0, 1),
        "parser": _parse_biome,
    },
    "govet": {
        "names": ("go",),
        "extensions": (".go",),
        "cmd": ("vet", "{packages}"),
        "accepted_exit": (0, 1),
        "parser": _parse_govet,
        "stream": "stderr",
        "package_dirs": True,
    },
    "clippy": {
        "names": ("cargo",),
        "extensions": (".rs",),
        "cmd": ("clippy", "--message-format=json", "--quiet"),
        "accepted_exit": (0, 101),
        "package_dirs": True,
        "parser": _parse_clippy,
    },
    "shellcheck": {
        "names": ("shellcheck",),
        "extensions": (".sh", ".bash"),
        "cmd": ("--format=json", "{files}"),
        "accepted_exit": (0, 1),
        "parser": _parse_shellcheck,
    },
    "gitleaks": {
        "names": ("gitleaks",),
        "extensions": None,
        # The trailing {files} placeholder carries the scan root: gitleaks
        # detect --no-git has no file-list mode, and without a source it
        # scans the whole checkout.
        "cmd": (
            "detect", "--no-git", "--report-format", "json",
            "--redact", "--no-banner", "--report-path={report}", "{files}",
        ),
        "source_dir": True,
        "accepted_exit": (0, 1),
        "parser": _parse_gitleaks,
        "report_file": True,
    },
}


def _resolve_argv(spec: dict) -> list[str] | None:
    for name in spec["names"]:
        path = shutil.which(name)
        if path:
            return [path]
    module = spec.get("module")
    if module:
        try:
            if importlib.util.find_spec(module) is not None:
                return [sys.executable, "-m", module]
        except (ImportError, ValueError):
            pass
    return None


def detect_tools(tool_names=None) -> dict:
    """Return which tools are runnable now: ``available`` names and ``missing`` names."""
    available, missing = [], []
    for name, spec in _selected_specs(tool_names):
        if _resolve_argv(spec) is not None:
            available.append(name)
        else:
            missing.append(name)
    return {"available": available, "missing": missing}


def _selected_specs(tool_names=None) -> list[tuple[str, dict]]:
    if tool_names is None:
        return list(TOOL_SPECS.items())
    return [(name, TOOL_SPECS[name]) for name in tool_names if name in TOOL_SPECS]


def _changed_paths(job: dict) -> list[str]:
    paths: set[str] = set()
    for entry in (job or {}).get("contents") or []:
        if isinstance(entry, dict) and entry.get("path"):
            paths.add(_normalize_path(entry["path"]))
    paths.update(parse_unified_diff_lines((job or {}).get("diff_context") or ""))
    return sorted(p for p in paths if p)


def parse_unified_diff_lines(diff_text: str) -> dict[str, set[int]]:
    """Map each file in a unified diff to the set of its added-line numbers."""
    added: dict[str, set[int]] = {}
    path = None
    next_line = None
    in_hunk = False
    text = str(diff_text or "")
    git_mode = "diff --git" in text
    hunk_remaining = 0
    for raw in text.splitlines():
        # A hunk body line can look exactly like a file header (a JavaScript
        # statement "++ counter;" renders as "+++ counter;"); hunk line
        # counts, not prefixes, decide what is a header.
        if in_hunk and hunk_remaining > 0 and raw[:1] in ("+", "-", " ", "\\"):
            if raw.startswith("\\"):
                continue
            if raw.startswith("-"):
                # Removed lines consume the OLD side, never the new-side
                # count: decrementing here would end the hunk early and
                # drop the following added lines.
                continue
            hunk_remaining -= 1
            if raw.startswith("+") and path and next_line is not None:
                added.setdefault(path, set()).add(next_line)
                next_line += 1
            else:
                next_line += 1
            continue
        if raw.startswith("diff --git"):
            path = None
            next_line = None
            in_hunk = False
        elif raw.startswith("--- ") and (not git_mode or not in_hunk):
            continue  # old-file header; the new-file header carries the path
        elif raw.startswith("+++ ") and (not git_mode or not in_hunk):
            target = _decode_git_path(raw[4:].split("\t")[0].strip())
            if target == "/dev/null":
                path = None
            else:
                path = _normalize_path(target[2:] if target.startswith("b/") else target)
                if path:
                    added.setdefault(path, set())
            next_line = None
            in_hunk = False
        elif raw.startswith("@@"):
            match = _DIFF_HUNK_RE.match(raw)
            if match and path:
                next_line = int(match.group(1))
                in_hunk = True
                hunk_remaining = int(match.group(2)) if match.group(2) is not None else 1
        elif raw.startswith("\\"):
            continue
        elif raw.startswith("+") and in_hunk and path and next_line is not None:
            added.setdefault(path, set()).add(next_line)
            next_line += 1
            hunk_remaining -= 1
        elif raw.startswith("-"):
            hunk_remaining -= 1
        elif in_hunk and next_line is not None:
            # Context line (including a trailing-space-stripped empty line).
            next_line += 1
            hunk_remaining -= 1
    return added


def dedupe_findings(findings: list[dict]) -> tuple[list[dict], int]:
    """Drop repeated findings, keeping the first occurrence of each identity."""
    seen: set[tuple] = set()
    kept: list[dict] = []
    for finding in findings:
        identity = (
            finding.get("file"),
            finding.get("line"),
            finding.get("tool"),
            finding.get("code"),
            finding.get("evidence"),
        )
        if identity in seen:
            continue
        seen.add(identity)
        kept.append(finding)
    return kept, len(findings) - len(kept)


def suppress_by_diff_proximity(
    findings: list[dict], added_lines: dict[str, set[int]], proximity: int = DEFAULT_PROXIMITY
) -> tuple[list[dict], int]:
    """Suppress findings whose line has no diff-added line within ``proximity`` lines.

    Files without diff information are never suppressed (fail open).
    """
    kept: list[dict] = []
    suppressed = 0
    for finding in findings:
        line = finding.get("line") or 0
        lines = added_lines.get(finding.get("file"))
        if line > 0 and lines is not None:
            if not any(abs(line - changed) <= proximity for changed in lines):
                suppressed += 1
                continue
        kept.append(finding)
    return kept, suppressed


def _filter_extension(files: list[str], extensions) -> list[str]:
    if extensions is None:
        return list(files)
    return [f for f in files if os.path.splitext(f)[1].lower() in extensions]


def _build_argv(
    argv_base: list[str], cmd: tuple, args: list[str], report_path: str, *, extra: list[str] | None = None
) -> list[str]:
    argv = list(argv_base)
    for part in cmd:
        if part in ("{files}", "{packages}"):
            for arg in args:
                # A changed file name starting with '-' must not parse as an option.
                argv.append("./" + arg if arg.startswith("-") else arg)
        elif "{report}" in part:
            argv.append(part.replace("{report}", report_path))
        else:
            argv.append(part)
    for arg in extra or []:
        argv.append(arg)
    return argv


def _spec_label(name: str, spec: dict) -> str:
    return {"govet": "go vet", "clippy": "cargo clippy"}.get(name, name)


def _kill_process_group(proc) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _make_report_file(spec: dict):
    """Create the report file a tool writes into; returns its path or a failure record."""
    if not spec.get("report_file"):
        return "", None
    try:
        handle = tempfile.NamedTemporaryFile(
            prefix="gitleaks-", suffix=".json", delete=False
        )
        report_path = handle.name
        handle.close()
        return report_path, None
    except OSError:
        return "", {"reason": "report"}


def _run_tool(
    spec: dict,
    argv: list[str],
    root: str,
    files: list[str],
    timeout_seconds: float,
    name: str,
    cwd: str | None = None,
):
    label = _spec_label(name, spec)
    report_path, setup_failure = _make_report_file(spec)
    if setup_failure is not None:
        return None, {"tool": label, **setup_failure}, None
    try:
        command = _build_argv(argv, spec["cmd"], files[:MAX_FILES_PER_TOOL], report_path)
        try:
            proc = subprocess.Popen(
                command,
                cwd=cwd or root,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                start_new_session=True,
            )
        except OSError:
            return None, {"tool": label, "reason": "spawn"}, None
        try:
            stdout, stderr = proc.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            # Kill the whole process group: tools may spawn children of their own.
            _kill_process_group(proc)
            try:
                proc.communicate(timeout=5)
            except (subprocess.TimeoutExpired, OSError, ValueError):
                pass
            return None, {"tool": label, "reason": "timeout"}, None
        if proc.returncode not in spec["accepted_exit"]:
            return None, {"tool": label, "reason": "exit"}, None
        output = stdout
        if spec.get("stream") == "stderr":
            output = stderr
        if spec.get("report_file"):
            try:
                with open(report_path, encoding="utf-8", errors="replace") as report:
                    output = report.read()
            except OSError:
                return None, {"tool": label, "reason": "report"}, None
            # gitleaks exits 0 on a clean scan and 1 when leaks are found;
            # a failing exit with an empty (or unwritten) report is a setup
            # failure, not a completed scan with no leaks.
            if proc.returncode != 0 and not output.strip():
                return None, {"tool": label, "reason": "report"}, None
        # An accepted-but-failing exit status (cargo clippy uses 101 for
        # "failed to complete") must reach the parser: without it a failed
        # setup looks like a clean scan with zero findings.
        return output, None, proc.returncode
    finally:
        if report_path:
            try:
                os.unlink(report_path)
            except OSError:
                pass


def _finding_sort_key(finding: dict) -> tuple:
    return (
        finding.get("file", ""),
        finding.get("line") or 0,
        _SEVERITY_RANK.get(finding.get("severity", "low"), 2),
        finding.get("tool", ""),
    )


def _package_dirs(files: list[str], root: str) -> list[str]:
    """Directories holding the given files as ``./``-relative go vet args."""
    dirs: list[str] = []
    seen: set[str] = set()
    for path in files:
        rel_dir = posixpath.dirname(path) or "."
        abs_dir = os.path.normpath(os.path.join(root, rel_dir))
        arg = "." if rel_dir == "." or not os.path.isdir(abs_dir) else "./" + rel_dir
        if arg not in seen:
            seen.add(arg)
            dirs.append(arg)
    return dirs or ["."]


def _owning_marker_dir(path: str, root: str, marker: str) -> str:
    """Directory (repo-relative) of the nearest ancestor holding *marker*."""
    current = posixpath.dirname(path) or "."
    while True:
        if os.path.isfile(os.path.join(root, current, marker)):
            return current
        if current in (".", ""):
            return "."
        current = posixpath.dirname(current) or "."


_MARKER_DIRS = {
    "govet": "go.mod",
    "clippy": "Cargo.toml",
}


def _cargo_workspace_root(root: str, marker_dir: str) -> str:
    """Workspace root that owns *marker_dir*, repo-relative.

    Cargo compiles workspace members with the workspace root as the
    compiler working directory, which may be above the member manifest
    that owns the changed file; clippy spans must be resolved against
    that root.
    """
    current = marker_dir
    topmost = marker_dir
    while True:
        manifest = os.path.join(root, current, "Cargo.toml")
        try:
            with open(manifest, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(65536)
        except OSError:
            # An intermediate directory without a manifest does not end the
            # search: the workspace root can still sit above it.
            if current in (".", ""):
                return topmost
            current = posixpath.dirname(current) or "."
            continue
        topmost = current
        if re.search(r"^\s*\[workspace\]", text, re.MULTILINE):
            return current
        if current in (".", ""):
            return topmost
        current = posixpath.dirname(current) or "."





def run_static_analysis(
    job: dict,
    *,
    repo_root: str | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    proximity: int = DEFAULT_PROXIMITY,
    max_findings: int = MAX_FINDINGS,
    tools=None,
) -> dict:
    """Run every detected static-analysis tool over the job's changed files.

    Returns a report dict with normalized ``findings`` plus bookkeeping
    (``available``, ``missing``, ``ran``, ``failed``, ``suppressed``,
    ``deduped``, ``changed_files``).  Never raises on tool failures.

    The job runs from a checkout of the reviewed revision (its changed
    contents and unified ``diff_context``); tools execute with that
    checkout as their working directory.
    """
    root = repo_root or os.getcwd()
    changed = _changed_paths(job)
    contents = {
        _normalize_path(entry.get("path")): entry.get("content", "")
        for entry in (job or {}).get("contents") or []
        if isinstance(entry, dict) and entry.get("path")
    }
    added_lines = parse_unified_diff_lines((job or {}).get("diff_context") or "")
    # Files with reviewable content stay analyzable; files known only from the
    # diff are analyzable only when they have added lines.
    analyzable = [p for p in changed if p in contents or bool(added_lines.get(p))]

    findings: list[dict] = []
    ran: list[str] = []
    failed: list[dict] = []
    detection = detect_tools(tools)
    changed_set = set(changed)

    for name, spec in _selected_specs(tools):
        argv = _resolve_argv(spec)
        if argv is None:
            continue
        scoped = _filter_extension(analyzable, spec["extensions"])
        if not scoped:
            continue
        ran.append(name)
        # One invocation per invocation unit. Tools whose scope is a single
        # directory (gitleaks with --source, go vet / cargo clippy with the
        # owning module or manifest directory) run once per unit so a
        # checkout with several modules or a scan of the whole checkout for
        # one changed file does not produce silently wrong results.
        # Invocation units: one (cwd, args) pair per actual tool run.
        # Directory-scoped tools run once per directory (gitleaks --source,
        # go vet / cargo clippy in their owning module or manifest
        # directory, so multi-module checkouts are fully covered), and
        # argument lists are batched at the per-call cap so a large diff is
        # fully reviewed instead of silently truncated.
        units: list[tuple[str, list[str]]] = []
        if spec.get("source_dir"):
            # The scan root is passed as an absolute positional and the
            # working directory stays at the checkout root: gitleaks
            # discovers its configuration from the working directory, so
            # running inside the changed directory would lose a
            # repository-level .gitleaks.toml.
            for rel_dir in _package_dirs(scoped, root):
                source_arg = rel_dir or "."
                abs_source = os.path.normpath(os.path.join(root, source_arg))
                units.append((None, [abs_source]))
        elif spec.get("package_dirs") and name in _MARKER_DIRS:
            # Go resolves the active module from the working directory and
            # Cargo selects packages from the manifest at or above the
            # invocation directory; one run per owning manifest directory
            # keeps child packages from being silently unreviewed.
            marker = _MARKER_DIRS[name]
            by_dir: dict[str, set[str]] = {}
            for path in scoped:
                marker_dir = _owning_marker_dir(path, root, marker)
                package = (
                    "."
                    if posixpath.dirname(path) in ("", ".")
                    else "./" + posixpath.relpath(posixpath.dirname(path), marker_dir)
                )
                by_dir.setdefault(marker_dir, set()).add(package)
            for marker_dir in sorted(by_dir):
                packages = sorted(by_dir[marker_dir])
                for start in range(0, len(packages), MAX_FILES_PER_TOOL):
                    units.append(
                        (marker_dir, packages[start : start + MAX_FILES_PER_TOOL])
                    )
            if not units:
                units.append((".", ["."]))
        elif spec.get("package_dirs"):
            for rel_dir in _package_dirs(scoped, root):
                units.append((rel_dir, scoped))
        else:
            for start in range(0, len(scoped), MAX_FILES_PER_TOOL) or [0]:
                units.append((None, scoped[start : start + MAX_FILES_PER_TOOL]))
            if not units:
                units.append((None, []))
        for rel_dir, args in units:
            cwd = os.path.normpath(os.path.join(root, rel_dir)) if rel_dir else root
            output, failure, returncode = _run_tool(
                spec, argv, root, args, timeout_seconds, name, cwd=cwd
            )
            if failure is not None:
                failed.append(failure)
                continue
            try:
                if name == "clippy":
                    parsed = spec["parser"](
                        output, contents, clippy_failed=returncode == 101
                    )
                elif name == "govet":
                    parsed = spec["parser"](
                        output, contents, govet_failed=returncode not in (0, None)
                    )
                else:
                    parsed = spec["parser"](output, contents)
            except Exception:
                parsed = None
            if parsed is None:
                failed.append({"tool": _spec_label(name, spec), "reason": "parse"})
                continue
            for finding in parsed:
                # Tools with a per-directory working directory (go vet in
                # its module, cargo clippy in its manifest directory)
                # rewrite diagnostic paths relative to that directory, not
                # the checkout root; the invocation directory is the
                # primary base (a root-level main.go and a changed
                # svc/api/main.go would otherwise collide on "main.go").
                # Cargo compiles workspace members from the workspace root,
                # so a clippy span may also be relative to that root.
                raw_file = str(finding.get("file") or "")
                candidates = []
                if cwd != root and not os.path.isabs(raw_file):
                    joined = os.path.relpath(
                        os.path.normpath(os.path.join(cwd, raw_file)), root
                    ).replace(os.sep, "/")
                    candidates.append(_normalize_path(joined))
                if name == "clippy" and not os.path.isabs(raw_file):
                    workspace = _cargo_workspace_root(root, _owning_marker_dir(
                        next((p for p in scoped if p.endswith(raw_file)), raw_file),
                        root, "Cargo.toml",
                    ))
                    if workspace not in (".", ""):
                        joined_ws = os.path.relpath(
                            os.path.normpath(os.path.join(root, workspace, raw_file)), root
                        ).replace(os.sep, "/")
                        if _normalize_path(joined_ws) not in candidates:
                            candidates.append(_normalize_path(joined_ws))
                candidates.append(_relativize(raw_file, root))
                resolved = next((c for c in candidates if c in changed_set), None)
                if resolved is None:
                    continue
                finding["file"] = resolved
                findings.append(finding)

    findings, deduped = dedupe_findings(findings)
    findings, suppressed = suppress_by_diff_proximity(findings, added_lines, proximity)
    findings.sort(key=_finding_sort_key)
    capped = len(findings) > max_findings
    findings = findings[:max_findings]

    return {
        "findings": findings,
        "available": detection["available"],
        "missing": detection["missing"],
        "ran": ran,
        "failed": failed,
        "suppressed": suppressed,
        "deduped": deduped,
        "capped": capped,
        "changed_files": changed,
    }

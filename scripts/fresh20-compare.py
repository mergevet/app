#!/usr/bin/env python3
"""fresh20 comparison harness.

Runs the same frozen set of 20 PRs (pr-set.json) through the MergeVet review
endpoint or CLI in three configurations and produces one comparison table
(JSON + markdown):

  bank-on   review endpoint/CLI pointed at a server started with
            VERIFORGE_BUGBANK_ENABLED=true (bug bank enabled, hints only)
  bank-off  server started with VERIFORGE_BUGBANK_ENABLED=false
  combine   bank-off plus the lanes 1-3 context glue (repo clone context,
            code graph/AST, linters/SAST, post-generation verification)

The bank is a hint source only, never a source of findings; the harness never
reads findings out of the bank.

The bug bank on/off switch and the combine glue live on the SERVER side; this
harness points at a running endpoint (or the mergevet CLI, which forwards to
one) and then verifies from each response what actually happened:

  - bank-off runs where any response reports bug_bank.assisted=true are
    flagged as invalid (bank leaked into the run);
  - bank-on runs record how many responses reported assistance (zero
    assistance is reported, not hidden: it may simply mean no bank matches);
  - combine runs need the lanes 1-3 glue deployed. Availability is probed
    with --combine-probe (a shell command that exits 0 when the glue is
    reachable). When the probe is not configured or fails, combine is
    reported as unavailable with the reason and no metrics are made up.

Findings are adjudicated by a human into a ledger (labels TRUE / WEAK /
FALSE); the harness generates the empty ledger template from raw results and
never labels anything by itself. Metrics that need adjudication (precision)
or proof runs (strict_true, trap, inconclusive) are only computed from what
was actually supplied, and partial coverage is reported as such.

Subcommands:
  run      execute the review runs and save raw per-PR results
  ledger   (re)generate the adjudication ledger template from raw results
  report   compute and render the comparison table from raw results + ledger

Exit codes: 0 ok, 1 run/report failure, 2 usage or frozen-set mismatch,
3 a requested mode was unavailable (the report is still written).

Examples:
  fresh20-compare.py run --driver endpoint --modes bank-on,bank-off \
      --mode-base-urls bank-on=http://127.0.0.1:8080,bank-off=http://127.0.0.1:8081
  fresh20-compare.py run --driver cli --modes combine \
      --combine-probe 'curl -fsS http://127.0.0.1:9101/healthz'
  fresh20-compare.py ledger
  fresh20-compare.py report \
      --proof-results bank-on=/root/fresh20-pr-20270102/differential-proof-results.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_PR_SET = "/root/fresh20-pr-20270102/pr-set.json"
DEFAULT_BASE_URL = "https://mergevet.com"
OPEN_REVIEW_PATH = "/v1/open/reviews"
FRESH20_SIZE = 20
MODES = ("bank-on", "bank-off", "combine")
LABELS = ("TRUE", "WEAK", "FALSE")
REVIEW_SCOPES = (None, "", "changed")  # hardening/audit are not PR findings
POLL_SECONDS = 5
REQUEST_TIMEOUT = 120
LEDGER_VERSION = 1


class UsageError(Exception):
    """Bad invocation or bad input data; exit code 2."""


class RunError(Exception):
    """A run or report could not be completed; exit code 1."""


class ModeUnavailable(Exception):
    """A requested mode could not run (e.g. combine glue missing)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def log(message: str) -> None:
    print(message, file=sys.stderr)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# PR set


def normalize_base_url(url: str) -> str:
    """Effective endpoint identity: lowercase scheme/host, no default port, no trailing slash."""
    parts = urllib.parse.urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    netloc = host if port is None else f"{host}:{port}"
    return urllib.parse.urlunsplit((scheme, netloc, parts.path.rstrip("/"), parts.query, ""))


def load_pr_set(path: str) -> list[dict]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise UsageError(f"cannot read pr-set {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise UsageError(f"pr-set {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, list):
        raise UsageError(f"pr-set {path} must be a JSON list of PRs")
    if len(data) != FRESH20_SIZE:
        raise UsageError(
            f"pr-set {path} has {len(data)} PRs, expected {FRESH20_SIZE}; "
            "the fresh20 harness only runs the frozen 20-PR set"
        )
    for index, pr in enumerate(data):
        if not isinstance(pr, dict):
            raise UsageError(f"pr-set {path} entry {index} must be an object")
        for field in ("repo", "number", "head_sha", "base_sha"):
            if not pr.get(field):
                raise UsageError(f"pr-set {path} entry {index} lacks {field}")
    return data


def pr_set_digest(prs: list[dict]) -> str:
    """Stable identity of the frozen set: repo, number and both SHAs."""
    identity = sorted(
        (str(pr["repo"]), int(pr["number"]), str(pr["head_sha"]), str(pr["base_sha"]))
        for pr in prs
    )
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_pr_set_frozen(work_dir: Path, digest: str) -> None:
    """Read-only check: refuse work in a directory frozen for another pr-set."""
    marker = work_dir / "pr-set-digest.txt"
    if marker.exists():
        previous = marker.read_text(encoding="utf-8").strip()
        if previous != digest:
            raise UsageError(
                f"pr-set changed since the first run in {work_dir} "
                f"(was {previous[:12]}, now {digest[:12]}); the fresh20 comparison "
                "is only valid for one frozen set - use a fresh --work-dir"
            )


def check_pr_set_frozen(work_dir: Path, digest: str) -> None:
    verify_pr_set_frozen(work_dir, digest)
    marker = work_dir / "pr-set-digest.txt"
    if not marker.exists():
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(digest + "\n", encoding="utf-8")


def verify_ledger_digest(ledger: dict, digest: str) -> None:
    recorded = ledger.get("pr_set_digest")
    if recorded and recorded != digest:
        raise UsageError(
            "ledger was adjudicated for a different pr-set "
            f"(was {str(recorded)[:12]}, now {digest[:12]}); generate a ledger "
            "for this set with the 'ledger' subcommand"
        )


# ---------------------------------------------------------------------------
# Findings


def review_findings(result: dict) -> list[dict]:
    """PR-review findings of a result; hardening/audit scopes are not PR findings.

    Raises RunError for a malformed findings list: review_pr calls this
    inside its per-PR error boundary, so one malformed response fails one
    PR instead of aborting the whole mode.
    """
    raw = result.get("findings")
    if raw is not None and not isinstance(raw, list):
        raise RunError(f"review response findings is not a list: {str(raw)[:120]!r}")
    findings = []
    for finding in raw or []:
        if not isinstance(finding, dict):
            raise RunError(f"review response finding is not an object: {str(finding)[:120]!r}")
        if finding.get("scope") not in REVIEW_SCOPES:
            continue
        findings.append(finding)
    return findings


def bank_assisted(result: dict) -> bool | None:
    """Whether the response reports bug-bank assistance, None when unobservable.

    Only an explicit assistance signal counts: the review result's
    bug_bank.assisted flag, or audit-shaped results that list the hint IDs
    actually injected. bank_context.bug_bank_available only says the bank
    dataset was loaded - it is availability, not assistance, and must not be
    read as assistance.
    """
    bank = result.get("bug_bank")
    if isinstance(bank, dict) and "assisted" in bank:
        return bool(bank["assisted"])
    context = result.get("bank_context")
    if isinstance(context, dict) and "injected_hint_ids" in context:
        return len(context["injected_hint_ids"] or []) > 0
    return None


def finding_identity(mode: str, pr: dict, finding: dict) -> dict:
    return {
        "mode": mode,
        "repo": pr["repo"],
        "number": pr["number"],
        "file": finding.get("file"),
        "line": finding.get("line"),
        "title": finding.get("title"),
    }


# ---------------------------------------------------------------------------
# Transports


class _NoCrossOriginRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse redirects that would leave the configured origin.

    urllib forwards the Authorization header to a redirect target, so a
    compromised endpoint (or its proxy) answering 302 to another host —
    HTTPS or a cleartext downgrade — would receive the harness API key.
    Any redirect away from the request origin, and any downgrade to HTTP,
    fails the PR instead of leaking credentials.
    """

    def __init__(self, origin: str, sending_auth: bool) -> None:
        super().__init__()
        self._origin = urllib.parse.urlparse(origin)
        self._sending_auth = sending_auth

    def redirect_request(
        self, req, fp, code, msg, headers, newurl: str
    ):
        target = urllib.parse.urlparse(newurl)
        cross_host = (
            (target.hostname or "").lower() != (self._origin.hostname or "").lower()
        )
        cross_port = target.port != self._origin.port
        downgrade = (
            target.scheme == "http"
            and self._origin.scheme == "https"
            and (target.hostname or "") not in ("127.0.0.1", "::1", "localhost")
        )
        if cross_host or cross_port or downgrade or self._sending_auth:
            raise urllib.error.URLError(
                f"refusing redirect to {newurl}: cross-origin or credential "
                "forwarding is not allowed"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def endpoint_submit(
    base_url: str,
    api_key: str | None,
    payload: dict,
    poll_seconds: int = POLL_SECONDS,
    request_timeout: int = REQUEST_TIMEOUT,
) -> dict:
    """POST /v1/open/reviews and poll until the job reaches a terminal status."""
    url = base_url.rstrip("/") + OPEN_REVIEW_PATH
    if api_key and urllib.parse.urlparse(url).scheme != "https":
        host = urllib.parse.urlparse(url).hostname or ""
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise RunError(
                f"refusing to send the API key over plain HTTP to {base_url}; "
                "use an HTTPS --base-url (HTTP is allowed only for localhost)"
            )
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST"
    )
    opener = urllib.request.build_opener(_NoCrossOriginRedirects(url, bool(api_key)))
    try:
        with opener.open(request, timeout=request_timeout) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise RunError(f"review endpoint returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RunError(
            f"cannot reach review endpoint {url}: {exc.reason}; "
            "start the review server first (see --base-url)"
        ) from exc
    try:
        decoded = json.loads(body)
    except json.JSONDecodeError as exc:
        raise RunError(
            f"review endpoint {url} returned malformed JSON on submit: {exc}; "
            f"body starts with: {body[:200]!r}"
        ) from exc
    result = _review_response(decoded, f"review endpoint {url} on submit", body)
    wait_seconds = int(payload.get("wait_seconds") or 900)
    deadline = time.monotonic() + wait_seconds
    job_id = result.get("job_id")
    while result.get("status") in ("queued", "running") and job_id:
        if time.monotonic() >= deadline:
            raise RunError(
                f"review job {job_id} did not finish within wait_seconds={wait_seconds}"
            )
        time.sleep(poll_seconds)
        poll_url = f"{url}/{job_id}"
        poll_request = urllib.request.Request(poll_url, headers=headers, method="GET")
        try:
            with opener.open(poll_request, timeout=request_timeout) as response:
                poll_body = response.read().decode("utf-8")
        except (urllib.error.HTTPError, urllib.error.URLError) as exc:
            raise RunError(f"polling review job {job_id} failed: {exc}") from exc
        try:
            decoded = json.loads(poll_body)
        except json.JSONDecodeError as exc:
            raise RunError(
                f"review endpoint returned malformed JSON while polling job {job_id}: {exc}"
            ) from exc
        result = _review_response(decoded, f"review endpoint polling job {job_id}", poll_body)
    return result


def _review_response(decoded: object, where: str, body: str) -> dict:
    """Validate a review response is a JSON object before field access.

    A valid-JSON non-object (``null``, ``[]``, a string) would otherwise
    raise AttributeError inside the polling loop and abort the whole mode
    instead of failing one PR.
    """
    try:
        parsed = json.loads(body) if isinstance(decoded, str) else decoded
    except json.JSONDecodeError as exc:
        raise RunError(f"{where} returned malformed JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RunError(
            f"{where} returned JSON that is not an object: {json.dumps(parsed)[:120]!r}"
        )
    return parsed


def build_endpoint_payload(pr: dict, wait_seconds: int) -> dict:
    """One git-style diff with explicit file headers: headerless hunks alone
    would leave the parser no way to attribute hunks to files."""
    parts = []
    for f in pr.get("files", []):
        patch = f.get("patch")
        if not patch:
            continue
        path = f["path"]
        if patch.lstrip().startswith("diff --git "):
            parts.append(patch)
        else:
            parts.append(
                f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{patch}"
            )
    if not parts:
        raise RunError(f"PR {pr['repo']}#{pr['number']} has no patches to review")
    full_files = [
        {"path": f["path"], "content": f["content"]}
        for f in pr.get("files", [])
        if f.get("content") is not None
    ]
    return {
        "diff": "\n".join(parts),
        "full_files": full_files,
        "mode": "review",
        "wait": True,
        "wait_seconds": wait_seconds,
    }


def materialize_pr_worktree(pr: dict, target: Path) -> list[str]:
    """Materialize base content as a commit and stage the head content.

    Returns warnings; the staged diff is what `mergevet review --staged` reviews.
    """
    warnings: list[str] = []
    target.mkdir(parents=True, exist_ok=True)

    def git(*args: str) -> None:
        subprocess.run(
            ["git", *args], cwd=target, check=True, capture_output=True, text=True
        )

    git("init", "-q")
    git("config", "user.email", "fresh20-compare@example.invalid")
    git("config", "user.name", "fresh20-compare")
    # fixture repos are throwaway diffs, never signed; global sign settings would
    # break commits on machines whose signing key is not available here
    git("config", "commit.gpgsign", "false")

    def contained_path(path: str) -> Path:
        segments = path.replace("\\", "/").split("/")
        if any(segment == ".git" for segment in segments):
            # A fixture path into .git (config, attributes, hooks) can
            # install a clean-filter or smudge command that runs on the
            # final `git add`; untrusted PR data must never reach it.
            raise RunError(
                f"PR {pr['repo']}#{pr['number']} file addresses Git metadata: {path}"
            )
        resolved = (target / path).resolve()
        if not str(resolved).startswith(str(target.resolve()) + os.sep):
            raise RunError(f"PR {pr['repo']}#{pr['number']} file escapes worktree: {path}")
        return resolved

    def write(path: str, content: str) -> Path:
        resolved = contained_path(path)
        if resolved.is_dir():
            # A head file may replace a path that is a directory in the
            # base snapshot (file-to-directory and directory-to-file
            # transitions are ordinary in PRs).
            shutil.rmtree(resolved)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(content, encoding="utf-8")
        return resolved

    for entry in pr.get("files", []):
        base = entry.get("base_content")
        if base is None and (entry.get("status") or "modified") != "added":
            # An existing file (modified or removed) without a base snapshot
            # cannot produce an honest diff: the CLI would review a full
            # addition instead of the change. Reconstruct the base side from
            # a whole-file patch when possible, otherwise fail the PR.
            base = _base_content_from_patch(entry.get("patch") or "")
            if base is None:
                raise RunError(
                    f"PR {pr['repo']}#{pr['number']} file {entry['path']!r} "
                    f"has no base_content or usable patch (status {entry.get('status') or 'modified'!r})"
                )
            warnings.append(f"reconstructed {entry['path']} base content from its patch")
        if base is not None:
            write(entry["path"], base)
    git("add", "-A", "-f")
    git("commit", "-q", "--allow-empty", "-m", f"base of {pr['repo']}#{pr['number']}")
    # Removals happen AFTER the base commit: deleting a file only reaches
    # the staged diff when the file exists in the base commit. Directory
    # cleanup keeps a file-to-directory transition writable.
    for entry in pr.get("files", []):
        if (entry.get("status") or "modified") == "removed":
            removed = contained_path(entry["path"])
            removed.unlink(missing_ok=True)
            parent = removed.parent
            while parent != target and parent.is_dir() and not any(parent.iterdir()):
                parent.rmdir()
                parent = parent.parent
    for entry in pr.get("files", []):
        status = entry.get("status") or "modified"
        content = entry.get("content")
        if status == "removed":
            continue
        if content is None:
            # A modified file missing its head snapshot can be reconstructed
            # from its unified patch (+ lines are the head content) when the
            # patch covers the file from the first line; splicing a partial
            # patch into unknown surrounding content would fabricate code.
            # Without a usable snapshot the review would run over an empty
            # staged diff and report a clean PR, so that is an error.
            reconstructed = _head_content_from_patch(
                entry.get("patch") or "", entry.get("base_content")
            )
            if reconstructed is not None:
                write(entry["path"], reconstructed)
                if status != "added":
                    warnings.append(
                        f"reconstructed {entry['path']} head content from its patch"
                    )
                continue
            raise RunError(
                f"PR {pr['repo']}#{pr['number']} file {entry['path']!r} "
                f"has no content or usable patch (status {status!r})"
            )
        # A supplied head snapshot must agree with the supplied patch: a
        # contradiction means the fixture mis-describes the PR and the
        # review would silently use whichever side is wrong.
        if content is not None and entry.get("base_content") is None and entry.get("patch"):
            base_side = _base_content_from_patch(
                entry["patch"], "\\ No newline at end of file" in entry["patch"]
            )
            expected_head = _head_content_from_patch(entry["patch"], base_side)
            if base_side is None or expected_head != content:
                raise RunError(
                    f"PR {pr['repo']}#{pr['number']} file {entry['path']!r} "
                    "head content is not the patch's result; the fixture "
                    "cannot describe this change honestly"
                )
        if entry.get("patch"):
            base_side = _base_content_from_patch(
                entry["patch"], "\\ No newline at end of file" in entry["patch"]
            )
            if base_side is not None and entry.get("base_content") == base_side:
                expected_head = _head_content_from_patch(
                    entry["patch"], entry.get("base_content")
                )
                if expected_head is not None and expected_head != content:
                    raise RunError(
                        f"PR {pr['repo']}#{pr['number']} file {entry['path']!r} "
                        "patch contradicts the supplied head snapshot"
                    )
        write(entry["path"], content)
    git("add", "-A", "-f")
    return warnings


def _head_content_from_patch(patch: str, base_content: str | None = None) -> str | None:
    """Rebuild head-side file content from a unified patch of a whole file.

    Returns None unless a single hunk starts at line 1 AND its body actually
    reaches the declared new-side end: a first-line hunk can still omit an
    unchanged file suffix, and splicing a partial patch into unknown
    surrounding content would fabricate code.
    """
    lines: list[str] = []
    hunk_start = None
    hunk_new_count = None
    consumed_new = 0
    saw_any = False
    no_newline_at_eof = False
    for raw in patch.splitlines():
        if raw.startswith("@@ "):
            if hunk_start is not None:
                return None  # second hunk: not a whole-file patch
            match = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", raw)
            if not match:
                return None
            hunk_start = int(match.group(1))
            hunk_new_count = int(match.group(2)) if match.group(2) is not None else 1
            if hunk_start > 1:
                return None
            continue
        if raw.startswith("\\"):
            # \ No newline at end of file: the reconstruction must not gain
            # a trailing newline the real file never had.
            no_newline_at_eof = True
            continue
        if hunk_start is None or raw[:1] in ("diff ", "index ", "--- ", "+++ "):
            continue
        saw_any = True
        if raw.startswith("+"):
            lines.append(raw[1:])
            consumed_new += 1
        elif raw.startswith("-"):
            continue
        elif raw.startswith(" ") or raw == "":
            lines.append(raw[1:] if raw else "")
            consumed_new += 1
    if hunk_start is None or not saw_any:
        return None
    # The hunk body must reach the declared new-side end; otherwise the
    # patch leaves an unknown trailing part of the file out.
    if consumed_new != hunk_new_count:
        return None
    head = "\n".join(lines)
    if head and not no_newline_at_eof:
        head += "\n"
    if base_content is not None:
        # A hunk count describes the hunk, not the file: with the base
        # snapshot available the patch is a whole-file patch only when its
        # old side reproduces that base exactly; otherwise the patch omits
        # unchanged content and reconstruction would silently delete it.
        if _base_content_from_patch(patch, no_newline_at_eof) != base_content:
            return None
    return head


def _base_content_from_patch(patch: str, no_newline_at_eof: bool = False) -> str | None:
    """Rebuild base-side file content from a unified patch of a whole file.

    Same whole-file contract as :func:`_head_content_from_patch`, reading
    the ``-`` lines and context instead.
    """
    lines: list[str] = []
    hunk_start = None
    hunk_old_count = None
    consumed_old = 0
    saw_any = False
    for raw in patch.splitlines():
        if raw.startswith("@@ "):
            if hunk_start is not None:
                return None
            match = re.match(r"@@ -(\d+)(?:,(\d+))? \+", raw)
            if not match:
                return None
            hunk_start = int(match.group(1))
            hunk_old_count = int(match.group(2)) if match.group(2) is not None else 1
            if hunk_start > 1:
                return None
            continue
        if raw.startswith("\\"):
            no_newline_at_eof = True
            continue
        if hunk_start is None or raw[:1] in ("diff ", "index ", "--- ", "+++ "):
            continue
        saw_any = True
        if raw.startswith("-"):
            lines.append(raw[1:])
            consumed_old += 1
        elif raw.startswith("+"):
            continue
        elif raw.startswith(" ") or raw == "":
            lines.append(raw[1:] if raw else "")
            consumed_old += 1
    if hunk_start is None or not saw_any:
        return None
    if consumed_old != hunk_old_count:
        return None
    base = "\n".join(lines)
    if base and not no_newline_at_eof:
        base += "\n"
    return base


def cli_review(
    repo_dir: Path, base_url: str, api_key: str | None, mode: str, wait_seconds: int
) -> dict:
    command = ["mergevet", "review", "--staged", "--json", "--base-url", base_url, "--mode", mode]
    environment = dict(os.environ)
    if api_key:
        environment["MERGEVET_API_KEY"] = api_key
    else:
        environment.pop("MERGEVET_API_KEY", None)
    completed = subprocess.run(
        command,
        cwd=repo_dir,
        env=environment,
        capture_output=True,
        text=True,
        timeout=wait_seconds,
    )
    if completed.returncode not in (0, 1):
        raise RunError(
            f"mergevet review failed (exit {completed.returncode}): "
            f"{completed.stderr.strip()[:300] or completed.stdout.strip()[:300]}"
        )
    try:
        return _review_response(
            json.loads(completed.stdout), "mergevet review", completed.stdout
        )
    except json.JSONDecodeError as exc:
        raise RunError(
            f"mergevet review printed unparsable JSON: {exc}; "
            f"stdout starts with: {completed.stdout[:200]!r}"
        ) from exc


# ---------------------------------------------------------------------------
# Mode execution


def probe_combine(probe_command: str | None, timeout: int = 60) -> tuple[bool, str]:
    """Detect the lanes 1-3 combine glue. Never assumed present."""
    if not probe_command:
        return False, (
            "combine glue (lanes 1-3) not detected: no --combine-probe configured; "
            "pass a command that exits 0 once the glue endpoint is deployed"
        )
    try:
        completed = subprocess.run(
            probe_command, shell=True, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return False, (
            f"combine glue (lanes 1-3) not detected: probe timed out after {timeout}s"
        )
    if completed.returncode == 0:
        return True, "combine probe passed"
    detail = (completed.stderr or completed.stdout).strip()[:300]
    return False, (
        f"combine glue (lanes 1-3) not detected: probe exited {completed.returncode}"
        + (f": {detail}" if detail else "")
    )


def review_pr(
    mode: str,
    pr: dict,
    driver: str,
    work_dir: Path,
    base_url: str,
    api_key: str | None,
    wait_seconds: int,
) -> dict:
    """Review one PR in one mode. Transport is chosen by --driver."""
    record = {
        "repo": pr["repo"],
        "number": pr["number"],
        "head_sha": pr["head_sha"],
        "status": "ok",
        "error": None,
        "warnings": [],
        "findings": [],
        "bank_assisted": None,
        "result": None,
    }
    try:
        if driver == "endpoint":
            payload = build_endpoint_payload(pr, wait_seconds)
            result = endpoint_submit(base_url, api_key, payload)
            pr_findings = review_findings(result)
            record["bank_assisted"] = bank_assisted(result)
        else:
            repo_dir = work_dir / "repos" / mode / f"{pr['repo'].replace('/', '__')}-{pr['number']}"
            if repo_dir.exists():
                shutil.rmtree(repo_dir)
            repo_dir.parent.mkdir(parents=True, exist_ok=True)
            warnings = materialize_pr_worktree(pr, repo_dir)
            record["warnings"].extend(warnings)
            staged = subprocess.run(
                ["git", "diff", "--cached", "--name-only"],
                cwd=repo_dir, check=True, capture_output=True, text=True,
            ).stdout.strip()
            if not staged:
                record["warnings"].append(
                    "empty staged diff after materialization; nothing to review"
                )
                record["result"] = {"status": "completed", "findings": []}
                return record
            result = cli_review(repo_dir, base_url, api_key, "review", wait_seconds)
            # Finding validation stays inside the per-PR boundary: one
            # malformed response must fail one PR, not the whole mode.
            pr_findings = review_findings(result)
            record["bank_assisted"] = bank_assisted(result)
    except (RunError, subprocess.SubprocessError, OSError) as exc:
        record["status"] = "error"
        record["error"] = str(exc)[:500]
        return record
    if result.get("status") not in (None, "completed"):
        record["status"] = "error"
        record["error"] = f"review job status {result.get('status')!r}"
        if result.get("status") == "failed":
            record["error"] = f"review job failed: {str(result.get('warnings'))[:300]}"
        return record
    record["findings"] = pr_findings
    record["result"] = result
    return record


def run_mode(
    mode: str,
    prs: list[dict],
    driver: str,
    work_dir: Path,
    base_url: str,
    api_key: str | None,
    workers: int,
    wait_seconds: int,
    combine_probe: str | None,
) -> dict:
    if mode == "combine":
        available, detail = probe_combine(combine_probe)
        if not available:
            raise ModeUnavailable(detail)
    if driver == "endpoint" and not base_url:
        raise RunError("driver endpoint needs --base-url (or MERGEVET_BASE_URL)")

    started = now_iso()
    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            records = list(
                pool.map(
                    lambda pr: review_pr(
                        mode, pr, driver, work_dir, base_url, api_key, wait_seconds
                    ),
                    prs,
                )
            )
    else:
        records = [
            review_pr(mode, pr, driver, work_dir, base_url, api_key, wait_seconds)
            for pr in prs
        ]

    assisted = [r for r in records if r["bank_assisted"] is True]
    assisted_none = [r for r in records if r["bank_assisted"] is None]
    verification = {
        "bank_assisted_prs": len(assisted),
        "bank_observable_prs": len(records) - len(assisted_none),
        # bank-off and combine both require the bank to stay out of the picture;
        # bank-on runs with the bank enabled are the comparison baseline
        "bank_leak": mode in ("bank-off", "combine") and bool(assisted),
        "notes": [],
    }
    if mode == "bank-on" and not assisted:
        verification["notes"].append(
            "no response reported bug-bank assistance; either the bank matched "
            "nothing on this set or the server was not started with "
            "VERIFORGE_BUGBANK_ENABLED=true - check before trusting this run"
        )
    if mode in ("bank-off", "combine") and assisted:
        verification["notes"].append(
            f"{len(assisted)} response(s) reported bug-bank assistance in {mode} "
            "mode: the server was not started with VERIFORGE_BUGBANK_ENABLED=false; "
            "this run is invalid for comparison"
        )
    if mode == "combine":
        verification["notes"].append(
            "combine ran against the glue verified by the probe; context provenance "
            "is whatever the response reports - the harness does not infer it"
        )

    errors = [r for r in records if r["status"] == "error"]
    status = "ran" if not errors else ("partial" if any(r["status"] == "ok" for r in records) else "failed")
    return {
        "mode": mode,
        "driver": driver,
        "base_url": base_url,
        "started_at": started,
        "finished_at": now_iso(),
        "status": status,
        "errors": [r["error"] for r in errors],
        "verification": verification,
        "prs": records,
    }


# ---------------------------------------------------------------------------
# Ledger


def build_ledger_template(
    raw_by_mode: dict[str, dict], prs_digest: str, existing: dict | None
) -> dict:
    """Merge new findings into the ledger, preserving every existing label.

    The harness never fills in a label; unlabelled entries have label null.
    Modes being rebuilt follow the fresh raw results (labels carry over for
    findings that reappear; entries whose PR vanished are dropped); entries of
    modes not present in raw_by_mode, or whose raw result is unavailable (no
    run happened), are preserved untouched.
    """
    rebuildable = {
        mode
        for mode in MODES
        if raw_by_mode.get(mode) and raw_by_mode[mode].get("status") != "unavailable"
    }
    entries: list[dict] = []
    seen: set[tuple] = set()
    current: set[tuple] = set()
    failed_prs: set[tuple] = set()
    previous = {}
    if existing:
        for entry in existing.get("entries", []):
            previous[_entry_key(entry)] = entry
    for mode in MODES:
        raw = raw_by_mode.get(mode)
        if mode not in rebuildable:
            continue
        for record in raw.get("prs", []):
            pr = {"repo": record["repo"], "number": record["number"]}
            # A failed rerun produces no findings of its own; treating it as
            # "the PR no longer reports these findings" would silently drop
            # human adjudication. Failed PRs keep their previous entries.
            if record.get("status") == "error":
                failed_prs.add((mode, pr["repo"], pr["number"]))
                continue
            for finding in record.get("findings", []):
                identity = finding_identity(mode, pr, finding)
                current.add(_entry_key(identity))
    for mode in MODES:
        raw = raw_by_mode.get(mode)
        if mode not in rebuildable:
            continue
        for record in raw.get("prs", []):
            if record.get("status") == "error":
                continue
            pr = {"repo": record["repo"], "number": record["number"]}
            for finding in record.get("findings", []):
                identity = finding_identity(mode, pr, finding)
                key = _entry_key(identity)
                if key in seen:
                    continue
                seen.add(key)
                prior = previous.get(key)
                entries.append(
                    {
                        **identity,
                        "label": prior.get("label") if prior else None,
                        "note": prior.get("note", "") if prior else "",
                        "adjudicated_by": prior.get("adjudicated_by", "") if prior else "",
                    }
                )
    for key, entry in previous.items():
        # modes being rebuilt here follow the fresh raw results (stale entries
        # from PRs that no longer produce findings are dropped, but a PR whose
        # rerun failed keeps its adjudication); entries of untouched or
        # unavailable modes are kept as-is
        if key[0] not in rebuildable and key not in seen:
            entries.append(entry)
        elif (
            key[0] in rebuildable
            and (key[0], key[1], key[2]) in failed_prs
            and key not in seen
        ):
            entries.append(entry)
    return {
        "version": LEDGER_VERSION,
        "pr_set_digest": prs_digest,
        "generated_at": now_iso(),
        "labels_vocabulary": list(LABELS),
        "entries": entries,
    }


def _entry_key(entry: dict) -> tuple:
    return (
        entry.get("mode"),
        entry.get("repo"),
        entry.get("number"),
        entry.get("file"),
        entry.get("line"),
        entry.get("title"),
    )


def load_ledger(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            ledger = json.load(handle)
    except FileNotFoundError:
        raise UsageError(
            f"no adjudication ledger at {path}; generate the template with the "
            "'ledger' subcommand, fill every label with TRUE, WEAK or FALSE by hand, then re-run"
        )
    except json.JSONDecodeError as exc:
        raise UsageError(f"ledger {path} is not valid JSON: {exc}") from exc
    except OSError as exc:
        raise UsageError(f"cannot read ledger {path}: {exc}") from exc
    for entry in ledger.get("entries", []):
        label = entry.get("label")
        if label is not None and label not in LABELS:
            raise UsageError(
                f"ledger entry {entry.get('file')}:{entry.get('line')} has label "
                f"{label!r}; allowed labels are TRUE, WEAK, FALSE"
            )
    return ledger


# ---------------------------------------------------------------------------
# Metrics


def match_ledger_label(ledger_entries: list[dict], identity: dict) -> str | None:
    for entry in ledger_entries:
        if _entry_key(entry) == _entry_key(identity):
            return entry.get("label")
    return None


def load_proof_results(spec: str | None) -> dict[str, dict]:
    """Parse --proof-results mode=PATH[,mode=PATH...] into {mode: data}."""
    proofs: dict[str, dict] = {}
    if not spec:
        return proofs
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise UsageError(f"--proof-results entry {part!r} must be MODE=PATH")
        mode, path = part.split("=", 1)
        if mode not in MODES:
            raise UsageError(f"--proof-results mode {mode!r} is not one of {', '.join(MODES)}")
        try:
            with open(path, "r", encoding="utf-8") as handle:
                proofs[mode] = json.load(handle)
        except OSError as exc:
            raise UsageError(f"cannot read proof results {path}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise UsageError(f"proof results {path} is not valid JSON: {exc}")
    return proofs


def compute_mode_metrics(
    mode: str, raw: dict, ledger_entries: list[dict], proof: dict | None
) -> dict:
    findings = []
    per_pr_counts = []
    for record in raw.get("prs", []):
        pr_findings = record.get("findings", [])
        per_pr_counts.append(len(pr_findings))
        for finding in pr_findings:
            findings.append(
                ({"repo": record["repo"], "number": record["number"]}, finding)
            )
    labels = {"TRUE": 0, "WEAK": 0, "FALSE": 0}
    unadjudicated = 0
    for pr, finding in findings:
        identity = finding_identity(mode, pr, finding)
        label = match_ledger_label(ledger_entries, identity)
        if label in labels:
            labels[label] += 1
        else:
            unadjudicated += 1

    total = len(findings)
    precision = round(labels["TRUE"] / total * 100, 1) if total else None

    metrics = {
        "status": raw.get("status"),
        "errors": raw.get("errors", []),
        "findings": total,
        "true": labels["TRUE"],
        "weak": labels["WEAK"],
        "false": labels["FALSE"],
        "unadjudicated": unadjudicated,
        "precision_pct": precision,
        "strict": None,
        "strict_true": None,
        "strict_weak": None,
        "strict_false": None,
        "trap_prs": None,
        "trap_findings": None,
        "inconclusive": None,
        "proof_source": None,
        "verification": raw.get("verification"),
    }
    if not proof:
        return metrics

    proofed = proof.get("results", [])
    finding_keys = {
        _entry_key(finding_identity(mode, pr, finding)) for pr, finding in findings
    }
    # Only proof rows that match a finding in the current raw results count:
    # stale or duplicate rows must not inflate strict/trap/inconclusive.
    seen_proof: set[tuple] = set()
    matched_items: list[dict] = []
    duplicates = 0
    for item in proofed:
        identity = {
            "mode": mode,
            "repo": item.get("repo"),
            "number": item.get("number"),
            "file": item.get("file"),
            "line": item.get("line"),
            "title": item.get("title"),
        }
        key = _entry_key(identity)
        if key not in finding_keys:
            continue
        if key in seen_proof:
            duplicates += 1
            continue
        seen_proof.add(key)
        matched_items.append(item)
    strict_true = strict_weak = strict_false = unlabelled_strict = 0
    trap_prs: set[tuple] = set()
    trap_findings = 0
    strict = 0
    for item in matched_items:
        if not bool(item.get("strict")):
            continue
        strict += 1
        identity = {
            "mode": mode,
            "repo": item.get("repo"),
            "number": item.get("number"),
            "file": item.get("file"),
            "line": item.get("line"),
            "title": item.get("title"),
        }
        label = match_ledger_label(ledger_entries, identity) or item.get("label")
        if label == "TRUE":
            strict_true += 1
        elif label == "WEAK":
            strict_weak += 1
            trap_prs.add((item.get("repo"), item.get("number")))
            trap_findings += 1
        elif label == "FALSE":
            strict_false += 1
            trap_prs.add((item.get("repo"), item.get("number")))
            trap_findings += 1
        else:
            unlabelled_strict += 1
    metrics.update(
        {
            "strict": strict,
            "strict_true": strict_true,
            "strict_weak": strict_weak,
            "strict_false": strict_false,
            "trap_prs": len(trap_prs),
            "trap_findings": trap_findings,
            "inconclusive": len(matched_items) - strict,
            "proof_rows": len(proofed),
            "proof_matched": len(matched_items),
            "proof_ignored": len(proofed) - len(matched_items),
            "proof_duplicates": duplicates,
            "proof_strict_unadjudicated": unlabelled_strict,
            "proof_source": proof.get("source"),
        }
    )
    return metrics


def build_comparison(
    raw_by_mode: dict[str, dict],
    ledger: dict,
    proofs: dict[str, dict],
    prs_digest: str,
    requested_modes: list[str],
    unavailable: dict[str, str] | None = None,
) -> dict:
    unavailable = unavailable or {}
    ledger_entries = ledger.get("entries", [])
    modes = {}
    notes = []
    for mode in requested_modes:
        raw = raw_by_mode.get(mode)
        if raw:
            modes[mode] = compute_mode_metrics(
                mode, raw, ledger_entries, proofs.get(mode)
            )
            verification = modes[mode]["verification"] or {}
            if verification.get("bank_leak"):
                notes.append(
                    f"{mode}: INVALID - the response reported bug-bank assistance; "
                    "the server was not running with the bank disabled"
                )
            for note in verification.get("notes") or []:
                if note and note not in notes:
                    notes.append(f"{mode}: {note}")
            adjudicated = (
                modes[mode]["true"] + modes[mode]["weak"] + modes[mode]["false"]
            )
            if modes[mode]["findings"] and adjudicated < modes[mode]["findings"]:
                notes.append(
                    f"{mode}: ledger covers {adjudicated}/{modes[mode]['findings']} "
                    "findings; precision uses every finding as denominator and is "
                    "provisional until the ledger is complete"
                )
            proof_supplied = any(
                modes[mode].get(key) is not None
                for key in ("proof_rows", "proof_matched", "strict_true", "trap_prs", "inconclusive")
            )
            if not proof_supplied:
                notes.append(
                    f"{mode}: no proof results supplied; strict_true/trap/inconclusive "
                    f"are unknown (pass --proof-results {mode}=PATH after a proof run)"
                )
            elif modes[mode].get("proof_matched", 0) < modes[mode]["findings"]:
                notes.append(
                    f"{mode}: proof results match {modes[mode]['proof_matched']}/"
                    f"{modes[mode]['findings']} findings; the rest are unchecked, "
                    "not inconclusive"
                )
            if modes[mode].get("proof_ignored", 0):
                notes.append(
                    f"{mode}: proof rows: {modes[mode]['proof_rows']} supplied, "
                    f"{modes[mode]['proof_matched']} matched current findings, "
                    f"{modes[mode]['proof_ignored']} ignored (no matching finding "
                    "or duplicate)"
                )
            if modes[mode].get("status") in ("partial", "failed"):
                notes.append(
                    f"{mode}: run status {modes[mode]['status']} - "
                    f"{len(modes[mode].get('errors', []))} PR error(s); metrics cover "
                    "only the PRs that completed"
                )
        elif mode in unavailable:
            modes[mode] = {"status": "unavailable", "reason": unavailable[mode]}
            notes.append(f"{mode}: not run - {unavailable[mode]}")
        else:
            modes[mode] = {"status": "not_run", "reason": "no raw results in work dir"}
            notes.append(f"{mode}: no raw results in work dir; run it first")
    return {
        "generated_at": now_iso(),
        "pr_set_digest": prs_digest,
        "pr_set_size": FRESH20_SIZE,
        "ledger_path": ledger.get("ledger_path"),
        "ledger_entries": len(ledger_entries),
        "modes": modes,
        "notes": notes,
        "caveat": (
            "Adjudication is human-provided via the ledger; the harness never labels "
            "findings. Metrics on this fixed 20-PR set are not to be tuned against."
        ),
    }


def render_markdown(comparison: dict) -> str:
    lines = [
        f"# fresh20 comparison - {comparison['generated_at']}",
        "",
        f"PR set digest `{comparison['pr_set_digest'][:12]}` "
        f"({comparison['pr_set_size']} PRs), ledger entries: "
        f"{comparison['ledger_entries']}",
        "",
    ]
    header = (
        "| mode | findings | TRUE | WEAK | FALSE | unadj. | precision | strict_true"
        " | trap_prs | inconclusive |"
    )
    lines.append(header)
    lines.append("|" + "---|" * 10)
    for mode in MODES:
        data = comparison["modes"].get(mode, {"status": "not_run"})
        if data.get("status") == "unavailable":
            reason = str(data.get("reason", "unavailable")).replace("|", "\\|")
            lines.append(f"| {mode} | not available - {reason} | | | | | | | | |")
            continue
        if data.get("status") in ("not_run", None):
            reason = str(data.get("reason", "no data")).replace("|", "\\|")
            lines.append(f"| {mode} | not run - {reason} | | | | | | | | |")
            continue
        precision = data["precision_pct"]
        precision_text = f"{precision}%" if precision is not None else "n/a"
        strict_true = data["strict_true"]
        strict_text = str(strict_true) if strict_true is not None else "n/a (proof not run)"
        trap = data["trap_prs"]
        trap_text = str(trap) if trap is not None else "n/a (proof not run)"
        inconclusive = data["inconclusive"]
        inc_text = str(inconclusive) if inconclusive is not None else "n/a (proof not run)"
        mode_cell = mode if data.get("status") == "ran" else f"{mode} ({data.get('status')})"
        lines.append(
            f"| {mode_cell} | {data['findings']} | {data['true']} | {data['weak']} | "
            f"{data['false']} | {data['unadjudicated']} | {precision_text} | "
            f"{strict_text} | {trap_text} | {inc_text} |"
        )
    if comparison["notes"]:
        lines.append("")
        lines.append("Notes")
        lines.append("")
        for note in comparison["notes"]:
            lines.append(f"- {note}")
    lines.append("")
    lines.append(f"Caveat: {comparison['caveat']}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Work dir IO


def load_raw_results(work_dir: Path, modes: list[str]) -> tuple[dict[str, dict], dict[str, str]]:
    raw_by_mode: dict[str, dict] = {}
    unavailable: dict[str, str] = {}
    for mode in modes:
        path = work_dir / "raw" / f"{mode}.json"
        if not path.exists():
            continue
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if data.get("status") == "unavailable":
            unavailable[mode] = data.get("reason", "unavailable")
        else:
            raw_by_mode[mode] = data
    return raw_by_mode, unavailable


def save_raw_mode(work_dir: Path, mode_result: dict) -> Path:
    raw_dir = work_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    path = raw_dir / f"{mode_result['mode']}.json"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(mode_result, handle, indent=1)
        handle.write("\n")
    return path


# ---------------------------------------------------------------------------
# Subcommands


def cmd_run(args: argparse.Namespace) -> int:
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    for mode in modes:
        if mode not in MODES:
            raise UsageError(f"unknown mode {mode!r}; modes are {', '.join(MODES)}")
    prs = load_pr_set(args.pr_set)
    digest = pr_set_digest(prs)
    work_dir = Path(args.work_dir)
    if not args.dry_run:
        check_pr_set_frozen(work_dir, digest)
    base_url = args.base_url or os.environ.get("MERGEVET_BASE_URL") or DEFAULT_BASE_URL
    api_key = args.api_key or os.environ.get("MERGEVET_API_KEY")
    combine_probe = args.combine_probe or os.environ.get("FRESH20_COMBINE_PROBE")

    # per-mode server URLs: the bank switch is server-side, so bank-on and
    # bank-off must not silently hit the same server configuration
    mode_urls = {mode: base_url for mode in modes}
    if args.mode_base_urls:
        for part in args.mode_base_urls.split(","):
            part = part.strip()
            if not part:
                continue
            if "=" not in part:
                raise UsageError(
                    f"--mode-base-urls entry {part!r} must be MODE=URL"
                )
            mode, url = part.split("=", 1)
            if mode not in MODES:
                raise UsageError(f"--mode-base-urls mode {mode!r} is not one of {', '.join(MODES)}")
            if mode not in modes:
                raise UsageError(f"--mode-base-urls names mode {mode!r} which is not in --modes")
            mode_urls[mode] = url.strip()
    bank_pair = [m for m in ("bank-on", "bank-off") if m in modes]
    if (
        len(bank_pair) == 2
        and normalize_base_url(mode_urls["bank-on"])
        == normalize_base_url(mode_urls["bank-off"])
        and not args.allow_shared_server
    ):
        raise UsageError(
            "bank-on and bank-off both point at "
            f"{mode_urls['bank-on']}: the bug-bank on/off switch is server-side "
            "(VERIFORGE_BUGBANK_ENABLED), so one server cannot serve both modes. "
            "Start one server per configuration and pass --mode-base-urls "
            "bank-on=URL1,bank-off=URL2, or pass --allow-shared-server explicitly "
            "to accept an invalid shared configuration."
        )
    # combine runs with the bank disabled on the same server, so it must not
    # share a server with bank-on either.
    if (
        "combine" in modes
        and "bank-on" in modes
        and normalize_base_url(mode_urls["combine"])
        == normalize_base_url(mode_urls["bank-on"])
        and not args.allow_shared_server
    ):
        raise UsageError(
            "combine and bank-on both point at "
            f"{mode_urls['bank-on']}: combine runs with the bank disabled "
            "(VERIFORGE_BUGBANK_ENABLED=false), so one server cannot serve "
            "both modes. Start one server per configuration and pass "
            "--mode-base-urls bank-on=URL1,combine=URL2, or pass "
            "--allow-shared-server explicitly to accept an invalid shared "
            "configuration."
        )

    if args.dry_run:
        log(f"DRY RUN - nothing is sent or written")
        log(f"pr-set {args.pr_set}: {len(prs)} PRs, digest {digest[:12]}")
        log(f"driver {args.driver} base-url {base_url} "
            f"api-key {'<set>' if api_key else '<anonymous>'}")
        for mode in modes:
            if mode == "combine":
                # A dry run sends and writes nothing: the probe is a real
                # side effect (an HTTP request, or any command the operator
                # configured), so it is only described here and executed on
                # a real run.
                if combine_probe:
                    log(f"combine probe (not executed during a dry run): {combine_probe}")
                else:
                    log("combine probe: NOT configured - combine would be unavailable")
            else:
                log(f"mode {mode}: expects the server at {mode_urls[mode]} started with "
                    f"VERIFORGE_BUGBANK_ENABLED={'true' if mode == 'bank-on' else 'false'}")
        for pr in prs:
            log(f"  PR {pr['repo']}#{pr['number']} ({pr['lang']}, "
                f"{len(pr.get('files', []))} files): would review via {args.driver}")
        return 0

    unavailable: dict[str, str] = {}
    raw_by_mode: dict[str, dict] = {}
    failed = False
    for mode in modes:
        log(f"[{mode}] running {len(prs)} PRs via {args.driver} at {mode_urls[mode]} ...")
        try:
            mode_result = run_mode(
                mode, prs, args.driver, work_dir, mode_urls[mode], api_key,
                args.workers, args.wait_seconds, combine_probe,
            )
        except ModeUnavailable as exc:
            log(f"[{mode}] NOT AVAILABLE: {exc.reason}")
            unavailable[mode] = exc.reason
            save_raw_mode(work_dir, {"mode": mode, "status": "unavailable", "reason": exc.reason})
            continue
        path = save_raw_mode(work_dir, mode_result)
        raw_by_mode[mode] = mode_result
        errors = len(mode_result["errors"])
        log(
            f"[{mode}] {mode_result['status']}: "
            f"{sum(len(r['findings']) for r in mode_result['prs'])} findings, "
            f"{errors} PR error(s), saved {path}"
        )
        if mode_result["verification"]["bank_leak"]:
            log(f"[{mode}] INVALID: the bug bank assisted a run that must be bank-free")
        failed = failed or mode_result["status"] != "ran" or mode_result["verification"]["bank_leak"]

    ledger_path = Path(args.ledger or (work_dir / "ledger.json"))
    existing_ledger = None
    if ledger_path.exists():
        try:
            with open(ledger_path, "r", encoding="utf-8") as handle:
                existing_ledger = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise RunError(f"cannot reuse existing ledger {ledger_path}: {exc}") from exc
        verify_ledger_digest(existing_ledger, digest)
    ledger = build_ledger_template(raw_by_mode, digest, existing_ledger)
    ledger["ledger_path"] = str(ledger_path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ledger_path, "w", encoding="utf-8") as handle:
        json.dump(ledger, handle, indent=1)
        handle.write("\n")
    unlabelled = sum(1 for e in ledger["entries"] if e["label"] is None)
    log(f"ledger {ledger_path}: {len(ledger['entries'])} entries, {unlabelled} still unlabelled")

    comparison = build_comparison(
        raw_by_mode, ledger, {}, digest, modes, unavailable
    )
    out_json = work_dir / "comparison.json"
    out_md = work_dir / "comparison.md"
    out_json.write_text(json.dumps(comparison, indent=1) + "\n", encoding="utf-8")
    out_md.write_text(render_markdown(comparison), encoding="utf-8")
    log(f"wrote {out_json} and {out_md}")
    if unavailable:
        log(
            "requested mode(s) could not run: "
            + ", ".join(f"{m} ({unavailable[m][:80]})" for m in unavailable)
        )
        return 3
    return 1 if failed else 0


def cmd_ledger(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir)
    prs = load_pr_set(args.pr_set)
    digest = pr_set_digest(prs)
    verify_pr_set_frozen(work_dir, digest)
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    raw_by_mode = {}
    for mode in modes:
        path = work_dir / "raw" / f"{mode}.json"
        if not path.exists():
            log(f"[{mode}] no raw results at {path}; skipping (run the mode first)")
            continue
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
        if raw.get("status") == "unavailable":
            log(f"[{mode}] raw result is unavailable ({raw.get('reason', 'unavailable')}); skipping")
            continue
        raw_by_mode[mode] = raw
    if not raw_by_mode:
        raise RunError(
            f"no raw results under {work_dir}/raw for modes {', '.join(modes)}; "
            "run 'fresh20-compare.py run' first"
        )
    ledger_path = Path(args.ledger or (work_dir / "ledger.json"))
    existing = None
    if ledger_path.exists():
        with open(ledger_path, "r", encoding="utf-8") as handle:
            existing = json.load(handle)
        verify_ledger_digest(existing, digest)
    ledger = build_ledger_template(raw_by_mode, digest, existing)
    ledger["ledger_path"] = str(ledger_path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ledger_path, "w", encoding="utf-8") as handle:
        json.dump(ledger, handle, indent=1)
        handle.write("\n")
    labelled = sum(1 for e in ledger["entries"] if e["label"] is not None)
    log(
        f"ledger {ledger_path}: {len(ledger['entries'])} entries "
        f"({labelled} labelled, {len(ledger['entries']) - labelled} to adjudicate)"
    )
    if args.json:
        print(json.dumps(ledger, indent=1))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir)
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    for mode in modes:
        if mode not in MODES:
            raise UsageError(f"unknown mode {mode!r}; modes are {', '.join(MODES)}")
    prs = load_pr_set(args.pr_set)
    digest = pr_set_digest(prs)
    verify_pr_set_frozen(work_dir, digest)
    raw_by_mode, unavailable = load_raw_results(work_dir, modes)
    ledger_path = Path(args.ledger or (work_dir / "ledger.json"))
    ledger = load_ledger(ledger_path)
    verify_ledger_digest(ledger, digest)
    ledger["ledger_path"] = str(ledger_path)
    proofs = load_proof_results(args.proof_results)
    comparison = build_comparison(raw_by_mode, ledger, proofs, digest, modes, unavailable)
    if args.dry_run:
        print(json.dumps(comparison, indent=1))
        return 0
    out_json = Path(args.out_json or (work_dir / "comparison.json"))
    out_md = Path(args.out_md or (work_dir / "comparison.md"))
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(comparison, indent=1) + "\n", encoding="utf-8")
    out_md.write_text(render_markdown(comparison), encoding="utf-8")
    log(f"wrote {out_json} and {out_md}")
    if args.json:
        print(json.dumps(comparison, indent=1))
    else:
        sys.stdout.write(render_markdown(comparison))
    # exit 3 when a mode is unavailable; exit 1 when a completed run is invalid
    # (bank leak) or errored - "report written" must not read as "result valid"
    invalid = any(
        (data.get("verification") or {}).get("bank_leak")
        for data in comparison["modes"].values()
        if isinstance(data, dict) and data.get("status") == "ran"
    )
    errored = any(
        data.get("status") in ("failed", "partial")
        for data in comparison["modes"].values()
        if isinstance(data, dict)
    )
    if invalid or errored:
        return 1
    ran_all = all(
        comparison["modes"].get(m, {}).get("status") not in (None, "not_run", "unavailable")
        for m in modes
    )
    if not ran_all:
        return 3
    return 0


# ---------------------------------------------------------------------------
# CLI


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--pr-set", default=DEFAULT_PR_SET,
        help=f"frozen 20-PR set to review (default {DEFAULT_PR_SET})",
    )
    common.add_argument(
        "--work-dir", default="fresh20-run",
        help="directory for raw results, ledger and comparison (default ./fresh20-run)",
    )
    common.add_argument(
        "--ledger", default=None,
        help="adjudication ledger path (default <work-dir>/ledger.json)",
    )
    parser = argparse.ArgumentParser(
        prog="fresh20-compare.py",
        description=__doc__.splitlines()[0],
        epilog=(
            "The bug-bank on/off switch and the combine glue are server-side: start "
            "the review server with VERIFORGE_BUGBANK_ENABLED=true|false (and the "
            "lanes 1-3 glue for combine), then let this harness verify from the "
            "responses what actually happened. Adjudication (TRUE/WEAK/FALSE) is "
            "always human work in the ledger; this tool never labels findings."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser(
        "run", help="run the frozen PR set in the requested modes",
        description="Run every PR of the frozen set through the review endpoint or CLI "
                    "in the requested modes and save raw results plus an empty ledger.",
        parents=[common],
    )
    run.add_argument("--modes", default=",".join(MODES),
                     help=f"comma list of {', '.join(MODES)} (default: all three)")
    run.add_argument("--driver", choices=("endpoint", "cli"), default="endpoint",
                     help="review via POST /v1/open/reviews or via the mergevet CLI "
                          "(default endpoint)")
    run.add_argument("--base-url", default=None,
                     help="review server base URL (env MERGEVET_BASE_URL, "
                          f"default {DEFAULT_BASE_URL})")
    run.add_argument("--mode-base-urls", default=None,
                     help="MODE=URL list for per-mode server URLs, e.g. "
                          "bank-on=http://127.0.0.1:8080,bank-off=http://127.0.0.1:8081 "
                          "(the bank switch is server-side, so bank-on and bank-off "
                          "need different servers)")
    run.add_argument("--allow-shared-server", action="store_true",
                     help="explicitly accept one shared server for bank-on and "
                          "bank-off even though that configuration cannot produce "
                          "a valid comparison")
    run.add_argument("--api-key", default=None,
                     help="API key (env MERGEVET_API_KEY); anonymous when unset")
    run.add_argument("--workers", type=int, default=4,
                     help="PRs reviewed concurrently (default 4, 1 = sequential)")
    run.add_argument("--wait-seconds", type=int, default=900,
                     help="max seconds to wait per review job (default 900)")
    run.add_argument("--combine-probe", default=None,
                     help="shell command that exits 0 when the lanes 1-3 combine glue "
                          "is reachable (env FRESH20_COMBINE_PROBE); without it combine "
                          "is reported unavailable, not silently skipped")
    run.add_argument("--dry-run", action="store_true",
                     help="print the planned runs and exit without sending anything")
    run.set_defaults(func=cmd_run)

    ledger_cmd = sub.add_parser(
        "ledger", help="generate or extend the adjudication ledger template",
        description="Write the ledger template for all findings in the saved raw "
                    "results. Existing labels are preserved; nothing is ever "
                    "auto-labelled. Adjudicate by hand, then run 'report'.",
        parents=[common],
    )
    ledger_cmd.add_argument("--modes", default=",".join(MODES),
                            help="modes to include (default: all present under raw/)")
    ledger_cmd.add_argument("--json", action="store_true",
                            help="print the ledger JSON to stdout as well")
    ledger_cmd.set_defaults(func=cmd_ledger)

    report = sub.add_parser(
        "report", help="compute the comparison table from raw results + ledger",
        description="Compute precision / strict_true / trap / inconclusive per mode "
                    "from raw results, the human adjudication ledger and optional "
                    "differential-proof results, and write comparison JSON + markdown.",
        parents=[common],
    )
    report.add_argument("--modes", default=",".join(MODES),
                        help="modes to include in the table (default: all three)")
    report.add_argument("--proof-results", default=None,
                        help="MODE=PATH list of differential-proof result files used for "
                             "strict_true/trap/inconclusive, e.g. "
                             "bank-on=/root/fresh20-pr-20270102/differential-proof-results.json")
    report.add_argument("--out-json", default=None,
                        help="comparison JSON path (default <work-dir>/comparison.json)")
    report.add_argument("--out-md", default=None,
                        help="comparison markdown path (default <work-dir>/comparison.md)")
    report.add_argument("--json", action="store_true",
                        help="print the comparison JSON to stdout (markdown to stderr log)")
    report.add_argument("--dry-run", action="store_true",
                        help="print the comparison JSON without writing files")
    report.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except UsageError as exc:
        log(f"error: {exc}")
        return 2
    except ModeUnavailable as exc:
        log(f"error: mode unavailable: {exc.reason}")
        return 3
    except RunError as exc:
        log(f"error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

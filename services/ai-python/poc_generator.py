"""LLM proof-of-concept generation for the production proof gate.

The generator only writes a PoC script plus a harm oracle that is locked
before any execution. It never executes code and never decides the
verdict: the platform runs the script in the offline sandbox on head,
base, and a fresh confirmation run, and only that differential decides.
"""

from __future__ import annotations

import json
import re

from secret_redaction import redact_comprehensive
from typing import Any

MAX_POC_BODY_BYTES = 1_048_576
MAX_SCRIPT_CHARS = 30_000
MAX_ORACLE_CHARS = 1_000
MAX_FILE_EXCERPT_CHARS = 24_000
MAX_CONTEXT_CHARS = 60_000

SYSTEM_PROMPT = """You write a proof-of-concept script for a claimed pull-request bug.
The PR head files are staged in the sandbox working directory at their repo paths.
The sandbox has no internet. Available: Python 3.11 with pandas/numpy/jsonschema/
pyyaml/requests/httpx/pydantic/pytest, Node 20, Go 1.23, Rust stable (rustc/cargo),
PHP 8.2. Write ONE self-contained driver script in Python 3 (preferred) or Node.js;
for Go/Rust/PHP targets the driver compiles/runs the real staged file with the real
toolchain (go run / go test, rustc, php) and checks the observed behavior.

Return ONLY a JSON object, no fences, with exactly these keys:
{"oracle": "...", "intent_documented": false, "intent_citation": "",
 "language": "python", "script": "..."}

Rules, all mandatory:
1. ORACLE FIRST: "oracle" states, before any execution, the exact harm assertion:
   the reachable input, the real entry point called, and the observed bad output
   that would prove the claim. The script must assert exactly that oracle.
2. Exercise the REAL staged code (import/require/execute the target file or the
   exact function from it, through a real caller/entry point when one is staged).
   Do not re-implement the logic and do not copy-paste a modified function.
   Start from the nearest existing test when one is provided: reuse its setup
   and call shape, changing only the input that triggers the claim.
3. Reachable inputs only: use only inputs, argument shapes, flags, callers and
   environments that exist in the staged files. Do NOT invent flags, parameters,
   APIs, callers, or unsupported runtimes. If every real caller guards the claimed
   path, or the input cannot be produced by any staged caller, print NOT_PROVEN.
4. Intent check: if staged comments/docs/ADR show the claimed behavior is a
   documented trade-off or intentional design, set intent_documented=true, cite
   file:line in intent_citation, and print NOT_PROVEN in the script.
5. Never open/read any file as text in the driver (no open(...).read(),
   read_text, readFileSync, or iteration over a file handle), not even to
   check that a function exists: validators reject such scripts. Use
   os.path.isfile for existence, and treat import/compile failure caused by
   a missing claimed API as NOT_PROVEN. Write-mode temp files are allowed.
   Never stub, mock, or monkeypatch the target module/function or anything on
   the call path under test. Stubs for unrelated external services only, and
   then the script must also print the line STUB_ASSISTED.
6. The script prints exactly one verdict line:
   'POC_RESULT:PROVEN:<observed bad output>' only if the oracle harm actually
   happens through the reachable path;
   'POC_RESULT:NOT_PROVEN:<why>' if the behavior is absent, guarded,
   unreachable, intentional, or the claimed API/behavior does not exist in
   this version of the files (this matters: the same script is rerun on the
   pre-change base files, where the bug should be absent - handle missing
   functions/changed signatures as NOT_PROVEN, never as a crash);
   'POC_RESULT:INCONCLUSIVE:<why>' only if the real code cannot be executed
   in this sandbox at all (missing dependency, compile failure unrelated to
   the claim).
   Never print PROVEN based on reading the source text; only on observed
   runtime behavior. Deterministic, no network, finish in seconds, exit 0
   after printing the verdict.
7. For refactor/rename claims, prefer a property differential: run the same
   input set through the staged entry point and assert the invariant the
   claim says is broken, instead of a single hand-picked example."""


class InvalidPocRequest(ValueError):
    """Raised when a PoC generation request violates the contract."""


class PocModelError(RuntimeError):
    def __init__(self, code: str, message: str, status: int = 503) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _require_str(value: Any, field: str, *, max_chars: int, min_chars: int = 0) -> str:
    if not isinstance(value, str) or len(value) < min_chars or len(value) > max_chars:
        raise InvalidPocRequest(f"{field} must be a string of {min_chars}..{max_chars} characters")
    return value


def validate_poc_request(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidPocRequest("request body must be a JSON object")
    allowed = {
        "title", "evidence", "file", "line", "target_excerpt",
        "context", "nearest_test", "feedback", "attempt",
    }
    extra = set(value) - allowed
    if extra:
        raise InvalidPocRequest("request contains unsupported fields")
    line = value.get("line", 0)
    if isinstance(line, bool) or not isinstance(line, int) or line < 0 or line > 10_000_000:
        raise InvalidPocRequest("line must be a non-negative integer")
    attempt = value.get("attempt", 1)
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1 or attempt > 3:
        raise InvalidPocRequest("attempt must be an integer in 1..3")
    return {
        "title": _require_str(value.get("title"), "title", max_chars=500, min_chars=1),
        "evidence": _require_str(value.get("evidence", ""), "evidence", max_chars=4_000),
        "file": _require_str(value.get("file"), "file", max_chars=512, min_chars=1),
        "line": line,
        "target_excerpt": _require_str(
            value.get("target_excerpt", ""), "target_excerpt", max_chars=MAX_FILE_EXCERPT_CHARS
        ),
        "context": _require_str(value.get("context", ""), "context", max_chars=MAX_CONTEXT_CHARS),
        "nearest_test": _require_str(
            value.get("nearest_test", ""), "nearest_test", max_chars=MAX_FILE_EXCERPT_CHARS
        ),
        "feedback": _require_str(value.get("feedback", ""), "feedback", max_chars=4_000),
        "attempt": attempt,
    }


def build_messages(req: dict[str, Any]) -> list[dict[str, str]]:
    parts = [
        f"Claim: {redact_comprehensive(req['title'])}",
        f"File: {req['file']}:{req['line']}",
        f"Evidence:\n{redact_comprehensive(req['evidence'])}",
        f"Target file excerpt:\n{redact_comprehensive(req['target_excerpt'])}",
    ]
    if req["nearest_test"]:
        parts.append(f"Nearest existing test (start from this):\n{redact_comprehensive(req['nearest_test'])}")
    if req["context"]:
        parts.append(f"Staged context (callers, guards, docs):\n{redact_comprehensive(req['context'])}")
    if req["feedback"]:
        parts.append(
            "Your previous script failed validation or execution. Repair it; "
            f"keep the same oracle unless the oracle itself was unreachable:\n{redact_comprehensive(req['feedback'])}"
        )
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": "\n\n".join(parts)},
    ]


def parse_poc_response(text: str) -> dict[str, Any]:
    cleaned = re.sub(r"^```\w*\n|```$", "", (text or "").strip(), flags=re.M).strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        raise PocModelError("invalid_poc_output", "model did not return a PoC JSON object")
    try:
        data = json.loads(cleaned[start : end + 1])
    except (json.JSONDecodeError, RecursionError) as exc:
        raise PocModelError("invalid_poc_output", "model PoC output was not valid JSON") from exc
    if not isinstance(data, dict):
        raise PocModelError("invalid_poc_output", "model PoC output must be a JSON object")
    oracle = data.get("oracle")
    script = data.get("script")
    language = data.get("language", "python")
    if not isinstance(oracle, str) or not oracle.strip() or len(oracle) > MAX_ORACLE_CHARS:
        raise PocModelError("invalid_poc_output", "model PoC oracle is missing or oversized")
    if not isinstance(script, str) or not script.strip() or len(script) > MAX_SCRIPT_CHARS:
        raise PocModelError("invalid_poc_output", "model PoC script is missing or oversized")
    if language not in ("python", "node"):
        raise PocModelError("invalid_poc_output", "model PoC language must be python or node")
    if "POC_RESULT:" not in script:
        raise PocModelError("invalid_poc_output", "model PoC script has no verdict line")
    intent = data.get("intent_documented") is True
    citation = data.get("intent_citation")
    return {
        "oracle": oracle.strip(),
        "intent_documented": intent,
        "intent_citation": citation.strip()[:300] if isinstance(citation, str) else "",
        "language": language,
        "script": script,
    }


def generate_poc(decoded: Any, adapter: Any) -> dict[str, Any]:
    req = validate_poc_request(decoded)
    if adapter is None:
        raise PocModelError("poc_model_unavailable", "PoC model is not configured")
    usage = None
    try:
        if hasattr(adapter, "complete_chat_with_usage"):
            text, usage = adapter.complete_chat_with_usage(
                build_messages(req),
                max_tokens=6_000,
                temperature=0,
                reasoning_effort="medium",
                timeout_seconds=55.0,
            )
        else:
            text = adapter.complete_chat(
                build_messages(req),
                max_tokens=6_000,
                temperature=0,
                reasoning_effort="medium",
                timeout_seconds=55.0,
            )
    except TypeError:
        # Older adapter doubles without the timeout parameter.
        text = adapter.complete_chat(
            build_messages(req), max_tokens=6_000, temperature=0, reasoning_effort="medium"
        )
    except Exception as exc:  # model transport/provider failure: fail closed
        raise PocModelError("poc_model_error", "PoC model call failed") from exc
    result = parse_poc_response(text)
    result["attempt"] = req["attempt"]
    if isinstance(usage, dict):
        result["usage"] = {
            "prompt_tokens": int(usage.get("prompt_tokens") or 0),
            "completion_tokens": int(usage.get("completion_tokens") or 0),
            "total_tokens": int(usage.get("total_tokens") or 0),
        }
    return result

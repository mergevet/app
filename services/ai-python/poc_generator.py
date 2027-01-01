"""LLM proof-of-concept generation for the production proof gate.

The generator only writes a PoC script plus a harm oracle that is locked
before any execution. It never executes code and never decides the
verdict: the platform runs the script in the offline sandbox on head,
base, and a fresh confirmation run, and only that differential decides.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Mapping
from typing import Any

from review_pipeline import ModelAdapterError, is_fallback_eligible_error
from secret_redaction import redact_comprehensive

LOGGER = logging.getLogger("veriforge.ai.poc")

# Bounded generation budget: one primary call plus at most one fallback
# call per generation attempt, each with its own timeout cap. Repair
# attempts stay capped by the platform (1 initial + <=3 repairs = 4), so total generation calls
# per finding are bounded and a slow primary cannot starve the fallback.
POC_PRIMARY_TIMEOUT_SECONDS = 45.0
POC_FALLBACK_TIMEOUT_SECONDS = 45.0
# Physically consistent generation budget: at observed completion rates
# (~67-90 tok/s) a 6,000-token cap cannot fill inside the 45s call cap,
# and medium reasoning on the fallback burns the same budget the script
# needs. 2,500 tokens at minimal reasoning fits the cap with headroom.
POC_MAX_TOKENS = 2_500
POC_REASONING_EFFORT = "minimal"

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
toolchain (go test, rustc, php) and checks the observed behavior.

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
   Package-relative imports: the target's staged repo-internal modules (its
   import closure and existing package __init__.py files at their repo paths)
   are real staged code. When the target uses relative imports
   ('from .sibling import ...'), load it as a module of the staged repo
   directory, never as a bare file and never as a stub: put the parent of the
   working directory on sys.path and call
   importlib.import_module('<workdir-basename>.<target path with dots>') (the
   staged repo directory is a namespace package; for target pkg/foo.py that is
   '<basename>.pkg.foo', for a package initializer pkg/__init__.py it is
   '<basename>.pkg' with no trailing .__init__, and for a repo-root foo.py it
   is '<basename>.foo').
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
   os.path.isfile for existence. A staged import/compile failure
   (SyntaxError, import_failed, missing staged module) means the real
   code never ran: print INCONCLUSIVE:import_failed:<why>, never
   NOT_PROVEN. Only a missing claimed API on an otherwise importable
   module is NOT_PROVEN. Write-mode temp files are allowed.
   Never stub, mock, or monkeypatch the target module/function or anything on
   the call path under test. Stubs for unrelated external services only, and
   then the script must also print the line STUB_ASSISTED.
   Never fabricate a repo-internal module with types.ModuleType, sys.modules[...]
   or a fake class/namespace: that is a stub and is downgraded to inconclusive.
   When a repo-internal dependency is genuinely absent from the staged files,
   print INCONCLUSIVE:import_failed:missing_module:<module_name> naming it.
6. The script prints exactly one verdict line:
   'POC_RESULT:PROVEN:<observed bad output>' only if the oracle harm actually
   happens through the reachable path;
   'POC_RESULT:NOT_PROVEN:<why>' if the behavior is absent, guarded,
   unreachable, intentional, or the claimed API/behavior does not exist in
   this version of the files (this matters: the same script is rerun on the
   pre-change base files, where the bug should be absent - handle missing
   functions/changed signatures as NOT_PROVEN, never as a crash);
   'POC_RESULT:INCONCLUSIVE:<why>' only if the real code cannot be executed
   in this sandbox at all (missing dependency, staged SyntaxError or
   import_failed, compile failure unrelated to the claim). Import and
   compile failures are always INCONCLUSIVE, never NOT_PROVEN.
   Never print PROVEN based on reading the source text; only on observed
   runtime behavior. Deterministic, no network, finish in seconds, exit 0
   after printing the verdict.
7. For refactor/rename claims, prefer a property differential: run the same
   input set through the staged entry point and assert the invariant the
   claim says is broken, instead of a single hand-picked example.
8. Go targets: NEVER write a non-test .go driver file and never add a second
   func main: a driver .go file in the target directory clashes with the
   target package (duplicate main / mixed packages), especially when the
   target is package main. Instead the Python driver writes ONE test file
   named veriforge_poc_driver_test.go INTO the target file's directory,
   with the exact same package clause as the target file (package main
   included), containing func TestVeriforgePocDriver(t *testing.T) that
   calls the real function/entry point, prints the POC_RESULT verdict line
   with fmt.Println, and returns without t.Fatal before printing. Run it
   with: go test -v -run ^TestVeriforgePocDriver$ ./<target-dir>
   (use GO111MODULE=off and the target directory as working directory when
   no go.mod is staged). Prefix every helper identifier in the test file
   with veriforgePoc so nothing collides with staged declarations. Do not
   copy, rename, stub, or modify the target file. If compilation fails
   only because the claimed symbol does not exist in this version, print
   NOT_PROVEN; other compile failures are INCONCLUSIVE."""

MAX_TRIGGER_CHARS = 16_000
MAX_TRIGGER_IMPORTS = 16

GO_DRIVER_TEMPLATE_PROMPT = """You write a proof-of-concept bug trigger for a claimed pull-request bug in a Go file.
The PR head files are staged in the sandbox working directory at their repo paths.
A fixed Go driver template (veriforge_poc_driver_test.go) is assembled by the
platform; it always emits a valid package main / go test driver: the package
clause is copied from the staged target, the helper vfPocVerdict is supplied,
and compile errors are classified by the template. You fill ONLY the bug
trigger statements; return no script, no package clause, no imports block and
no func declaration.

Return ONLY a JSON object, no fences, with exactly these keys:
{"oracle": "...", "intent_documented": false, "intent_citation": "",
 "trigger": "...", "imports": ["..."]}

Rules, all mandatory:
1. ORACLE FIRST: "oracle" states, before any execution, the exact harm assertion:
   the reachable input, the real entry point called, and the observed bad output
   that would prove the claim. The trigger must assert exactly that oracle.
2. "trigger" is Go statements only, placed verbatim inside the fixed
   func TestVeriforgePocDriver(t *testing.T) { ... } in
   veriforge_poc_driver_test.go in the target file's directory. Call the real
   staged function/entry point with the triggering input. Do not write
   'package', 'import', 'func', 'type' or 'var' declarations at top level, and
   NEVER write a non-test .go driver: the fixed template owns the package
   clause (package main included), file name and go test invocation.
3. Verdict: call the supplied helper vfPocVerdict("PROVEN", detail) only if the
   oracle harm actually happens through the reachable path; call
   vfPocVerdict("NOT_PROVEN", detail) if the behavior is absent, guarded,
   unreachable, intentional, or the claimed API/behavior does not exist in this
   version of the files. Never print a raw POC_RESULT line yourself and never
   call t.Fatal/t.FailNow/os.Exit before the verdict. If the trigger returns
   without calling vfPocVerdict the result is INCONCLUSIVE.
4. Reachable inputs only: use only inputs, argument shapes, callers and
   environments that exist in the staged files. Do NOT invent flags, parameters
   or APIs. If every real caller guards the claimed path, or the input cannot
   be produced by any staged caller, call vfPocVerdict("NOT_PROVEN", ...).
5. Intent check: if staged comments/docs/ADR show the claimed behavior is a
   documented trade-off or intentional design, set intent_documented=true, cite
   file:line in intent_citation, and call vfPocVerdict("NOT_PROVEN", ...).
6. The trigger must not open or read files (os.Open/os.ReadFile and similar are
   rejected by the validator); construct inputs in memory. Write-mode temp
   files are allowed. Never stub, mock, or monkeypatch the target function or
   anything on the call path under test; never copy, rename or modify the
   target file.
7. A staged import/compile failure (missing module, missing staged package)
   makes the template report INCONCLUSIVE:import_failed, never NOT_PROVEN; a
   missing claimed API on an otherwise importable package is reported by the
   template as NOT_PROVEN:compile_missing_api. Do not try to work around a
   missing import: name it in "imports" only if it is a real staged or standard
   library import path the trigger itself needs.
8. "imports" lists extra Go import paths the trigger uses beyond fmt and
   testing (standard library or real module paths); use [] when none. Never
   invent a module path that is not in the staged files or the standard
   library. Deterministic trigger, no network, finish in seconds."""

RUST_DRIVER_TEMPLATE_PROMPT = """You write a proof-of-concept bug trigger for a claimed pull-request bug in a Rust file.
The PR head files are staged in the sandbox working directory at their repo paths.
A fixed Rust harness template (veriforge_poc_driver.rs) is assembled by the
platform: it fixes the driver file name, the include/module wiring to the
target, the rustc invocation and the compile-error classification. You fill
ONLY the bug trigger statements; return no script, no fn main, no imports.

Return ONLY a JSON object, no fences, with exactly these keys:
{"oracle": "...", "intent_documented": false, "intent_citation": "",
 "trigger": "..."}

Rules, all mandatory:
1. ORACLE FIRST: "oracle" states, before any execution, the exact harm assertion:
   the reachable input, the real entry point called, and the observed bad output
   that would prove the claim. The trigger must assert exactly that oracle.
2. "trigger" is Rust statements only, placed verbatim inside the fixed
   fn main() { ... } of the harness. Call the real staged function/entry point
   with the triggering input by its bare name (not crate:: or self:: paths).
   Do not declare top-level items (fn, struct, enum, trait, mod, use at file
   scope, include!); closures and local let bindings inside the trigger are
   fine. Never copy, rename, stub or modify the target file.
3. Verdict: call the supplied helper vf_poc_verdict("PROVEN", detail) only if
   the oracle harm actually happens through the reachable path; call
   vf_poc_verdict("NOT_PROVEN", detail) if the behavior is absent, guarded,
   unreachable, intentional, or the claimed API/behavior does not exist in this
   version of the files. Never print a raw POC_RESULT line yourself and never
   call std::process::exit before the verdict. If the trigger returns without
   calling vf_poc_verdict the result is INCONCLUSIVE.
4. Reachable inputs only: use only inputs, argument shapes, callers and
   environments that exist in the staged files. Do NOT invent parameters or
   APIs. If every real caller guards the claimed path, or the input cannot be
   produced by any staged caller, call vf_poc_verdict("NOT_PROVEN", ...).
5. Intent check: if staged comments/docs/ADR show the claimed behavior is a
   documented trade-off or intentional design, set intent_documented=true, cite
   file:line in intent_citation, and call vf_poc_verdict("NOT_PROVEN", ...).
6. The trigger must not open or read files as text (std::fs::read_to_string and
   similar); construct inputs in memory. Never stub, mock, or monkeypatch the
   target function or anything on the call path under test.
7. A staged import/compile failure (missing crate or module) makes the template
   report INCONCLUSIVE:import_failed, never NOT_PROVEN; a missing claimed API
   on an otherwise importable crate is reported by the template as
   NOT_PROVEN:compile_missing_api. Do not try to work around a missing import.
   Deterministic trigger, no network, finish in seconds."""


def poc_template_language(req: Mapping[str, Any] | None) -> str:
    if not req:
        return ""
    value = req.get("driver_template", "")
    if value in ("go", "rust"):
        return value
    ext = os.path.splitext(str(req.get("file", "")))[1].lower()
    if ext == ".go":
        return "go"
    if ext == ".rs":
        return "rust"
    return ""


class InvalidPocRequest(ValueError):
    """Raised when a PoC generation request violates the contract."""


class PocModelError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        status: int = 503,
        parse_class: str = "",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        # Whitelisted parse-failure class (invalid_json, script_no_verdict,
        # ...) so logs and proof reasons can name the failure without
        # copying model output anywhere.
        self.parse_class = parse_class


def _require_str(value: Any, field: str, *, max_chars: int, min_chars: int = 0) -> str:
    if not isinstance(value, str) or len(value) < min_chars or len(value) > max_chars:
        raise InvalidPocRequest(f"{field} must be a string of {min_chars}..{max_chars} characters")
    return value


def validate_poc_request(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidPocRequest("request body must be a JSON object")
    allowed = {
        "title", "evidence", "file", "line", "target_excerpt",
        "context", "nearest_test", "feedback", "attempt", "driver_template",
    }
    extra = set(value) - allowed
    if extra:
        raise InvalidPocRequest("request contains unsupported fields")
    driver_template = _require_str(value.get("driver_template", ""), "driver_template", max_chars=8)
    if driver_template not in ("", "go", "rust"):
        raise InvalidPocRequest("driver_template must be go, rust or empty")
    line = value.get("line", 0)
    if isinstance(line, bool) or not isinstance(line, int) or line < 0 or line > 10_000_000:
        raise InvalidPocRequest("line must be a non-negative integer")
    attempt = value.get("attempt", 1)
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1 or attempt > 4:
        raise InvalidPocRequest("attempt must be an integer in 1..4")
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
        "driver_template": driver_template,
    }


def build_messages(req: dict[str, Any]) -> list[dict[str, str]]:
    template_lang = poc_template_language(req)
    if template_lang == "go":
        system_prompt = GO_DRIVER_TEMPLATE_PROMPT
    elif template_lang == "rust":
        system_prompt = RUST_DRIVER_TEMPLATE_PROMPT
    else:
        system_prompt = SYSTEM_PROMPT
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
        if template_lang:
            parts.append(
                "Your previous driver trigger failed validation or execution. Repair it; "
                f"keep the same oracle verbatim and keep intent_documented unchanged:\n{redact_comprehensive(req['feedback'])}"
            )
        else:
            parts.append(
                "Your previous script failed validation or execution. Repair it; "
                f"keep the same oracle verbatim and keep intent_documented unchanged:\n{redact_comprehensive(req['feedback'])}"
            )
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": "\n\n".join(parts)},
    ]


def parse_poc_response(text: str, req: Mapping[str, Any] | None = None) -> dict[str, Any]:
    cleaned = re.sub(r"^```\w*\n|```$", "", (text or "").strip(), flags=re.M).strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        raise PocModelError("invalid_poc_output", "model did not return a PoC JSON object (parse_class=no_json_object)", parse_class="no_json_object")
    try:
        data = json.loads(cleaned[start : end + 1])
    except (json.JSONDecodeError, RecursionError) as exc:
        raise PocModelError("invalid_poc_output", "model PoC output was not valid JSON (parse_class=invalid_json)", parse_class="invalid_json") from exc
    if not isinstance(data, dict):
        raise PocModelError("invalid_poc_output", "model PoC output must be a JSON object (parse_class=not_object)", parse_class="not_object")
    oracle = data.get("oracle")
    template_lang = poc_template_language(req)
    intent = data.get("intent_documented") is True
    citation = data.get("intent_citation")
    if not isinstance(oracle, str) or not oracle.strip() or len(oracle) > MAX_ORACLE_CHARS:
        raise PocModelError("invalid_poc_output", "model PoC oracle is missing or oversized (parse_class=oracle_missing_or_oversized)", parse_class="oracle_missing_or_oversized")
    if template_lang:
        trigger = data.get("trigger")
        if not isinstance(trigger, str) or not trigger.strip() or len(trigger) > MAX_TRIGGER_CHARS:
            raise PocModelError("invalid_poc_output", "model driver trigger is missing or oversized (parse_class=trigger_missing_or_oversized)", parse_class="trigger_missing_or_oversized")
        imports: list[str] = []
        if template_lang == "go":
            raw_imports = data.get("imports", [])
            if raw_imports is None:
                raw_imports = []
            if not isinstance(raw_imports, list) or len(raw_imports) > MAX_TRIGGER_IMPORTS:
                raise PocModelError("invalid_poc_output", "model driver imports are invalid (parse_class=imports_invalid)", parse_class="imports_invalid")
            for item in raw_imports:
                if not isinstance(item, str) or len(item) > 200:
                    raise PocModelError("invalid_poc_output", "model driver imports are invalid (parse_class=imports_invalid)", parse_class="imports_invalid")
                if item.strip():
                    imports.append(item.strip())
        return {
            "oracle": oracle.strip(),
            "intent_documented": intent,
            "intent_citation": citation.strip()[:300] if isinstance(citation, str) else "",
            "language": "python",
            "script": "",
            "trigger": trigger.strip(),
            "imports": imports,
        }
    script = data.get("script")
    language = data.get("language", "python")
    if not isinstance(script, str) or not script.strip() or len(script) > MAX_SCRIPT_CHARS:
        raise PocModelError("invalid_poc_output", "model PoC script is missing or oversized (parse_class=script_missing_or_oversized)", parse_class="script_missing_or_oversized")
    if language not in ("python", "node"):
        raise PocModelError("invalid_poc_output", "model PoC language must be python or node (parse_class=language_invalid)", parse_class="language_invalid")
    if "POC_RESULT:" not in script:
        raise PocModelError("invalid_poc_output", "model PoC script has no verdict line (parse_class=script_no_verdict)", parse_class="script_no_verdict")
    return {
        "oracle": oracle.strip(),
        "intent_documented": intent,
        "intent_citation": citation.strip()[:300] if isinstance(citation, str) else "",
        "language": language,
        "script": script,
    }


def poc_fallback_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """PoC generation fallback is on unless explicitly disabled.

    The fallback model itself comes from the existing reviewer fallback
    configuration (build_fallback_adapter_from_env); this flag only lets
    an operator turn the PoC-generation use of it off.
    """
    env = os.environ if environ is None else environ
    raw = env.get("MERGEVET_LLM_POC_FALLBACK", env.get("VERIFORGE_LLM_POC_FALLBACK", ""))
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _describe_adapter_error(exc: BaseException) -> str:
    if isinstance(exc, ModelAdapterError):
        if exc.http_status is not None:
            return f"http_{exc.http_status}"
        return exc.code
    return type(exc).__name__


def _call_adapter(adapter: Any, messages: list[dict[str, str]], timeout_seconds: float):
    try:
        if hasattr(adapter, "complete_chat_with_usage"):
            return adapter.complete_chat_with_usage(
                messages,
                max_tokens=POC_MAX_TOKENS,
                temperature=0,
                reasoning_effort=POC_REASONING_EFFORT,
                timeout_seconds=timeout_seconds,
            )
        return (
            adapter.complete_chat(
                messages,
                max_tokens=POC_MAX_TOKENS,
                temperature=0,
                reasoning_effort=POC_REASONING_EFFORT,
                timeout_seconds=timeout_seconds,
            ),
            None,
        )
    except TypeError:
        # Older adapter doubles without the timeout parameter.
        return (
            adapter.complete_chat(
                messages, max_tokens=POC_MAX_TOKENS, temperature=0, reasoning_effort=POC_REASONING_EFFORT
            ),
            None,
        )


def generate_poc(
    decoded: Any,
    adapter: Any,
    fallback_adapter: Any = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    req = validate_poc_request(decoded)
    if adapter is None:
        raise PocModelError("poc_model_unavailable", "PoC model is not configured")
    messages = build_messages(req)
    generator = "primary"
    fallback_reason = ""
    active = adapter
    try:
        text, usage = _call_adapter(adapter, messages, POC_PRIMARY_TIMEOUT_SECONDS)
    except ModelAdapterError as exc:
        # Provider timeout/400/429/5xx: one bounded retry of the identical
        # generation prompt on the configured fallback model. Auth/config
        # errors never fall back: a second model cannot fix those and
        # silently switching would hide a misconfiguration.
        if (
            fallback_adapter is None
            or fallback_adapter is adapter
            or not poc_fallback_enabled(environ)
            or not is_fallback_eligible_error(exc)
        ):
            raise PocModelError(
                "poc_model_error",
                f"PoC model call failed ({_describe_adapter_error(exc)})",
            ) from exc
        LOGGER.info(
            "poc generation primary model failed (%s); trying fallback model",
            _describe_adapter_error(exc),
        )
        try:
            text, usage = _call_adapter(
                fallback_adapter, messages, POC_FALLBACK_TIMEOUT_SECONDS
            )
        except Exception as fallback_exc:
            raise PocModelError(
                "poc_model_error",
                "PoC model call failed "
                f"(primary {_describe_adapter_error(exc)}; "
                f"fallback {_describe_adapter_error(fallback_exc)})",
            ) from fallback_exc
        generator = "fallback"
        fallback_reason = f"primary_{_describe_adapter_error(exc)}"
        active = fallback_adapter
    except Exception as exc:  # model transport/provider failure: fail closed
        raise PocModelError("poc_model_error", "PoC model call failed") from exc
    try:
        result = parse_poc_response(text, req)
    except PocModelError as parse_exc:
        # Parse-invalid output is a generation failure like a provider
        # error: log the class (never the output) and spend the one
        # bounded fallback call on it when the primary produced it.
        LOGGER.info(
            "poc generation parse invalid class=%s generator=%s",
            parse_exc.parse_class or "unknown",
            generator,
        )
        if (
            generator != "primary"
            or fallback_adapter is None
            or fallback_adapter is adapter
            or not poc_fallback_enabled(environ)
        ):
            raise
        try:
            text, usage = _call_adapter(
                fallback_adapter, messages, POC_FALLBACK_TIMEOUT_SECONDS
            )
        except Exception as fallback_exc:
            raise PocModelError(
                "poc_model_error",
                "PoC model call failed "
                f"(primary parse_{parse_exc.parse_class or 'unknown'}; "
                f"fallback {_describe_adapter_error(fallback_exc)})",
                parse_class=parse_exc.parse_class,
            ) from fallback_exc
        generator = "fallback"
        fallback_reason = f"primary_parse_{parse_exc.parse_class or 'unknown'}"
        active = fallback_adapter
        try:
            result = parse_poc_response(text, req)
        except PocModelError as fallback_parse_exc:
            LOGGER.info(
                "poc generation parse invalid class=%s generator=fallback",
                fallback_parse_exc.parse_class or "unknown",
            )
            raise PocModelError(
                "invalid_poc_output",
                "model PoC output invalid "
                f"(primary parse_{parse_exc.parse_class or 'unknown'}; "
                f"fallback parse_{fallback_parse_exc.parse_class or 'unknown'}; "
                f"parse_class={fallback_parse_exc.parse_class or 'unknown'})",
                parse_class=fallback_parse_exc.parse_class,
            ) from fallback_parse_exc
    result["attempt"] = req["attempt"]
    result["generator"] = generator
    # Internal metadata for the platform/logs; the platform records only
    # the generator role in proof reasons, never the model name publicly.
    result["model"] = str(getattr(active, "model_name", "") or "")
    if fallback_reason:
        result["fallback_reason"] = fallback_reason
    if isinstance(usage, dict):
        result["usage"] = {
            "prompt_tokens": int(usage.get("prompt_tokens") or 0),
            "completion_tokens": int(usage.get("completion_tokens") or 0),
            "total_tokens": int(usage.get("total_tokens") or 0),
        }
    return result

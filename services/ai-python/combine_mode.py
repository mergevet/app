"""Combine-mode wiring for the review pipeline.

Combine mode chains the three independent review improvements behind one
deterministic, fail-soft entry point:

* ``build_repo_context`` builds a token-budgeted repository-context pack
  from the job's diff; its context snippets become the job's
  ``context_files`` so the reviewer model sees the surrounding code.
* ``run_static_analysis`` runs locally installed linters/SAST tools over
  the changed files only and contributes hint findings.
* ``build_finding_prompt`` renders the hard prompt (quote the diff,
  cause-effect, reproduction, bank hints are hint-only) and
  ``verify_findings`` rejects model findings that quote no diff line,
  hedge, duplicate, point outside the diff, or lack a reproduction.

Everything is opt-in through MERGEVET_AI_COMBINE (default off, matching
the pipeline's other opt-in layers) and every stage fails soft: an error
in one stage degrades to the previous behaviour with a logged warning,
never a failed review. The repo-context stage needs a local checkout of
the reviewed revision at MERGEVET_AI_REPO_ROOT; without one it is skipped
honestly and reported in the result's combine metadata.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping, MutableMapping
from typing import Any

LOGGER = logging.getLogger("veriforge.ai.combine")

ENABLE_ENV = "MERGEVET_AI_COMBINE"
REPO_ROOT_ENV = "MERGEVET_AI_REPO_ROOT"
STATIC_ANALYSIS_ENV = "MERGEVET_AI_COMBINE_STATIC_ANALYSIS"
REPO_CONTEXT_ENV = "MERGEVET_AI_COMBINE_REPO_CONTEXT"
# Bounds for the combine stages: a hostile job must not make any stage
# unbounded in time or output.
MAX_CONTEXT_SNIPPETS = 40
MAX_STATIC_FINDINGS = 40
MAX_CONTEXT_CHARS_TOTAL = 400_000


def combine_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """True when combine mode is switched on (default off)."""
    env = os.environ if environ is None else environ
    raw = str(env.get(ENABLE_ENV, "")).strip().lower()
    return raw in ("1", "true", "yes", "on")


def _flag(env: Mapping[str, str], name: str, default: bool = True) -> bool:
    raw = str(env.get(name, "")).strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off")


def combine_probe(
    job: Mapping[str, Any], environ: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Public readiness probe for the combine stages of one job.

    Returns what each stage WOULD do without running any model call:
    ``{"enabled": bool, "repo_context": "ready"|"no_root"|"skipped",
    "static_analysis": <tool report or None>, "repo_context_snippets": n}``.
    Never raises.
    """
    env = os.environ if environ is None else environ
    report: dict[str, Any] = {
        "enabled": combine_enabled(env),
        "repo_context": "skipped",
        "repo_context_snippets": 0,
        "static_analysis": None,
    }
    if not report["enabled"]:
        return report
    if _flag(env, REPO_CONTEXT_ENV):
        root = str(env.get(REPO_ROOT_ENV, "") or "").strip()
        if root:
            try:
                from repo_context import RepoContextConfig, build_repo_context

                pack = build_repo_context(
                    str(job.get("diff_context") or ""),
                    root,
                    config=RepoContextConfig(),
                )
                # Same selection as build_context_files: code snippets plus
                # context snippets.
                snippets = list(pack.code_snippets) + list(pack.context_snippets)
                report["repo_context"] = "ready"
                report["repo_context_snippets"] = len(snippets)
            except Exception as exc:  # noqa: BLE001 - probe fails open
                report["repo_context"] = f"error: {type(exc).__name__}"
        else:
            report["repo_context"] = "no_root"
    if _flag(env, STATIC_ANALYSIS_ENV):
        try:
            from static_analysis import run_static_analysis

            report["static_analysis"] = run_static_analysis(dict(job))
        except Exception as exc:  # noqa: BLE001 - probe fails open
            report["static_analysis"] = {"error": type(exc).__name__}
    return report


def build_context_files(
    job: Mapping[str, Any], environ: Mapping[str, str] | None = None
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Repo-context snippets for *job* as validated ``context_files``.

    Returns ``(context_files, meta)``; ``context_files`` is empty when the
    stage is off, no checkout is configured, or the build fails (fail-soft,
    logged). ``meta`` records what happened for the response's combine
    metadata.
    """
    env = os.environ if environ is None else environ
    meta: dict[str, Any] = {"repo_context": "skipped", "snippets": 0, "chars": 0}
    if not _flag(env, REPO_CONTEXT_ENV):
        return [], meta
    root = str(env.get(REPO_ROOT_ENV, "") or "").strip()
    if not root:
        meta["repo_context"] = "no_root"
        return [], meta
    try:
        from repo_context import RepoContextConfig, build_repo_context

        pack = build_repo_context(
            str(job.get("diff_context") or ""),
            root,
            config=RepoContextConfig(),
        )
    except Exception as exc:  # noqa: BLE001 - fail-soft by contract
        LOGGER.warning("combine repo-context build failed; continuing without it: %s", type(exc).__name__)
        meta["repo_context"] = "error"
        return [], meta
    context: list[dict[str, str]] = []
    total_chars = 0
    # Code snippets (surrounding changed regions) carry the enclosing
    # function bodies; context snippets carry callers, definitions and
    # callees. Both are reviewer context, neither is a finding source.
    snippets = list(pack.code_snippets) + list(pack.context_snippets)
    for snippet in snippets[:MAX_CONTEXT_SNIPPETS]:
        content = str(snippet.content or "")
        if not content.strip():
            continue
        if total_chars + len(content) > MAX_CONTEXT_CHARS_TOTAL:
            break
        context.append({"path": str(snippet.path), "content": content})
        total_chars += len(content)
    meta["repo_context"] = "ready"
    meta["snippets"] = len(context)
    meta["chars"] = total_chars
    if pack.warnings:
        # Keep the pack's own warnings visible without flooding the response.
        meta["warnings"] = list(pack.warnings)[:8]
    return context, meta


def build_static_findings(
    job: Mapping[str, Any], environ: Mapping[str, str] | None = None
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Static-analysis hint findings for *job* (hint source, never proof).

    The findings are marked ``validated: False`` and carry the tool name,
    so the pipeline treats them like every other hint source: they never
    promote a finding on their own and the bank gate scopes them to the
    changed lines like any postfinder output.
    """
    env = os.environ if environ is None else environ
    meta: dict[str, Any] = {"static_analysis": "skipped", "findings": 0}
    if not _flag(env, STATIC_ANALYSIS_ENV):
        return [], meta
    try:
        from static_analysis import run_static_analysis

        report = run_static_analysis(dict(job))
    except Exception as exc:  # noqa: BLE001 - fail-soft by contract
        LOGGER.warning("combine static analysis failed; continuing without it: %s", type(exc).__name__)
        meta["static_analysis"] = "error"
        return [], meta
    findings = [dict(f) for f in (report.get("findings") or [])][:MAX_STATIC_FINDINGS]
    for finding in findings:
        finding.setdefault("validated", False)
        finding.setdefault("severity", "medium")
        finding.setdefault("title", finding.get("code") or "static analysis")
        finding.setdefault("evidence", "")
        finding.setdefault("file", "")
        finding["line"] = finding.get("line") or 0
    meta["static_analysis"] = "ran"
    meta["findings"] = len(findings)
    if report.get("failed"):
        meta["failed_tools"] = list(report.get("failed"))[:8]
    return findings, meta


def merge_static_findings(
    findings: list[dict[str, Any]],
    static_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Append static-analysis hints to the model findings, deduped.

    A static hint already covered by a model finding (same file and line
    proximity, or same file and title) is dropped; the model finding wins
    because it carries the model's cause-effect chain.
    """
    merged = list(findings)
    if not static_findings:
        return merged
    model_index: dict[str, list[tuple[int, str]]] = {}
    for finding in merged:
        path = str(finding.get("file") or "")
        try:
            line = int(finding.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        title = str(finding.get("title") or "").strip().lower()
        model_index.setdefault(path, []).append((line, title))
    for hint in static_findings:
        path = str(hint.get("file") or "")
        try:
            line = int(hint.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        title = str(hint.get("title") or "").strip().lower()
        covered = False
        for model_line, model_title in model_index.get(path, ()):
            if (line and model_line and abs(line - model_line) <= 3) or (
                title and model_title and (title in model_title or model_title in title)
            ):
                covered = True
                break
        if not covered:
            merged.append(hint)
    return merged


def verify_combined_findings(
    findings: list[dict[str, Any]], job: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run the hard-prompt verifier over the merged findings.

    The verifier is diff-based: findings that quote no diff line, hedge,
    duplicate, point outside the diff, or lack a reproduction are rejected
    with their reasons. Fail-soft: on any verifier error the input
    findings pass through unchanged (combine never loses findings it
    cannot verify).
    """
    meta: dict[str, Any] = {"verification": "skipped", "kept": 0, "rejected": 0}
    try:
        from finding_verification import verification_report

        report = verification_report(list(findings), job)
    except Exception as exc:  # noqa: BLE001 - fail-soft by contract
        LOGGER.warning("combine verification failed; keeping unverified findings: %s", type(exc).__name__)
        meta["verification"] = "error"
        meta["kept"] = len(findings)
        return list(findings), meta
    kept = [dict(f) for f in report.get("kept", [])]
    rejected = report.get("rejected", [])
    meta["verification"] = "ran"
    meta["kept"] = len(kept)
    meta["rejected"] = len(rejected)
    if rejected:
        meta["reject_reasons"] = sorted(
            {reason for entry in rejected for reason in (entry.get("reasons") or [])}
        )[:8]
    return kept, meta


def prepare_job(
    job: Mapping[str, Any], environ: Mapping[str, str] | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Prepare a job for combine mode before the model call.

    Returns ``(prepared_job, meta)``. The prepared job carries the
    repo-context snippets as ``context_files`` (only when the job has none
    of its own, matching attach_caller_context semantics) and the hard
    review prompt in ``combine_prompt`` for the adapter to use. The input
    job is never mutated.
    """
    env = os.environ if environ is None else environ
    meta: dict[str, Any] = {"combine": "off"}
    if not combine_enabled(env):
        return dict(job), meta
    meta["combine"] = "on"
    prepared = dict(job)
    context, context_meta = build_context_files(job, env)
    meta.update(context_meta)
    if context and not prepared.get("context_files"):
        # Attach_caller_context semantics: caller-supplied context wins.
        prepared["context_files"] = context
    elif context:
        meta["repo_context"] = "caller_context_present"
    try:
        from finding_verification import build_finding_prompt

        prepared["combine_prompt"] = build_finding_prompt(job)
        meta["hard_prompt"] = "built"
    except Exception as exc:  # noqa: BLE001 - fail-soft by contract
        LOGGER.warning("combine prompt build failed; using the standard prompt: %s", type(exc).__name__)
        meta["hard_prompt"] = "error"
    return prepared, meta


def finalize_result(
    job: Mapping[str, Any],
    findings: list[dict[str, Any]],
    meta: MutableMapping[str, Any],
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Post-generation stage of combine mode on the raw model findings.

    Merges static-analysis hints, runs the verifier, and returns the final
    finding list (strongest-first, capped by the verifier). ``meta`` is
    updated in place with the combine metadata for the response.
    """
    env = os.environ if environ is None else environ
    if not combine_enabled(env):
        return findings
    static_findings, static_meta = build_static_findings(job, env)
    meta.update(static_meta)
    merged = merge_static_findings(findings, static_findings)
    final, verify_meta = verify_combined_findings(merged, job)
    meta.update(verify_meta)
    return final

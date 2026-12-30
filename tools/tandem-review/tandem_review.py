#!/usr/bin/env python3
"""Tandem MergeVet + CodeRabbit learning loop.

Runs both reviewers on the same diff, diffs their findings, classifies
both-found / MergeVet-only / CodeRabbit-only (MergeVet miss), records a
root-cause hypothesis for every miss, and queues bank / hard-negative
candidates for adjudication. Candidates are NEVER auto-promoted: they enter
the existing adjudication + provenance gates like any other candidate, and
held-out data is never read or injected.
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ALIASES = {
    "critical": "critical", "major": "high", "high": "high",
    "minor": "medium", "medium": "medium", "trivial": "low",
    "low": "low", "nitpick": "info", "info": "info",
}
STOPWORDS = {
    "the", "a", "an", "in", "on", "of", "to", "is", "are", "not", "and",
    "or", "for", "with", "this", "that", "when", "if", "it", "be", "can",
    "should", "may", "will", "from", "by", "at", "as", "into", "than",
}


def norm_severity(raw):
    return SEVERITY_ALIASES.get(str(raw or "").strip().lower(), "info")


def tokens(text):
    return {t for t in re.findall(r"[a-z0-9_]+", str(text or "").lower())
            if len(t) > 2 and t not in STOPWORDS}


def normalize_finding(raw, source):
    file = raw.get("file") or raw.get("path") or raw.get("file_path") or ""
    line = raw.get("line") or raw.get("line_number") or raw.get("start_line")
    try:
        line = int(line) if line is not None else None
    except (TypeError, ValueError):
        line = None
    title = (raw.get("title") or raw.get("message") or raw.get("summary")
             or raw.get("description") or "").strip()
    return {
        "source": source,
        "severity": norm_severity(raw.get("severity") or raw.get("type")),
        "file": str(file).lstrip("./"),
        "line": line,
        "title": title[:300],
        "evidence": str(raw.get("evidence") or raw.get("body") or "")[:1000],
    }


def extract_findings(payload, source):
    """Tolerant extraction from either reviewer's JSON/NDJSON output."""
    found = []

    def walk(node):
        if isinstance(node, dict):
            keys = set(node)
            if ("findings" in keys and isinstance(node["findings"], list)):
                for item in node["findings"]:
                    if isinstance(item, dict):
                        found.append(normalize_finding(item, source))
                return
            has_loc = bool(keys & {"file", "path", "file_path"})
            has_msg = bool(keys & {"title", "message", "summary"})
            has_sev = bool(keys & {"severity", "type"})
            if has_loc and has_msg and has_sev:
                found.append(normalize_finding(node, source))
                return
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(payload)
    # Dedupe identical findings (agent streams can repeat events).
    seen, unique = set(), []
    for f in found:
        key = (f["file"], f["line"], f["title"][:120])
        if key not in seen and f["title"]:
            seen.add(key)
            unique.append(f)
    return unique


def parse_output(text, source):
    text = text.strip()
    if not text:
        return []
    try:
        return extract_findings(json.loads(text), source)
    except json.JSONDecodeError:
        pass
    findings = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith(("{", "[")):
            continue
        try:
            findings.extend(extract_findings(json.loads(line), source))
        except json.JSONDecodeError:
            continue
    seen, unique = set(), []
    for f in findings:
        key = (f["file"], f["line"], f["title"][:120])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def match_score(a, b):
    if not a["file"] or a["file"] != b["file"]:
        return 0.0
    ta, tb = tokens(a["title"]), tokens(b["title"])
    jaccard = len(ta & tb) / len(ta | tb) if ta | tb else 0.0
    if a["line"] is not None and b["line"] is not None:
        dist = abs(a["line"] - b["line"])
        if dist <= 5:
            return 0.6 + 0.4 * jaccard
        if dist <= 25 and jaccard >= 0.3:
            return 0.4 + 0.4 * jaccard
        return 0.0
    return jaccard if jaccard >= 0.35 else 0.0


def classify(mv_findings, cr_findings):
    pairs, used_cr = [], set()
    scored = sorted(
        ((match_score(m, c), i, j)
         for i, m in enumerate(mv_findings)
         for j, c in enumerate(cr_findings)),
        reverse=True)
    used_mv = set()
    for score, i, j in scored:
        if score < 0.4 or i in used_mv or j in used_cr:
            continue
        used_mv.add(i)
        used_cr.add(j)
        pairs.append({"mergevet": mv_findings[i], "coderabbit": cr_findings[j],
                      "match_score": round(score, 3)})
    return {
        "both": pairs,
        "mergevet_only": [f for i, f in enumerate(mv_findings) if i not in used_mv],
        "coderabbit_only": [f for j, f in enumerate(cr_findings) if j not in used_cr],
    }


def bank_keyword_hits(finding, bank_dir, limit_files=4000):
    """Cheap presence probe: do the finding's keywords appear in bank seeds?"""
    if not bank_dir or not Path(bank_dir).is_dir():
        return None
    words = [w for w in tokens(finding["title"]) if len(w) > 4][:8]
    if not words:
        return None
    hits = 0
    for idx, path in enumerate(Path(bank_dir).rglob("*.json")):
        if idx >= limit_files:
            break
        name = path.name.lower()
        if any(w in name for w in words):
            hits += 1
    return hits


def root_cause(finding, mv_findings, bank_dir):
    if finding["severity"] in ("low", "info"):
        return ("severity_downgraded_or_nitpick",
                "Low/info finding; MergeVet may have downgraded or filtered it.")
    same_file = [f for f in mv_findings if f["file"] == finding["file"]]
    if same_file:
        return ("line_localization_or_dismissed",
                "MergeVet reported on the same file but not this mechanism/line; "
                "check localization and reviewer dismissal.")
    hits = bank_keyword_hits(finding, bank_dir)
    if hits == 0:
        return ("pattern_absent_in_bank",
                "No bank seed filename matches the finding keywords; pattern "
                "likely absent, queue as bank candidate.")
    if hits:
        return ("retrieval_hint_not_surfaced_or_dismissed",
                f"{hits} bank seed(s) match keywords; hint may not have "
                "surfaced or reviewer dismissed it.")
    return ("unknown_needs_adjudication",
            "Bank probe unavailable; adjudication must decide.")


def candidate_id(kind, finding):
    raw = f"{kind}|{finding['file']}|{finding['line']}|{finding['title']}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def queue_candidates(classified, mv_findings, bank_dir, queue_path, run_meta):
    queue_path = Path(queue_path)
    existing = set()
    if queue_path.is_file():
        for line in queue_path.read_text().splitlines():
            try:
                existing.add(json.loads(line)["candidate_id"])
            except (json.JSONDecodeError, KeyError):
                continue
    queued = []
    for f in classified["coderabbit_only"]:
        cause, note = root_cause(f, mv_findings, bank_dir)
        f["root_cause"] = cause
        f["root_cause_note"] = note
        kind = ("bank_pattern_candidate" if f["severity"] in ("critical", "high", "medium")
                else "hard_negative_candidate")
        entry = {
            "candidate_id": candidate_id(kind, f), "kind": kind,
            "status": "pending_adjudication", "provenance": "tandem_coderabbit_miss",
            "finding": f, "run": run_meta,
            "gate": "existing adjudication + provenance; never auto-promote; held-out untouched",
        }
        if entry["candidate_id"] not in existing:
            queued.append(entry)
    for f in classified["mergevet_only"]:
        # Unknown until adjudicated: real bug CodeRabbit missed, or MergeVet FP.
        entry = {
            "candidate_id": candidate_id("outcome_candidate", f),
            "kind": "outcome_candidate", "status": "pending_adjudication",
            "provenance": "tandem_mergevet_only", "finding": f, "run": run_meta,
            "gate": "adjudicate real-vs-false-positive; FP becomes hard-negative candidate",
        }
        if entry["candidate_id"] not in existing:
            queued.append(entry)
    if queued:
        queue_path.parent.mkdir(parents=True, exist_ok=True)
        with queue_path.open("a") as fh:
            for entry in queued:
                fh.write(json.dumps(entry) + "\n")
    return queued


def changed_files(repo, base):
    try:
        out = subprocess.run(["git", "-C", repo, "diff", "--name-only", f"{base}..HEAD"],
                             capture_output=True, text=True, timeout=60)
        return [l for l in out.stdout.splitlines() if l.strip()]
    except (OSError, subprocess.TimeoutExpired):
        return []


def run_cmd(cmd, cwd, env, timeout):
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def render_report(report):
    c = report["counts"]
    lines = [
        "# Tandem MergeVet + CodeRabbit report",
        "",
        f"- Base: `{report['run']['base']}`  Head: `{report['run']['head']}`",
        f"- Changed files: {c['changed_files']}  Neither reviewer flagged: "
        f"{c['files_neither_flagged']}",
        f"- Both found: {c['both']}  MergeVet only: {c['mergevet_only']}  "
        f"CodeRabbit only (MergeVet miss): {c['coderabbit_only']}",
        f"- Candidates queued for adjudication: {c['queued']}",
        f"- Status: mergevet={report.get('status', {}).get('mergevet', 'ok')} "
        f"coderabbit={report.get('status', {}).get('coderabbit', 'ok')}",
        "",
        "## MergeVet misses (CodeRabbit only)",
        "",
    ]
    if not report["coderabbit_only"]:
        lines.append("None.")
    for f in report["coderabbit_only"]:
        lines.append(f"- [{f['severity']}] {f['file']}:{f['line']} — {f['title']}")
        lines.append(f"  - root cause: `{f.get('root_cause', 'unknown')}` — "
                     f"{f.get('root_cause_note', '')}")
    lines += ["", "## MergeVet only (adjudicate: real or false positive)", ""]
    if not report["mergevet_only"]:
        lines.append("None.")
    for f in report["mergevet_only"]:
        lines.append(f"- [{f['severity']}] {f['file']}:{f['line']} — {f['title']}")
    lines += ["", "## Both found", ""]
    if not report["both"]:
        lines.append("None.")
    for p in report["both"]:
        f = p["mergevet"]
        lines.append(f"- [{f['severity']}] {f['file']}:{f['line']} — {f['title']} "
                     f"(match {p['match_score']})")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base", default="HEAD~1", help="base ref; diff is base..HEAD")
    ap.add_argument("--out", default=".tandem")
    ap.add_argument("--bank-dir", default="services/platform-go/bugbank/seed")
    ap.add_argument("--mergevet-json", help="offline: read MergeVet output from file")
    ap.add_argument("--coderabbit-json", help="offline: read CodeRabbit output from file")
    ap.add_argument("--timeout", type=int, default=900)
    args = ap.parse_args(argv)
    repo = str(Path(args.repo).resolve())
    env = dict(os.environ)
    if not env.get("MERGEVET_API_KEY"):
        key_file = Path.home() / ".config/mergevet/api-key"
        if key_file.is_file():
            env["MERGEVET_API_KEY"] = key_file.read_text().strip()

    mv_status = "ok"
    if args.mergevet_json:
        mv_text = Path(args.mergevet_json).read_text()
        mv_rc = 0
    else:
        mv_cmd = shlex.split(env.get("TANDEM_MERGEVET_CMD",
                                     "node cli/bin/mergevet.js"))
        mv_rc, mv_text, mv_err = run_cmd(
            mv_cmd + ["review", "--committed", args.base,
                      "--json", "--fail-on", "never"], repo, env, args.timeout)
        mv_status = "ok" if mv_rc != 2 else f"unavailable: {mv_err.strip().splitlines()[-1] if mv_err.strip() else mv_rc}"
        if mv_rc == 2:
            mv_text = "{}"
            print(f"mergevet unavailable, continuing partial: {mv_status}", file=sys.stderr)
    cr_status = "ok"
    if args.coderabbit_json:
        cr_text = Path(args.coderabbit_json).read_text()
        cr_rc = 0
    else:
        cr_rc, cr_text, cr_err = run_cmd(
            ["coderabbit", "review", "--agent", "--fresh",
             "--base-commit", args.base], repo, env, args.timeout)
        cr_status = "ok"
        if cr_rc not in (0, 1, 2) or (cr_rc == 2 and not cr_text.strip()):
            cr_status = f"unavailable rc={cr_rc}"
            cr_text = "{}"
            print(f"coderabbit unavailable, continuing partial rc={cr_rc}",
                  file=sys.stderr)

    mv_findings = parse_output(mv_text, "mergevet")
    cr_findings = parse_output(cr_text, "coderabbit")
    classified = classify(mv_findings, cr_findings)
    files = changed_files(repo, args.base)
    flagged = {f["file"] for f in mv_findings + cr_findings}
    head = subprocess.run(["git", "-C", repo, "rev-parse", "--short", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    run_meta = {"base": args.base, "head": head,
                "at": datetime.now(timezone.utc).isoformat()}
    out = Path(args.out)
    if not out.is_absolute():
        out = Path(repo) / out
    partial = mv_status != "ok" or cr_status != "ok"
    queued = [] if partial else queue_candidates(
        classified, mv_findings, str(Path(repo) / args.bank_dir),
        out / "queue.jsonl", run_meta)
    report = {
        "run": run_meta,
        "status": {"mergevet": mv_status, "coderabbit": cr_status,
                   "partial": partial},
        "counts": {
            "changed_files": len(files),
            "files_neither_flagged": len([f for f in files if f not in flagged]),
            "both": len(classified["both"]),
            "mergevet_only": len(classified["mergevet_only"]),
            "coderabbit_only": len(classified["coderabbit_only"]),
            "queued": len(queued),
        },
        "both": classified["both"],
        "mergevet_only": classified["mergevet_only"],
        "coderabbit_only": classified["coderabbit_only"],
        "queued_candidate_ids": [q["candidate_id"] for q in queued],
    }
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    (out / f"report-{stamp}.json").write_text(json.dumps(report, indent=2))
    (out / f"report-{stamp}.md").write_text(render_report(report))
    (out / "latest.json").write_text(json.dumps(report, indent=2))
    (out / "latest.md").write_text(render_report(report))
    print(render_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())

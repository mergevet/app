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
import urllib.error
import urllib.request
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



# --- Adjudication auto-feed -------------------------------------------------
# Decided verdicts for outcome_candidate entries (MergeVet-only findings)
# auto-feed the Outcome Bank through the operator-only loopback endpoint.
# Pending entries never feed. CodeRabbit-only candidates are bank /
# hard-negative candidates, not MergeVet finding outcomes, so feeding
# them as outcomes would inflate acceptance metrics: adjudicating them
# requires --no-feed and stays with the existing bank gates.
DECIDED_VERDICTS = ("real", "fixed", "false_positive", "rejected")
LANGUAGE_BY_EXT = {
    ".go": "Go", ".rs": "Rust", ".ts": "TypeScript", ".tsx": "TypeScript",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
    ".py": "Python", ".php": "PHP", ".md": "Markdown", ".css": "CSS",
    ".toml": "TOML", ".yaml": "YAML", ".yml": "YAML",
}


def finding_fingerprint(finding):
    """Replicates outcomebank.HashFindingFingerprint("", file, line, title).

    Job-independent so the same finding dedupes across runs. Only the
    hash leaves this tool; file/title text is never sent or stored.
    """
    canonical = "\x00".join([
        "", str(finding.get("file") or "").strip(),
        str(finding.get("line") or 0),
        str(finding.get("title") or "").strip(),
    ])
    return hashlib.sha256(
        ("veriforge:finding:v1:" + canonical).encode()).hexdigest()


def language_for_file(file):
    return LANGUAGE_BY_EXT.get(Path(str(file or "")).suffix.lower(), "Other")


def load_queue(queue_path):
    entries = []
    for line in Path(queue_path).read_text().splitlines():
        if line.strip():
            entries.append(json.loads(line))
    return entries


def save_queue(queue_path, entries):
    queue_path = Path(queue_path)
    tmp = queue_path.with_suffix(queue_path.suffix + ".tmp")
    tmp.write_text("".join(json.dumps(e) + "\n" for e in entries))
    tmp.replace(queue_path)


def post_adjudication(api_url, payload, token, timeout=15):
    req = urllib.request.Request(
        api_url.rstrip("/") + "/v1/internal/outcomes/tandem-adjudication",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "X-Admin-Issue-Token": token},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise RuntimeError(f"auto-feed POST failed HTTP {exc.code}: {detail}")


def adjudicate(queue_path, candidate_id, verdict, api_url=None, token=None,
               category="", pattern_ids=None, feed=True, poster=None):
    """Adjudicate one queue entry; feed decided outcome verdicts.

    Returns the updated entry. Raises ValueError for undecided verdicts,
    unknown candidates, and outcome-feeding non-outcome candidates.
    The queue file is rewritten only after a successful feed (or with
    feed=False), so a failed POST leaves the entry pending.
    """
    verdict = str(verdict or "").strip().lower()
    if verdict not in DECIDED_VERDICTS:
        raise ValueError(
            f"verdict must be decided {DECIDED_VERDICTS}; "
            "pending entries never feed the outcome bank")
    entries = load_queue(queue_path)
    entry = next((e for e in entries
                  if e.get("candidate_id") == candidate_id), None)
    if entry is None:
        raise ValueError(f"candidate {candidate_id} not found in {queue_path}")
    if feed and entry.get("kind") != "outcome_candidate":
        raise ValueError(
            f"candidate kind {entry.get('kind')!r} is not an outcome "
            "candidate; CodeRabbit-only misses feed the bank/hard-negative "
            "gates, not the outcome bank (use --no-feed to adjudicate "
            "without outcome auto-feed)")
    result = None
    if feed:
        finding = entry.get("finding") or {}
        payload = {
            "candidate_id": candidate_id,
            "verdict": verdict,
            "finding_fingerprint": finding_fingerprint(finding),
            "category": category or "uncategorized",
            "language": language_for_file(finding.get("file")),
            "pattern_ids": list(pattern_ids or []),
        }
        poster = poster or post_adjudication
        result = poster(api_url or "http://127.0.0.1:8080", payload, token or "")
    entry["status"] = "adjudicated"
    entry["verdict"] = verdict
    entry["adjudicated_at"] = datetime.now(timezone.utc).isoformat()
    if result is not None:
        entry["outcome_feed"] = {
            "outcome_id": result.get("id"),
            "outcome": result.get("outcome"),
            "recorded": result.get("recorded"),
            "updated": result.get("updated"),
        }
    save_queue(queue_path, entries)
    return entry


def adjudicate_main(argv):
    ap = argparse.ArgumentParser(
        description="Adjudicate one tandem queue entry and auto-feed "
                    "decided outcome verdicts to the Outcome Bank.")
    ap.add_argument("--queue", default=".tandem/queue.jsonl")
    ap.add_argument("--candidate-id", required=True)
    ap.add_argument("--verdict", required=True,
                    choices=list(DECIDED_VERDICTS),
                    help="real=confirmed genuine (accepted), fixed, "
                         "false_positive, rejected")
    ap.add_argument("--api-url", default=os.environ.get(
        "MERGEVET_API_URL", "http://127.0.0.1:8080"),
        help="loopback platform base URL (operator-only endpoint)")
    ap.add_argument("--token-file", help="mode-600 admin token file "
                    "(default: MERGEVET_ADMIN_TOKEN / "
                    "VERIFORGE_ADMIN_ISSUE_TOKEN env)")
    ap.add_argument("--category", default="")
    ap.add_argument("--pattern-id", action="append", default=[])
    ap.add_argument("--no-feed", action="store_true",
                    help="mark adjudicated without outcome auto-feed "
                         "(required for bank/hard-negative candidates)")
    args = ap.parse_args(argv)
    token = (os.environ.get("MERGEVET_ADMIN_TOKEN")
             or os.environ.get("VERIFORGE_ADMIN_ISSUE_TOKEN") or "")
    if args.token_file:
        token = Path(args.token_file).read_text().strip()
    if not args.no_feed and not token:
        print("adjudicate: admin token required (env or --token-file); "
              "entry left pending", file=sys.stderr)
        return 2
    try:
        entry = adjudicate(args.queue, args.candidate_id, args.verdict,
                           api_url=args.api_url, token=token,
                           category=args.category,
                           pattern_ids=args.pattern_id,
                           feed=not args.no_feed)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"adjudicate: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"candidate_id": entry["candidate_id"],
                      "status": entry["status"],
                      "verdict": entry["verdict"],
                      "outcome_feed": entry.get("outcome_feed")}, indent=2))
    return 0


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
    if len(sys.argv) > 1 and sys.argv[1] == "adjudicate":
        sys.exit(adjudicate_main(sys.argv[2:]))
    sys.exit(main())

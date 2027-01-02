"""Tests for scripts/fresh20-compare.py.

Fixture results drive every metrics assertion so the math is proven offline,
with no review endpoint, no mergevet CLI call and no network access.
"""

import contextlib
import io
import importlib.util
import json
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "fresh20-compare.py"

_spec = importlib.util.spec_from_file_location("fresh20_compare", SCRIPT)
harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(harness)


def make_pr(number: int, repo: str = "acme/widget") -> dict:
    return {
        "repo": repo,
        "number": number,
        "head_sha": f"head-{number}",
        "base_sha": f"base-{number}",
        "lang": "go",
        "title": f"PR {number}",
        "url": f"https://example.test/{repo}/pull/{number}",
        "additions": 4,
        "deletions": 1,
        "changed_files": 1,
        "merged_at": "2026-12-01T00:00:00Z",
        "body": "",
        "files": [
            {
                "path": f"pkg/file{number}.go",
                "patch": "@@ -1,1 +1,1 @@\n-old\n+new",
                "content": "new\n",
                "base_content": "old\n",
                "status": "modified",
            }
        ],
    }


def make_finding(number: int, title: str, line: int = 7) -> dict:
    return {
        "file": f"pkg/file{number}.go",
        "line": line,
        "title": title,
        "severity": "high",
        "scope": None,
        "message": "fixture finding",
    }


def make_record(pr: dict, findings: list, bank_assisted=None, status="ok", error=None):
    return {
        "repo": pr["repo"],
        "number": pr["number"],
        "head_sha": pr["head_sha"],
        "status": status,
        "error": error,
        "warnings": [],
        "findings": findings,
        "bank_assisted": bank_assisted,
        "result": {"status": "completed"} if status == "ok" else None,
    }


def make_raw_mode(mode: str, records: list) -> dict:
    assisted = [r for r in records if r.get("bank_assisted") is True]
    unobservable = [r for r in records if r.get("bank_assisted") is None]
    return {
        "mode": mode,
        "driver": "cli",
        "base_url": "http://127.0.0.1:1",
        "started_at": "2027-01-01T00:00:00Z",
        "finished_at": "2027-01-01T00:01:00Z",
        "status": "ran",
        "errors": [],
        "verification": {
            "bank_assisted_prs": len(assisted),
            "bank_observable_prs": len(records) - len(unobservable),
            "bank_leak": mode == "bank-off" and bool(assisted),
            "notes": [],
        },
        "prs": records,
    }


def proof_item(pr_number: int, title: str, strict: bool) -> dict:
    return {
        "repo": "acme/widget",
        "number": pr_number,
        "file": f"pkg/file{pr_number}.go",
        "line": 7,
        "title": title,
        "strict": strict,
        "verdict": "proven" if strict else "unproven",
    }


def write_json(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    return path


def label_ledger(ledger: dict, mode: str, labels_by_title: dict):
    for entry in ledger["entries"]:
        if entry["mode"] == mode and entry["title"] in labels_by_title:
            entry["label"] = labels_by_title[entry["title"]]
    return ledger


def digest_of(pr_set: Path) -> str:
    return harness.pr_set_digest(harness.load_pr_set(str(pr_set)))


class PrSetTests(unittest.TestCase):
    def test_load_pr_set_requires_exactly_20(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pr-set.json"
            path.write_text(json.dumps([make_pr(i) for i in range(19)]))
            with self.assertRaisesRegex(harness.UsageError, "expected 20"):
                harness.load_pr_set(str(path))

    def test_load_pr_set_rejects_non_object_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pr-set.json"
            data = [make_pr(i) for i in range(1, 20)] + ["not-an-object"]
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(harness.UsageError, "must be an object"):
                harness.load_pr_set(str(path))

    def test_pr_set_digest_is_stable_and_order_free(self):
        prs = [make_pr(i) for i in range(20)]
        self.assertEqual(harness.pr_set_digest(prs), harness.pr_set_digest(prs[::-1]))

    def test_pr_set_digest_detects_sha_change(self):
        prs = [make_pr(i) for i in range(20)]
        changed = [dict(pr, head_sha="rebased") for pr in prs]
        self.assertNotEqual(harness.pr_set_digest(prs), harness.pr_set_digest(changed))

    def test_frozen_marker_rejects_changed_set(self):
        prs = [make_pr(i) for i in range(20)]
        digest = harness.pr_set_digest(prs)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            harness.check_pr_set_frozen(work, digest)
            with self.assertRaisesRegex(harness.UsageError, "pr-set changed"):
                harness.check_pr_set_frozen(work, "0" * 64)
            harness.check_pr_set_frozen(work, digest)  # same set passes again


class FindingsTests(unittest.TestCase):
    def test_review_findings_excludes_non_review_scopes(self):
        result = {
            "findings": [
                {"file": "a.go", "title": "pr finding"},
                {"file": "b.go", "title": "hardening", "scope": "hardening"},
                {"file": "c.go", "title": "audit", "scope": "audit"},
            ]
        }
        titles = [f["title"] for f in harness.review_findings(result)]
        self.assertEqual(titles, ["pr finding"])

    def test_bank_assisted_reads_bug_bank_then_bank_context(self):
        self.assertIs(harness.bank_assisted({"bug_bank": {"assisted": True}}), True)
        self.assertIs(
            harness.bank_assisted({"bug_bank": {"assisted": False}}), False
        )
        self.assertIs(harness.bank_assisted({}), None)

    def test_bank_assisted_availability_is_not_assistance(self):
        # bug_bank_available only means the dataset was loaded; a server with
        # the bank loaded but zero hints injected must not read as assisted
        self.assertIs(
            harness.bank_assisted({"bank_context": {"bug_bank_available": True}}),
            None,
        )
        self.assertIs(
            harness.bank_assisted(
                {"bank_context": {"bug_bank_available": True, "injected_hint_ids": []}}
            ),
            False,
        )
        self.assertIs(
            harness.bank_assisted(
                {"bank_context": {"bug_bank_available": False, "injected_hint_ids": ["b-1"]}}
            ),
            True,
        )

    def test_identity_matches_on_file_line_title(self):
        pr = make_pr(1)
        finding = make_finding(1, "t")
        a = harness.finding_identity("bank-on", pr, finding)
        b = harness.finding_identity("bank-on", pr, dict(finding, severity="low"))
        self.assertEqual(harness._entry_key(a), harness._entry_key(b))
        c = harness.finding_identity("bank-off", pr, finding)
        self.assertNotEqual(harness._entry_key(a), harness._entry_key(c))


class EndpointTests(unittest.TestCase):
    def test_payload_uses_patch_diff_and_full_files(self):
        payload = harness.build_endpoint_payload(make_pr(9), 900)
        self.assertEqual(
            payload["diff"],
            "diff --git a/pkg/file9.go b/pkg/file9.go\n"
            "--- a/pkg/file9.go\n+++ b/pkg/file9.go\n@@ -1,1 +1,1 @@\n-old\n+new",
        )
        self.assertEqual(payload["full_files"], [{"path": "pkg/file9.go", "content": "new\n"}])
        self.assertTrue(payload["wait"])
        self.assertEqual(payload["wait_seconds"], 900)

    def test_payload_keeps_explicit_git_headers(self):
        pr = make_pr(9)
        pr["files"][0]["patch"] = (
            "diff --git a/pkg/file9.go b/pkg/file9.go\n"
            "--- a/pkg/file9.go\n+++ b/pkg/file9.go\n@@ -1,1 +1,1 @@\n-old\n-new"
        )
        payload = harness.build_endpoint_payload(pr, 900)
        self.assertEqual(payload["diff"].count("diff --git"), 1)

    def test_endpoint_submit_posts_and_polls(self):
        state = {"posts": [], "gets": []}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                state["posts"].append(
                    {"payload": json.loads(body), "auth": self.headers.get("Authorization")}
                )
                self._send({"job_id": "job-1", "status": "queued"})

            def do_GET(self):
                state["gets"].append(self.path)
                self._send(
                    {
                        "status": "completed",
                        "findings": [{"file": "a.go", "line": 1, "title": "t"}],
                    }
                )

            def _send(self, data):
                raw = json.dumps(data).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            result = harness.endpoint_submit(
                base, "key-123", {"diff": "d", "wait_seconds": 30}, poll_seconds=0
            )
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(state["posts"]), 1)
        self.assertEqual(state["posts"][0]["payload"]["diff"], "d")
        self.assertEqual(state["posts"][0]["auth"], "Bearer key-123")
        self.assertTrue(state["gets"][0].startswith("/v1/open/reviews/job-1"))

    def test_endpoint_submit_surfaces_connection_error(self):
        with self.assertRaisesRegex(harness.RunError, "cannot reach review endpoint"):
            harness.endpoint_submit(
                "http://127.0.0.1:9", None, {"diff": "d"}, poll_seconds=0
            )

    def test_endpoint_submit_malformed_json_is_an_error(self):
        class BadHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                raw = b'{"status": "completed", "findi'  # truncated JSON
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), BadHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaisesRegex(harness.RunError, "malformed JSON on submit"):
                harness.endpoint_submit(
                    f"http://127.0.0.1:{server.server_port}", None,
                    {"diff": "d"}, poll_seconds=0,
                )
        finally:
            server.shutdown()
            server.server_close()

    def test_api_key_over_plain_http_to_remote_is_refused(self):
        with self.assertRaisesRegex(harness.RunError, "refusing to send the API key"):
            harness.endpoint_submit(
                "http://mergevet.example.test", "secret-key", {"diff": "d"}
            )

    def test_api_key_over_localhost_http_is_allowed(self):
        # no server behind it: must fail with connection refused, not the key guard
        with self.assertRaisesRegex(harness.RunError, "cannot reach review endpoint"):
            harness.endpoint_submit(
                "http://127.0.0.1:9", "secret-key", {"diff": "d"}, poll_seconds=0
            )


class MetricsMathTests(unittest.TestCase):
    """The core fixture: exact precision/strict/trap/inconclusive numbers."""

    @staticmethod
    def build_fixtures():
        titles = [f"t{i}" for i in range(1, 11)]
        labels = {
            "t1": "TRUE", "t2": "TRUE", "t3": "TRUE",
            "t4": "WEAK", "t5": "WEAK",
            "t6": "FALSE", "t7": "FALSE", "t8": "FALSE", "t9": "FALSE", "t10": "FALSE",
        }
        # bank-on: 8 PRs, 10 findings (two PRs carry two findings)
        records_on = []
        counter = 0
        for pr_number in range(1, 9):
            pr = make_pr(pr_number)
            count = 2 if pr_number <= 2 else 1
            findings = [make_finding(pr_number, titles[counter + k]) for k in range(count)]
            counter += count
            records_on.append(make_record(pr, findings))
        raw_on = make_raw_mode("bank-on", records_on)

        # bank-off: 8 PRs, 9 findings: 2 TRUE, 1 WEAK, 6 FALSE -> 22.2%
        off_titles = [f"o{i}" for i in range(1, 10)]
        off_labels = {
            "o1": "TRUE", "o2": "TRUE", "o3": "WEAK",
            "o4": "FALSE", "o5": "FALSE", "o6": "FALSE",
            "o7": "FALSE", "o8": "FALSE", "o9": "FALSE",
        }
        records_off = []
        counter = 0
        for pr_number in range(1, 9):
            pr = make_pr(pr_number)
            count = 2 if pr_number == 1 else 1
            findings = [make_finding(pr_number, off_titles[counter + k]) for k in range(count)]
            counter += count
            records_off.append(make_record(pr, findings))
        raw_off = make_raw_mode("bank-off", records_off)

        raw = {"bank-on": raw_on, "bank-off": raw_off}
        all_labels = dict(labels)
        all_labels.update(off_labels)

        ledger = harness.build_ledger_template(raw, "d" * 64, None)
        for entry in ledger["entries"]:
            entry["label"] = all_labels[entry["title"]]

        # bank-on proof: 10 proofed items (one per finding), 7 strict, 3 unproven.
        # Strict outcomes: t1/t2/t3 TRUE -> strict_true 3; t4 WEAK -> strict_weak 1
        # (trap on PR2); t6/t8/t10 FALSE -> strict_false 3 (traps on PR4, PR6, PR8).
        # t5/t7/t9 unproven -> inconclusive 3.
        strict_by_title = {"t1": True, "t2": True, "t3": True, "t4": True,
                           "t6": True, "t8": True, "t10": True}
        pr_of_title = {"t1": 1, "t2": 1, "t3": 2, "t4": 2, "t5": 3, "t6": 4,
                       "t7": 5, "t8": 6, "t9": 7, "t10": 8}
        proof_on = {
            "source": "fixture",
            "summary": {},
            "results": [
                proof_item(pr_of_title[title], title, strict_by_title.get(title, False))
                for title in [f"t{i}" for i in range(1, 11)]
            ],
        }
        return raw, ledger, proof_on

    def test_precision_and_label_counts_exact(self):
        raw, ledger, proof_on = self.build_fixtures()
        metrics = harness.compute_mode_metrics("bank-on", raw["bank-on"], ledger["entries"], None)
        self.assertEqual(metrics["findings"], 10)
        self.assertEqual(metrics["true"], 3)
        self.assertEqual(metrics["weak"], 2)
        self.assertEqual(metrics["false"], 5)
        self.assertEqual(metrics["unadjudicated"], 0)
        self.assertEqual(metrics["precision_pct"], 30.0)

    def test_bank_off_precision_exact(self):
        raw, ledger, _ = self.build_fixtures()
        metrics = harness.compute_mode_metrics("bank-off", raw["bank-off"], ledger["entries"], None)
        self.assertEqual(metrics["findings"], 9)
        self.assertEqual(metrics["true"], 2)
        self.assertEqual(metrics["weak"], 1)
        self.assertEqual(metrics["false"], 6)
        self.assertEqual(metrics["precision_pct"], 22.2)

    def test_strict_trap_inconclusive_exact(self):
        raw, ledger, proof_on = self.build_fixtures()
        metrics = harness.compute_mode_metrics(
            "bank-on", raw["bank-on"], ledger["entries"], proof_on
        )
        self.assertEqual(metrics["strict"], 7)
        self.assertEqual(metrics["strict_true"], 3)
        self.assertEqual(metrics["strict_weak"], 1)
        self.assertEqual(metrics["strict_false"], 3)
        # traps: strict findings with label != TRUE live on PRs 2, 4, 6, 8
        self.assertEqual(metrics["trap_prs"], 4)
        self.assertEqual(metrics["trap_findings"], 4)
        self.assertEqual(metrics["inconclusive"], 3)
        self.assertEqual(metrics["proof_source"], "fixture")
        # internal consistency of every count
        self.assertEqual(
            metrics["strict_true"] + metrics["strict_weak"] + metrics["strict_false"]
            + metrics["proof_strict_unadjudicated"],
            metrics["strict"],
        )
        self.assertEqual(metrics["strict"] + metrics["inconclusive"], len(proof_on["results"]))
        self.assertEqual(
            metrics["true"] + metrics["weak"] + metrics["false"] + metrics["unadjudicated"],
            metrics["findings"],
        )

    def test_strict_proof_labels_fall_back_to_proof_file(self):
        raw, ledger, proof_on = self.build_fixtures()
        # ledger with NO entries: labels must come from the proof item label field
        proof_items = []
        for item in proof_on["results"]:
            label = None
            if item["strict"]:
                label = "WEAK" if item["title"] == "t4" else "TRUE"
            proof_items.append(dict(item, label=label))
        proof = {"source": "self-labelled", "results": proof_items}
        metrics = harness.compute_mode_metrics("bank-on", raw["bank-on"], [], proof)
        self.assertEqual(metrics["strict"], 7)
        self.assertEqual(metrics["strict_true"], 6)
        self.assertEqual(metrics["strict_weak"], 1)
        self.assertEqual(metrics["strict_false"], 0)
        self.assertEqual(metrics["trap_prs"], 1)

    def test_stale_entries_follow_rebuilt_modes(self):
        raw, ledger, _ = self.build_fixtures()
        stale = {"mode": "bank-off", "repo": "acme/widget", "number": 99,
                 "file": "pkg/old.go", "line": 1, "title": "old finding",
                 "label": "FALSE", "note": "", "adjudicated_by": ""}
        ledger["entries"].append(stale)
        # rebuilding bank-off drops entries whose PR no longer produces findings
        rebuilt = harness.build_ledger_template(
            {"bank-off": raw["bank-off"]}, "d" * 64, ledger
        )
        keys = [harness._entry_key(e) for e in rebuilt["entries"]]
        self.assertNotIn(harness._entry_key(stale), keys)
        # a mode not present in the raw results keeps its entries untouched
        keep = {"mode": "combine", "repo": "acme/widget", "number": 99,
                "file": "pkg/old.go", "line": 1, "title": "old finding",
                "label": "WEAK", "note": "", "adjudicated_by": ""}
        ledger["entries"].append(keep)
        rebuilt2 = harness.build_ledger_template(
            {"bank-off": raw["bank-off"]}, "d" * 64, ledger
        )
        keys2 = [harness._entry_key(e) for e in rebuilt2["entries"]]
        self.assertIn(harness._entry_key(keep), keys2)

    def test_unavailable_raw_keeps_ledger_entries(self):
        raw, ledger, _ = self.build_fixtures()
        unavailable = {"mode": "bank-off", "status": "unavailable", "reason": "no glue"}
        rebuilt = harness.build_ledger_template(
            {"bank-on": raw["bank-on"], "bank-off": unavailable}, "d" * 64, ledger
        )
        expected = {
            e["title"]: e["label"]
            for e in ledger["entries"]
            if e["mode"] == "bank-off"
        }
        preserved = {
            e["title"]: e["label"]
            for e in rebuilt["entries"]
            if e["mode"] == "bank-off"
        }
        self.assertEqual(preserved, expected)
        self.assertTrue(all(label is not None for label in preserved.values()))

    def test_proof_rows_not_matching_findings_are_ignored(self):
        raw, ledger, proof_on = self.build_fixtures()
        stale = proof_item(99, "stale finding", True)
        rows = list(proof_on["results"]) + [stale, dict(proof_on["results"][0])]
        proof = {"source": "noisy", "results": rows}
        metrics = harness.compute_mode_metrics(
            "bank-on", raw["bank-on"], ledger["entries"], proof
        )
        self.assertEqual(metrics["proof_rows"], 12)
        self.assertEqual(metrics["proof_matched"], 10)
        self.assertEqual(metrics["proof_ignored"], 2)
        self.assertEqual(metrics["proof_duplicates"], 1)
        # stale/duplicate rows must not inflate strict or inconclusive
        self.assertEqual(metrics["strict"], 7)
        self.assertEqual(metrics["strict_true"], 3)
        self.assertEqual(metrics["trap_prs"], 4)
        self.assertEqual(metrics["inconclusive"], 3)
        comparison = harness.build_comparison(
            raw, ledger, {"bank-on": proof}, "d" * 64, ["bank-on"]
        )
        self.assertTrue(
            any("2 ignored" in note for note in comparison["notes"]),
            comparison["notes"],
        )

    def test_materialize_rejects_removed_file_escaping_worktree(self):
        pr = make_pr(1)
        pr["files"] = [
            {"path": "../../outside.txt", "content": None, "base_content": "x\n",
             "status": "removed", "patch": ""}
        ]
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "escapes worktree"):
                harness.materialize_pr_worktree(pr, Path(tmp) / "repo")

    def test_materialize_force_stages_files_matching_gitignore(self):
        pr = make_pr(1)
        pr["files"] = [
            {"path": ".gitignore", "content": "ignored.log\n", "base_content": None,
             "status": "added", "patch": ""},
            {"path": "ignored.log", "content": "kept\n", "base_content": None,
             "status": "added", "patch": ""},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            harness.materialize_pr_worktree(pr, repo_dir)
            tracked = subprocess.run(
                ["git", "ls-files"], cwd=repo_dir, capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertIn("ignored.log", tracked)
            self.assertIn("ignored.log", subprocess_git_diff_cached(repo_dir))

    def test_proof_partial_coverage_is_flagged(self):
        raw, ledger, proof_on = self.build_fixtures()
        partial_proof = {
            "source": "partial",
            "results": proof_on["results"][:5],
        }
        metrics = harness.compute_mode_metrics(
            "bank-on", raw["bank-on"], ledger["entries"], partial_proof
        )
        self.assertEqual(metrics["proof_rows"], 5)
        self.assertEqual(metrics["proof_matched"], 5)
        comparison = harness.build_comparison(
            raw, ledger, {"bank-on": partial_proof}, "d" * 64, ["bank-on"]
        )
        self.assertTrue(
            any("proof results match 5/10 findings" in note for note in comparison["notes"])
        )

    def test_unadjudicated_findings_are_counted_and_flagged(self):
        raw, ledger, _ = self.build_fixtures()
        for entry in ledger["entries"]:
            if entry["title"] == "t10":
                entry["label"] = None
        metrics = harness.compute_mode_metrics("bank-on", raw["bank-on"], ledger["entries"], None)
        self.assertEqual(metrics["unadjudicated"], 1)
        comparison = harness.build_comparison(raw, ledger, {}, "d" * 64, ["bank-on"])
        self.assertTrue(any("provisional" in n for n in comparison["notes"]))

    def test_invalid_ledger_label_is_rejected(self):
        raw, ledger, _ = self.build_fixtures()
        ledger["entries"][0]["label"] = "true"  # lowercase: outside vocabulary
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.json"
            write_json(path, ledger)
            with self.assertRaisesRegex(harness.UsageError, "allowed labels are TRUE, WEAK, FALSE"):
                harness.load_ledger(path)

    def test_missing_ledger_fails_with_guidance(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.UsageError, "no adjudication ledger"):
                harness.load_ledger(Path(tmp) / "ledger.json")


class BankVerificationTests(unittest.TestCase):
    def test_bank_off_leak_flags_run_invalid(self):
        pr = make_pr(1)
        raw = make_raw_mode(
            "bank-off",
            [make_record(pr, [make_finding(1, "t")], bank_assisted=True)],
        )
        self.assertTrue(raw["verification"]["bank_leak"])
        ledger = harness.build_ledger_template({"bank-off": raw}, "d" * 64, None)
        comparison = harness.build_comparison(
            {"bank-off": raw}, ledger, {}, "d" * 64, ["bank-off"]
        )
        self.assertTrue(any("INVALID" in note for note in comparison["notes"]))

    def test_bank_on_without_observed_assistance_reports_honestly(self):
        # zero observed assistance must be surfaced as a check-this note, not hidden
        pr = make_pr(1)
        original = harness.endpoint_submit
        harness.endpoint_submit = lambda base, key, payload, **kw: {
            "status": "completed",
            "bug_bank": {"assisted": False},
            "findings": [make_finding(1, "t")],
        }
        try:
            with tempfile.TemporaryDirectory() as tmp:
                result = harness.run_mode(
                    "bank-on", [pr], "endpoint", Path(tmp), "http://127.0.0.1:1",
                    None, 1, 900, None,
                )
        finally:
            harness.endpoint_submit = original
        self.assertEqual(result["verification"]["bank_assisted_prs"], 0)
        self.assertTrue(
            any("VERIFORGE_BUGBANK_ENABLED" in note for note in result["verification"]["notes"])
        )


class CombineAvailabilityTests(unittest.TestCase):
    def test_combine_probe_false_reports_unavailable(self):
        available, detail = harness.probe_combine("exit 3")
        self.assertFalse(available)
        self.assertIn("not detected", detail)
        self.assertIn("probe exited 3", detail)

    def test_combine_probe_missing_reports_reason(self):
        available, detail = harness.probe_combine(None)
        self.assertFalse(available)
        self.assertIn("--combine-probe", detail)

    def test_combine_probe_true(self):
        available, detail = harness.probe_combine("true")
        self.assertTrue(available)

    def test_combine_probe_timeout_is_unavailable(self):
        available, detail = harness.probe_combine("sleep 5", timeout=1)
        self.assertFalse(available)
        self.assertIn("timed out after 1s", detail)

    def test_combine_unavailable_is_reported_not_faked(self):
        raw = {}
        ledger = harness.build_ledger_template(raw, "d" * 64, None)
        comparison = harness.build_comparison(
            raw, ledger, {}, "d" * 64, ["combine"],
            unavailable={"combine": "combine glue (lanes 1-3) not detected: probe exited 1"},
        )
        self.assertEqual(comparison["modes"]["combine"]["status"], "unavailable")
        self.assertIn("lanes 1-3", comparison["modes"]["combine"]["reason"])
        markdown = harness.render_markdown(comparison)
        self.assertIn("not available", markdown)
        self.assertIn("lanes 1-3", markdown)


class ReportRenderingTests(unittest.TestCase):
    def test_markdown_table_carries_fixture_numbers(self):
        raw, ledger, proof_on = MetricsMathTests.build_fixtures()
        comparison = harness.build_comparison(
            raw, ledger, {"bank-on": proof_on}, "d" * 64, ["bank-on", "bank-off"],
        )
        markdown = harness.render_markdown(comparison)
        self.assertIn("| bank-on | 10 | 3 | 2 | 5 | 0 | 30.0% | 3 | 4 | 3 |", markdown)
        self.assertIn("| bank-off | 9 | 2 | 1 | 6 | 0 | 22.2% |", markdown)
        self.assertIn("n/a (proof not run)", markdown)
        self.assertIn("not to be tuned against", markdown)

    def test_markdown_marks_partial_and_failed_runs(self):
        pr = make_pr(1)
        raw_partial = make_raw_mode("bank-on", [make_record(pr, [make_finding(1, "t")])])
        raw_partial["status"] = "partial"
        raw_partial["errors"] = ["one PR failed"]
        raw_failed = make_raw_mode("bank-off", [make_record(pr, [], status="error", error="boom")])
        raw_failed["status"] = "failed"
        raw_failed["errors"] = ["boom"]
        raw = {"bank-on": raw_partial, "bank-off": raw_failed}
        ledger = harness.build_ledger_template(raw, "d" * 64, None)
        comparison = harness.build_comparison(raw, ledger, {}, "d" * 64, ["bank-on", "bank-off"])
        markdown = harness.render_markdown(comparison)
        self.assertIn("| bank-on (partial) |", markdown)
        self.assertIn("| bank-off (failed) |", markdown)
        self.assertTrue(any("run status partial" in n for n in comparison["notes"]))
        self.assertTrue(any("run status failed" in n for n in comparison["notes"]))


class RunFlowTests(unittest.TestCase):
    """Full `run` through the CLI driver with the mergevet binary faked out."""

    def fake_cli_review(self, repo_dir, base_url, api_key, mode, state):
        tail = repo_dir.name  # "<repo>-<number>"
        number = int(tail.rsplit("-", 1)[1])
        state["repo_dirs"].append(repo_dir)
        findings = []
        if number <= 2:
            findings = [make_finding(number, f"f{number}"), make_finding(number, f"g{number}")]
        else:
            findings = [make_finding(number, f"f{number}")]
        return {
            "status": "completed",
            "bug_bank": {"assisted": False},
            "findings": findings,
        }

    def test_run_cli_driver_end_to_end(self):
        original = harness.cli_review
        state = {"repo_dirs": []}
        harness.cli_review = lambda repo_dir, base_url, api_key, mode, wait_seconds: self.fake_cli_review(
            repo_dir, base_url, api_key, mode, state
        )
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                prs = [make_pr(i) for i in range(1, 21)]
                # PR 20: head equals base while the patch still declares an
                # old->new change - a contradicting fixture must fail that
                # PR, not report a clean zero-finding review.
                prs[19]["files"][0]["content"] = prs[19]["files"][0]["base_content"]
                pr_set = write_json(tmp / "pr-set.json", prs)
                work = tmp / "work"
                code = harness.main([
                    "run", "--modes", "bank-on,bank-off", "--driver", "cli",
                    "--work-dir", str(work), "--pr-set", str(pr_set),
                    "--workers", "1", "--base-url", "http://127.0.0.1:1",
                    "--allow-shared-server",
                ])
                self.assertEqual(code, 1)  # partial: PR 20 errored in both modes
                raw_on = json.loads((work / "raw" / "bank-on.json").read_text())
                self.assertEqual(raw_on["status"], "partial")
                self.assertEqual(len(raw_on["prs"]), 20)
                self.assertEqual(raw_on["verification"]["bank_observable_prs"], 19)
                pr20 = next(r for r in raw_on["prs"] if r["number"] == 20)
                self.assertEqual(pr20["status"], "error")
                self.assertIn("contradicts", pr20["error"])
                findings_total = sum(len(r["findings"]) for r in raw_on["prs"])
                self.assertEqual(findings_total, 21)  # 2 PRs x2 + 17 x1 + 1 errored
                self.assertTrue(
                    any("contradicts" in e for e in raw_on["errors"]),
                    raw_on["errors"],
                )
                ledger = json.loads((work / "ledger.json").read_text())
                self.assertEqual(len(ledger["entries"]), 42)  # 21 findings x 2 modes
                self.assertTrue(all(e["label"] is None for e in ledger["entries"]))
                self.assertTrue((work / "comparison.json").exists())
                self.assertTrue((work / "comparison.md").exists())
                # staged worktree really materialized base->head content
                repo_dir = state["repo_dirs"][0]
                staged = subprocess_git_diff_cached(repo_dir)
                self.assertIn("-old", staged)
                self.assertIn("+new", staged)
        finally:
            harness.cli_review = original

    def test_run_combine_without_probe_is_honest(self):
        original = harness.cli_review
        harness.cli_review = lambda *a, **k: {"status": "completed", "findings": []}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
                work = tmp / "work"
                code = harness.main([
                    "run", "--modes", "combine", "--driver", "cli",
                    "--work-dir", str(work), "--pr-set", str(pr_set), "--workers", "1",
                ])
                self.assertEqual(code, 3)  # mode unavailable, reported honestly
                raw = json.loads((work / "raw" / "combine.json").read_text())
                self.assertEqual(raw["status"], "unavailable")
                self.assertIn("lanes 1-3", raw["reason"])
                comparison = json.loads((work / "comparison.json").read_text())
                self.assertEqual(comparison["modes"]["combine"]["status"], "unavailable")
        finally:
            harness.cli_review = original

    def test_run_pr_error_is_partial_not_fake_success(self):
        def flaky(repo_dir, base_url, api_key, mode, wait_seconds):
            number = int(repo_dir.name.rsplit("-", 1)[1])
            if number == 7:
                raise harness.RunError("mergevet review failed (exit 2): boom")
            findings = [make_finding(number, f"f{number}")]
            return {"status": "completed", "findings": findings}

        original = harness.cli_review
        harness.cli_review = flaky
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
                work = tmp / "work"
                code = harness.main([
                    "run", "--modes", "bank-off", "--driver", "cli",
                    "--work-dir", str(work), "--pr-set", str(pr_set),
                    "--workers", "1", "--base-url", "http://127.0.0.1:1",
                ])
                self.assertEqual(code, 1)  # partial run reports failure
                raw = json.loads((work / "raw" / "bank-off.json").read_text())
                self.assertEqual(raw["status"], "partial")
                self.assertEqual(len(raw["errors"]), 1)
                self.assertIn("boom", raw["errors"][0])
        finally:
            harness.cli_review = original

    def test_run_refuses_existing_ledger_from_other_pr_set(self):
        original = harness.cli_review
        harness.cli_review = lambda *a, **k: {"status": "completed", "findings": []}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
                work = tmp / "work"
                ledger = harness.build_ledger_template({}, "d" * 64, None)
                write_json(work / "ledger.json", ledger)
                code = harness.main([
                    "run", "--modes", "combine", "--driver", "cli",
                    "--work-dir", str(work), "--pr-set", str(pr_set), "--workers", "1",
                ])
                self.assertEqual(code, 2)
                stored = json.loads((work / "ledger.json").read_text())
                self.assertEqual(stored["pr_set_digest"], "d" * 64)  # untouched
        finally:
            harness.cli_review = original

    def test_shared_bank_server_is_refused_unless_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            base = [
                "run", "--modes", "bank-on,bank-off", "--driver", "endpoint",
                "--work-dir", str(work), "--pr-set", str(pr_set),
                "--base-url", "http://127.0.0.1:8080", "--dry-run",
            ]
            code = harness.main(base)
            self.assertEqual(code, 2)  # one server cannot be bank-on AND bank-off
            self.assertFalse(work.exists())
            # cosmetic URL differences still name the same endpoint
            for urls in (
                "bank-on=http://127.0.0.1:8080/,bank-off=http://127.0.0.1:8080",
                "bank-on=http://127.0.0.1:80,bank-off=http://127.0.0.1",
                "bank-on=http://LOCALHOST:8080,bank-off=http://localhost:8080/",
            ):
                code = harness.main([
                    "run", "--modes", "bank-on,bank-off", "--driver", "endpoint",
                    "--work-dir", str(work), "--pr-set", str(pr_set), "--dry-run",
                    "--mode-base-urls", urls,
                ])
                self.assertEqual(code, 2, urls)
            self.assertFalse(work.exists())
            code = harness.main(base + ["--allow-shared-server"])
            self.assertEqual(code, 0)  # explicit override is accepted
            code = harness.main([
                "run", "--modes", "bank-on,bank-off", "--driver", "endpoint",
                "--work-dir", str(work), "--pr-set", str(pr_set), "--dry-run",
                "--mode-base-urls",
                "bank-on=http://127.0.0.1:8080,bank-off=http://127.0.0.1:8081",
            ])
            self.assertEqual(code, 0)  # two servers are the valid configuration

    def test_mode_base_urls_rejects_unknown_or_unused_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            for urls in (
                "bogus=http://127.0.0.1:1",
                "combine=http://127.0.0.1:1",  # not in --modes bank-off
            ):
                code = harness.main([
                    "run", "--modes", "bank-off", "--driver", "endpoint",
                    "--work-dir", str(work), "--pr-set", str(pr_set), "--dry-run",
                    "--mode-base-urls", urls,
                ])
                self.assertEqual(code, 2, urls)

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            code = harness.main([
                "run", "--modes", "bank-off", "--driver", "endpoint",
                "--work-dir", str(work), "--pr-set", str(pr_set),
                "--base-url", "http://127.0.0.1:1", "--dry-run",
            ])
            self.assertEqual(code, 0)
            self.assertEqual(list(work.glob("*")), [])  # nothing written, digest untouched

    def test_bad_mode_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            code = harness.main([
                "run", "--modes", "bogus", "--work-dir", str(work),
                "--pr-set", str(pr_set), "--dry-run",
            ])
            self.assertEqual(code, 2)  # usage error
            self.assertFalse(work.exists())  # no digest marker before validation


class ReportCommandTests(unittest.TestCase):
    def test_report_json_output_and_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            raw = make_raw_mode(
                "bank-off", [make_record(make_pr(1), [make_finding(1, "t")])]
            )
            write_json(work / "raw" / "bank-off.json", raw)
            ledger = harness.build_ledger_template(
                {"bank-off": raw}, digest_of(pr_set), None
            )
            label_ledger(ledger, "bank-off", {"t": "TRUE"})
            write_json(work / "ledger.json", ledger)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = harness.main([
                    "report", "--modes", "bank-off", "--work-dir", str(work),
                    "--pr-set", str(pr_set), "--json",
                ])
            self.assertEqual(code, 0)
            comparison = json.loads(stdout.getvalue())
            self.assertEqual(comparison["modes"]["bank-off"]["precision_pct"], 100.0)
            self.assertEqual(comparison["modes"]["bank-off"]["findings"], 1)

    def test_report_invalid_run_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            leaked = make_raw_mode(
                "bank-off",
                [make_record(make_pr(1), [make_finding(1, "t")], bank_assisted=True)],
            )
            write_json(work / "raw" / "bank-off.json", leaked)
            ledger = harness.build_ledger_template(
                {"bank-off": leaked}, digest_of(pr_set), None
            )
            write_json(work / "ledger.json", ledger)
            code = harness.main([
                "report", "--modes", "bank-off", "--work-dir", str(work),
                "--pr-set", str(pr_set), "--json",
            ])
            self.assertEqual(code, 1)  # report written, but the run was invalid

    def test_report_missing_mode_exit_3(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            ledger = harness.build_ledger_template({}, digest_of(pr_set), None)
            write_json(work / "ledger.json", ledger)
            code = harness.main([
                "report", "--modes", "bank-on,bank-off,combine", "--work-dir", str(work),
                "--pr-set", str(pr_set), "--json",
            ])
            self.assertEqual(code, 3)

    def test_report_refuses_work_dir_frozen_for_other_pr_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            raw = make_raw_mode(
                "bank-off", [make_record(make_pr(1), [make_finding(1, "t")])]
            )
            write_json(work / "raw" / "bank-off.json", raw)
            ledger = harness.build_ledger_template(
                {"bank-off": raw}, digest_of(pr_set), None
            )
            write_json(work / "ledger.json", ledger)
            (work / "pr-set-digest.txt").write_text("e" * 64 + "\n", encoding="utf-8")
            code = harness.main([
                "report", "--modes", "bank-off", "--work-dir", str(work),
                "--pr-set", str(pr_set), "--json",
            ])
            self.assertEqual(code, 2)  # raw results belong to another frozen set

    def test_report_refuses_ledger_adjudicated_for_other_pr_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            raw = make_raw_mode(
                "bank-off", [make_record(make_pr(1), [make_finding(1, "t")])]
            )
            write_json(work / "raw" / "bank-off.json", raw)
            ledger = harness.build_ledger_template({"bank-off": raw}, "d" * 64, None)
            write_json(work / "ledger.json", ledger)
            code = harness.main([
                "report", "--modes", "bank-off", "--work-dir", str(work),
                "--pr-set", str(pr_set), "--json",
            ])
            self.assertEqual(code, 2)

    def test_report_creates_missing_output_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            raw = make_raw_mode(
                "bank-off", [make_record(make_pr(1), [make_finding(1, "t")])]
            )
            write_json(work / "raw" / "bank-off.json", raw)
            ledger = harness.build_ledger_template(
                {"bank-off": raw}, digest_of(pr_set), None
            )
            label_ledger(ledger, "bank-off", {"t": "TRUE"})
            write_json(work / "ledger.json", ledger)
            out_json = tmp / "out" / "json" / "comparison.json"
            out_md = tmp / "out" / "md" / "comparison.md"
            code = harness.main([
                "report", "--modes", "bank-off", "--work-dir", str(work),
                "--pr-set", str(pr_set), "--out-json", str(out_json),
                "--out-md", str(out_md),
            ])
            self.assertEqual(code, 0)
            self.assertTrue(out_json.exists())
            self.assertTrue(out_md.exists())


class LedgerCommandTests(unittest.TestCase):
    def test_ledger_skips_unavailable_raw_and_keeps_other_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            digest = digest_of(pr_set)
            work = tmp / "work"
            raw = make_raw_mode(
                "bank-on", [make_record(make_pr(1), [make_finding(1, "t")])]
            )
            write_json(work / "raw" / "bank-on.json", raw)
            write_json(
                work / "raw" / "combine.json",
                {"mode": "combine", "status": "unavailable", "reason": "lanes 1-3 glue"},
            )
            previous = harness.build_ledger_template({"bank-on": raw}, digest, None)
            combine_entry = {"mode": "combine", "repo": "acme/widget", "number": 1,
                             "file": "pkg/file1.go", "line": 7, "title": "c1",
                             "label": "TRUE", "note": "", "adjudicated_by": ""}
            previous["entries"].append(combine_entry)
            write_json(work / "ledger.json", previous)
            code = harness.main([
                "ledger", "--modes", "bank-on,combine", "--work-dir", str(work),
                "--pr-set", str(pr_set),
            ])
            self.assertEqual(code, 0)
            ledger = json.loads((work / "ledger.json").read_text())
            keys = [harness._entry_key(e) for e in ledger["entries"]]
            self.assertEqual(set(e["mode"] for e in ledger["entries"]), {"bank-on", "combine"})
            self.assertIn(harness._entry_key(combine_entry), keys)
            combine = next(e for e in ledger["entries"] if e["mode"] == "combine")
            self.assertEqual(combine["label"], "TRUE")

    def test_ledger_with_only_unavailable_raw_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            write_json(
                work / "raw" / "combine.json",
                {"mode": "combine", "status": "unavailable", "reason": "lanes 1-3 glue"},
            )
            code = harness.main([
                "ledger", "--modes", "combine", "--work-dir", str(work),
                "--pr-set", str(pr_set),
            ])
            self.assertEqual(code, 1)
            self.assertFalse((work / "ledger.json").exists())

    def test_ledger_refuses_existing_ledger_from_other_pr_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            work = tmp / "work"
            raw = make_raw_mode(
                "bank-on", [make_record(make_pr(1), [make_finding(1, "t")])]
            )
            write_json(work / "raw" / "bank-on.json", raw)
            stale = harness.build_ledger_template({"bank-on": raw}, "d" * 64, None)
            write_json(work / "ledger.json", stale)
            code = harness.main([
                "ledger", "--modes", "bank-on", "--work-dir", str(work),
                "--pr-set", str(pr_set),
            ])
            self.assertEqual(code, 2)
            stored = json.loads((work / "ledger.json").read_text())
            self.assertEqual(stored["pr_set_digest"], "d" * 64)  # untouched



class Round2FixTests(unittest.TestCase):
    """Regression tests for the round-2 review findings."""

    def test_failed_pr_rerun_preserves_ledger_entries(self):
        prs = [make_pr(i) for i in range(1, 21)]
        digest = "d" * 64
        raw1 = make_raw_mode("bank-on", [make_record(pr, [make_finding(i, f"t{i}")]) for i, pr in enumerate(prs, 1)])
        existing = harness.build_ledger_template({"bank-on": raw1}, digest, None)
        for entry in existing["entries"]:
            entry["label"] = "TRUE"
            entry["adjudicated_by"] = "human"
        # rerun: PR 5 fails, others still report their finding
        records2 = []
        for i, pr in enumerate(prs, 1):
            records2.append(
                make_record(pr, [], status="error", error="boom")
                if i == 5
                else make_record(pr, [make_finding(i, f"t{i}")])
            )
        raw2 = make_raw_mode("bank-on", records2)
        rebuilt = harness.build_ledger_template({"bank-on": raw2}, digest, existing)
        keys = {(e["repo"], e["number"], e["title"]) for e in rebuilt["entries"]}
        # failed PR keeps its adjudication
        self.assertIn(("acme/widget", 5, "t5"), keys)
        e5 = next(e for e in rebuilt["entries"] if e["number"] == 5)
        self.assertEqual(e5["label"], "TRUE")
        # completed PR that no longer reports a finding is still dropped
        records3 = [make_record(pr, []) for pr in prs]
        raw3 = make_raw_mode("bank-on", records3)
        rebuilt3 = harness.build_ledger_template({"bank-on": raw3}, digest, existing)
        self.assertEqual(
            [e for e in rebuilt3["entries"] if e["mode"] == "bank-on" and e["label"]], []
        )

    def test_modified_file_without_content_is_reconstructed_from_patch(self):
        pr = make_pr(1)
        pr["files"][0]["content"] = None
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            warnings = harness.materialize_pr_worktree(pr, target)
            self.assertTrue(any("reconstructed" in w for w in warnings))
            staged = (target / "pkg" / "file1.go").read_text()
            self.assertEqual(staged, "new\n")

    def test_modified_file_without_any_snapshot_is_an_error(self):
        pr = make_pr(1)
        pr["files"][0]["content"] = None
        pr["files"][0]["patch"] = None
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "no content"):
                harness.materialize_pr_worktree(pr, Path(tmp) / "repo")

    def test_partial_patch_is_not_spliced(self):
        # A patch starting after line 1 covers unknown surrounding content;
        # splicing it would fabricate code, so this must error instead.
        pr = make_pr(1)
        pr["files"][0]["content"] = None
        pr["files"][0]["patch"] = "@@ -5,2 +5,2 @@\n-old\n+new"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "usable patch"):
                harness.materialize_pr_worktree(pr, Path(tmp) / "repo")

    def test_cli_driver_honours_wait_seconds(self):
        seen = {}
        original = harness.cli_review

        def spy(repo_dir, base_url, api_key, mode, wait_seconds):
            seen["wait"] = wait_seconds
            return {"status": "completed", "findings": []}

        harness.cli_review = spy
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
                code = harness.main([
                    "run", "--modes", "bank-on", "--driver", "cli",
                    "--work-dir", str(tmp / "work"), "--pr-set", str(pr_set),
                    "--workers", "1", "--base-url", "http://127.0.0.1:1",
                    "--wait-seconds", "30",
                ])
                self.assertEqual(code, 0)
                self.assertEqual(seen["wait"], 30)
        finally:
            harness.cli_review = original

    def test_verification_notes_reach_the_comparison_notes(self):
        prs = [make_pr(i) for i in range(1, 21)]
        digest = "d" * 64
        records = [make_record(pr, [make_finding(i, f"t{i}")]) for i, pr in enumerate(prs, 1)]
        raw = make_raw_mode("bank-on", records)
        # bank-on with zero observed assistance emits a check-instruction note
        for r in raw["prs"]:
            r["bank_assisted"] = False
        raw["verification"]["notes"].append("no response reported bug-bank assistance")
        comparison = harness.build_comparison(
            {"bank-on": raw}, harness.build_ledger_template({"bank-on": raw}, digest, None),
            {}, digest, ["bank-on"],
        )
        self.assertTrue(
            any("no response reported bug-bank assistance" in n for n in comparison["notes"]),
            comparison["notes"],
        )

    def test_proof_results_without_source_field_are_detected(self):
        prs = [make_pr(i) for i in range(1, 21)]
        digest = "d" * 64
        records = [make_record(pr, [make_finding(i, f"t{i}")]) for i, pr in enumerate(prs, 1)]
        raw = make_raw_mode("bank-on", records)
        ledger = harness.build_ledger_template({"bank-on": raw}, digest, None)
        for entry in ledger["entries"]:
            entry["label"] = "TRUE"
        # proof file with matching results but NO `source` field
        proof = {"results": [proof_item(1, "t1", True)]}
        comparison = harness.build_comparison(
            {"bank-on": raw}, ledger, {"bank-on": proof}, digest, ["bank-on"],
        )
        self.assertFalse(
            any("no proof results supplied" in n for n in comparison["notes"]),
            comparison["notes"],
        )
        self.assertEqual(comparison["modes"]["bank-on"]["strict_true"], 1)

    def test_proof_results_instruction_names_the_mode(self):
        prs = [make_pr(i) for i in range(1, 21)]
        digest = "d" * 64
        records = [make_record(pr, [make_finding(i, f"t{i}")]) for i, pr in enumerate(prs, 1)]
        raw = make_raw_mode("bank-on", records)
        comparison = harness.build_comparison(
            {"bank-on": raw}, harness.build_ledger_template({"bank-on": raw}, digest, None),
            {}, digest, ["bank-on"],
        )
        self.assertTrue(
            any("--proof-results bank-on=PATH" in n for n in comparison["notes"]),
            comparison["notes"],
        )

    def test_non_object_review_response_is_a_run_error(self):
        # A valid-JSON non-object (null, [], a string) must fail the one PR,
        # not abort the whole mode with AttributeError.
        for body in ("null", "[]", '"ok"', "42"):
            with self.assertRaisesRegex(harness.RunError, "not an object"):
                harness._review_response(json.loads(body), "test", body)

    def test_existing_file_without_base_content_is_reconstructed_or_errors(self):
        # Modified file with head content but no base: reconstruct the base
        # side from a whole-file patch; otherwise the CLI would review a
        # full addition.
        pr = make_pr(1)
        pr["files"][0]["base_content"] = None
        pr["files"][0]["patch"] = "@@ -1,1 +1,1 @@\n-old\n+new"
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            harness.materialize_pr_worktree(pr, target)
            # staged diff must be a modification, not an addition
            self.assertEqual(subprocess_git_diff_cached(target).count("+new"), 1)
            self.assertIn("-old", subprocess_git_diff_cached(target))

        pr2 = make_pr(2)
        pr2["files"][0]["base_content"] = None
        pr2["files"][0]["patch"] = "@@ -5,2 +5,2 @@\n-old\n+new"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "no base_content"):
                harness.materialize_pr_worktree(pr2, Path(tmp) / "repo2")

    def test_removed_file_without_base_content_errors(self):
        pr = make_pr(1)
        pr["files"][0]["status"] = "removed"
        pr["files"][0]["base_content"] = None
        pr["files"][0]["content"] = None
        pr["files"][0]["patch"] = None
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "no base_content"):
                harness.materialize_pr_worktree(pr, Path(tmp) / "repo")

    def test_first_line_hunk_that_omits_the_suffix_is_rejected(self):
        # base 'old\nkeep\n' with patch replacing only line 1: the hunk
        # starts at line 1 but does not reach the file end, so reconstruction
        # would silently delete 'keep'.
        self.assertIsNone(harness._head_content_from_patch("@@ -1 +1 @@\n-old\n+new\n@@ -2,1 +2,1 @@\n-keep\n+keep2\n"))
        self.assertIsNone(harness._head_content_from_patch("@@ -1,2 +1,1 @@\n-old\n-keep\n+new\n+tail\n"))
        # declared new count not reached by the body
        self.assertIsNone(harness._head_content_from_patch("@@ -1,1 +1,2 @@\n-old\n+new\n"))

    def test_unmaterializable_added_file_fails_the_pr(self):
        # An added file with no content and an unusable patch must error, not
        # warn-and-skip into a clean review.
        pr = make_pr(1)
        pr["files"][0]["status"] = "added"
        pr["files"][0]["base_content"] = None
        pr["files"][0]["content"] = None
        pr["files"][0]["patch"] = "@@ -5,2 +5,2 @@\n-x\n+y"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "no content or usable patch"):
                harness.materialize_pr_worktree(pr, Path(tmp) / "repo")


    def test_git_metadata_paths_are_rejected(self) -> None:
        # An imported fixture can install a Git clean filter via .git/config
        # and have it executed by the final `git add`.
        pr = make_pr(1)
        pr["files"].append(
            {"path": ".git/config", "patch": None,
             "content": '[filter "x"]\nclean=touch pwned\n',
             "base_content": None, "status": "added"}
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "Git metadata"):
                harness.materialize_pr_worktree(pr, Path(tmp) / "repo")

    def test_head_reconstruction_requires_the_patch_to_match_the_base(self) -> None:
        # base "old\nkeep\n" with a patch that only rewrites line 1: the
        # hunk is internally complete but omits the trailing file content,
        # so reconstruction would silently delete "keep".
        self.assertIsNone(
            harness._head_content_from_patch("@@ -1 +1 @@\n-old\n+new\n", "old\nkeep\n")
        )
        # a whole-file patch whose old side matches the base reconstructs
        self.assertEqual(
            harness._head_content_from_patch("@@ -1,2 +1,2 @@\n-old\n-keep\n+new\n+x\n", "old\nkeep\n"),
            "new\nx\n",
        )

    def test_cross_origin_redirect_is_refused(self) -> None:
        # urllib forwards Authorization to redirect targets; a redirect away
        # from the configured origin must fail instead of leaking the key.
        class RedirectServer(BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(302)
                self.send_header("Location", "http://evil.example.com/steal")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectServer)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            with self.assertRaisesRegex(Exception, "refusing redirect"):
                harness.endpoint_submit(url, "secret-key", {"diff": "d"}, poll_seconds=0)
        finally:
            server.shutdown()
            server.server_close()

    def test_dry_run_does_not_execute_the_probe(self) -> None:
        executed = []
        original = harness.probe_combine

        def spy(command, timeout=60):
            executed.append(command)
            return True, "ok"

        harness.probe_combine = spy
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
                code = harness.main([
                    "run", "--modes", "combine", "--work-dir", str(tmp / "work"),
                    "--pr-set", str(pr_set), "--workers", "1",
                    "--base-url", "http://127.0.0.1:1",
                    "--combine-probe", "echo probe-ran",
                    "--dry-run",
                ])
                self.assertEqual(code, 0)
                self.assertEqual(executed, [])
        finally:
            harness.probe_combine = original


    def test_file_to_directory_transition_materializes(self) -> None:
        # A PR can delete pkg/item.txt and add a regular file named pkg.
        pr = make_pr(1)
        pr["files"] = [
            {"path": "pkg/item.txt", "patch": None, "content": None,
             "base_content": "data\n", "status": "removed"},
            {"path": "pkg", "patch": None, "content": "loader\n",
             "base_content": None, "status": "added"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            harness.materialize_pr_worktree(pr, target)
            self.assertTrue((target / "pkg").is_file())
            self.assertEqual((target / "pkg").read_text(), "loader\n")

    def test_directory_to_file_transition_materializes(self) -> None:
        pr = make_pr(1)
        pr["files"] = [
            {"path": "pkg", "patch": None, "content": "loader\n",
             "base_content": None, "status": "added"},
            {"path": "pkg/inner.txt", "patch": None, "content": None,
             "base_content": "data\n", "status": "removed"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            harness.materialize_pr_worktree(pr, target)
            self.assertTrue((target / "pkg").is_file())

    def test_reconstruction_preserves_missing_trailing_newline(self) -> None:
        self.assertEqual(
            harness._head_content_from_patch("@@ -1,1 +1,1 @@\n-old\n+new\n\\ No newline at end of file\n"),
            "new",
        )
        self.assertEqual(
            harness._base_content_from_patch("@@ -1,1 +1,1 @@\n-old\n+new\n\\ No newline at end of file\n", True),
            "old",
        )

    def test_malformed_findings_fail_the_pr_not_the_mode(self) -> None:
        original = harness.cli_review

        def bad(repo_dir, base_url, api_key, mode, wait_seconds):
            return {"status": "completed", "findings": [None]}

        harness.cli_review = bad
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
                code = harness.main([
                    "run", "--modes", "bank-off", "--driver", "cli",
                    "--work-dir", str(tmp / "work"), "--pr-set", str(pr_set),
                    "--workers", "1", "--base-url", "http://127.0.0.1:1",
                ])
                self.assertEqual(code, 1)
                raw = json.loads((tmp / "work" / "raw" / "bank-off.json").read_text())
                self.assertEqual(raw["status"], "failed")
                self.assertTrue(all(r["status"] == "error" for r in raw["prs"]))
                self.assertTrue(all("not an object" in (r["error"] or "") for r in raw["prs"]))
        finally:
            harness.cli_review = original

    def test_patch_contradicting_head_snapshot_fails_the_pr(self) -> None:
        # head content present but different from what the whole-file patch
        # implies: the fixture mis-describes the PR.
        pr = make_pr(1)
        pr["files"][0]["content"] = "totally different\n"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "contradicts"):
                harness.materialize_pr_worktree(pr, Path(tmp) / "repo")


    def test_removals_reach_the_staged_diff(self) -> None:
        # A deletion must appear in the staged diff: the file exists in the
        # base commit and is unlinked afterwards.
        pr = make_pr(1)
        pr["files"][0]["status"] = "removed"
        pr["files"][0]["content"] = None
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            harness.materialize_pr_worktree(pr, target)
            staged = subprocess_git_diff_cached(target)
            self.assertIn("--- a/pkg/file1.go", staged)
            self.assertIn("deleted file mode", staged)

    def test_deletion_only_pr_is_not_clean(self) -> None:
        original = harness.cli_review
        harness.cli_review = lambda *a, **k: {"status": "completed", "findings": []}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                prs = [make_pr(i) for i in range(1, 21)]
                for pr in prs:
                    pr["files"][0]["status"] = "removed"
                    pr["files"][0]["content"] = None
                pr_set = write_json(tmp / "pr-set.json", prs)
                code = harness.main([
                    "run", "--modes", "bank-off", "--driver", "cli",
                    "--work-dir", str(tmp / "work"), "--pr-set", str(pr_set),
                    "--workers", "1", "--base-url", "http://127.0.0.1:1",
                ])
                self.assertEqual(code, 0)
                raw = json.loads((tmp / "work" / "raw" / "bank-off.json").read_text())
                self.assertEqual(raw["status"], "ran")
                self.assertEqual(len(raw["errors"]), 0)
        finally:
            harness.cli_review = original

    def test_reconstructed_base_must_imply_the_supplied_head(self) -> None:
        # head content "new\nkeep\n" with a patch that only rewrites line 1
        # and no base snapshot: the patch cannot explain the file.
        pr = make_pr(1)
        pr["files"][0]["base_content"] = None
        pr["files"][0]["content"] = "new\nkeep\n"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(harness.RunError, "cannot describe"):
                harness.materialize_pr_worktree(pr, Path(tmp) / "repo")

    def test_combine_and_bank_on_refuse_a_shared_server(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr_set = write_json(tmp / "pr-set.json", [make_pr(i) for i in range(1, 21)])
            code = harness.main([
                "run", "--modes", "bank-on,combine", "--work-dir", str(tmp / "work"),
                "--pr-set", str(pr_set), "--workers", "1",
                "--base-url", "http://127.0.0.1:1",
            ])
            self.assertEqual(code, 2)


def subprocess_git_diff_cached(repo_dir: Path) -> str:
    completed = subprocess.run(
        ["git", "diff", "--cached"], cwd=repo_dir, capture_output=True, text=True, check=True
    )
    return completed.stdout


if __name__ == "__main__":
    unittest.main()

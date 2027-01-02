"""Tests for combine-mode wiring: repo context, static analysis, hard prompt, verifier.

The combine stages are opt-in (MERGEVET_AI_COMBINE) and every stage must
fail soft: an error in one stage degrades to the previous behaviour, never
a failed review.
"""

import os
import sys
import unittest
from unittest import mock

from review_pipeline import ReviewPipeline

import combine_mode

DIFF = (
    "diff --git a/pkg/pay.go b/pkg/pay.go\n"
    "--- a/pkg/pay.go\n"
    "+++ b/pkg/pay.go\n"
    "@@ -1,1 +1,2 @@\n"
    " package pay\n"
    "+f, err := os.Create(u.Path)\n"
)


def _repo_with_pkg(root: str) -> None:
    os.makedirs(os.path.join(root, "pkg"), exist_ok=True)
    with open(os.path.join(root, "pkg", "pay.go"), "w", encoding="utf-8") as handle:
        handle.write("package pay\n\nfunc Pay() error {\n\tf, err := os.Create(u.Path)\n\treturn err\n}\n")


class CombineFlagTests(unittest.TestCase):
    def test_off_by_default(self) -> None:
        self.assertFalse(combine_mode.combine_enabled({}))

    def test_on_and_off_values(self) -> None:
        for value in ("1", "true", "YES", "on"):
            self.assertTrue(combine_mode.combine_enabled({"MERGEVET_AI_COMBINE": value}))
        for value in ("", "0", "false", "no", "off", "maybe"):
            self.assertFalse(combine_mode.combine_enabled({"MERGEVET_AI_COMBINE": value}))


class PrepareJobTests(unittest.TestCase):
    def test_off_returns_job_unchanged(self) -> None:
        job = {"contents": [{"path": "a.go", "content": "x"}], "diff_context": DIFF}
        prepared, meta = combine_mode.prepare_job(job, {})
        self.assertEqual(prepared, job)
        self.assertEqual(meta, {"combine": "off"})

    def test_repo_context_snippets_attached_when_checkout_present(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            _repo_with_pkg(tmp)
            job = {"contents": [{"path": "pkg/pay.go", "content": "package pay\n"}], "diff_context": DIFF}
            env = {"MERGEVET_AI_COMBINE": "1", "MERGEVET_AI_REPO_ROOT": tmp}
            prepared, meta = combine_mode.prepare_job(job, env)
            self.assertEqual(meta["repo_context"], "ready")
            self.assertGreaterEqual(meta["snippets"], 1)
            context = prepared.get("context_files") or []
            self.assertTrue(
                any(item["path"].endswith("pay.go") for item in context),
                [item["path"] for item in context],
            )
            self.assertIn("hard_prompt", meta)

    def test_no_repo_root_is_honest(self) -> None:
        job = {"contents": [{"path": "a.go", "content": "x"}], "diff_context": DIFF}
        env = {"MERGEVET_AI_COMBINE": "1"}
        prepared, meta = combine_mode.prepare_job(job, env)
        self.assertEqual(meta["repo_context"], "no_root")
        self.assertNotIn("context_files", prepared)

    def test_caller_supplied_context_files_win(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            _repo_with_pkg(tmp)
            job = {
                "contents": [{"path": "pkg/pay.go", "content": "package pay\n"}],
                "diff_context": DIFF,
                "context_files": [{"path": "own.go", "content": "caller supplied\n"}],
            }
            env = {"MERGEVET_AI_COMBINE": "1", "MERGEVET_AI_REPO_ROOT": tmp}
            prepared, meta = combine_mode.prepare_job(job, env)
            self.assertEqual(meta["repo_context"], "caller_context_present")
            self.assertEqual(prepared["context_files"], [{"path": "own.go", "content": "caller supplied\n"}])

    def test_hard_prompt_built(self) -> None:
        job = {"contents": [{"path": "a.go", "content": "x"}], "diff_context": DIFF}
        prepared, meta = combine_mode.prepare_job(job, {"MERGEVET_AI_COMBINE": "1"})
        self.assertEqual(meta["hard_prompt"], "built")
        prompt = prepared.get("combine_prompt")
        self.assertIsInstance(prompt, str)
        self.assertIn("PULL-REQUEST DIFF", prompt)

    def test_missing_root_fails_soft_with_no_snippets(self) -> None:
        # A missing checkout is fail-soft (repo-context warning, no
        # snippets), never a failed review.
        job = {"contents": [{"path": "a.go", "content": "x"}], "diff_context": DIFF}
        env = {"MERGEVET_AI_COMBINE": "1", "MERGEVET_AI_REPO_ROOT": "/nonexistent-root-xyz"}
        prepared, meta = combine_mode.prepare_job(job, env)
        self.assertNotIn("context_files", prepared)
        self.assertIn("warnings", meta)

    def test_repo_context_stage_can_be_disabled_alone(self) -> None:
        job = {"contents": [{"path": "a.go", "content": "x"}], "diff_context": DIFF}
        env = {
            "MERGEVET_AI_COMBINE": "1",
            "MERGEVET_AI_COMBINE_REPO_CONTEXT": "0",
        }
        prepared, meta = combine_mode.prepare_job(job, env)
        self.assertEqual(meta["repo_context"], "skipped")


class FinalizeTests(unittest.TestCase):
    TRUE_FINDING = {
        "severity": "high",
        "file": "pkg/pay.go",
        "line": 2,
        "title": "Pay writes user data outside the payments directory",
        "evidence": 'The new code opens an attacker-chosen path: "f, err := os.Create(u.Path)".',
        "reproduction": "Call Pay with Path '../../etc/cron.d/evil'; the file lands outside.",
        "validated": True,
    }

    def test_off_passthrough(self) -> None:
        findings = [dict(self.TRUE_FINDING)]
        meta: dict = {}
        out = combine_mode.finalize_result({"diff_context": DIFF}, findings, meta, {})
        self.assertEqual(out, findings)
        self.assertEqual(meta, {})

    def test_true_finding_kept_and_weak_rejected(self) -> None:
        weak = {
            "severity": "medium",
            "file": "pkg/pay.go",
            "line": 2,
            "title": "Possible issue",
            "evidence": "might potentially be a problem",
            "validated": True,
        }
        meta: dict = {}
        out = combine_mode.finalize_result(
            {"diff_context": DIFF}, [dict(self.TRUE_FINDING), weak], meta, {"MERGEVET_AI_COMBINE": "1"}
        )
        self.assertEqual(meta["verification"], "ran")
        self.assertEqual(meta["kept"], 1)
        self.assertGreaterEqual(meta["rejected"], 1)
        self.assertEqual([f["title"] for f in out], [self.TRUE_FINDING["title"]])

    def test_static_hint_added_and_verifier_applied(self) -> None:
        env = {
            "MERGEVET_AI_COMBINE": "1",
            "MERGEVET_AI_COMBINE_STATIC_ANALYSIS": "1",
        }
        # A ruff finding on the changed line.
        fake = {
            "findings": [
                {
                    "severity": "medium",
                    "file": "pkg/pay.go",
                    "line": 2,
                    "title": "F401",
                    "evidence": "os imported but unused",
                    "tool": "ruff",
                    "code": "F401",
                }
            ],
            "available": ["ruff"],
            "missing": [],
            "ran": ["ruff"],
            "failed": [],
            "suppressed": 0,
            "deduped": 0,
            "capped": False,
            "changed_files": ["pay.go"],
        }
        with mock.patch("static_analysis.run_static_analysis", return_value=fake):
            meta: dict = {}
            out = combine_mode.finalize_result(
                {"diff_context": DIFF}, [dict(self.TRUE_FINDING)], meta, env
            )
        self.assertEqual(meta["static_analysis"], "ran")
        self.assertEqual(meta["findings"], 1)
        # The verifier runs on the merged set; the true finding survives.
        self.assertEqual(meta["kept"], 1)
        self.assertEqual(out[0]["title"], self.TRUE_FINDING["title"])

    def test_static_hint_deduped_against_model_finding(self) -> None:
        hint = {
            "severity": "medium",
            "file": "pkg/pay.go",
            "line": 2,
            "title": "same issue",
            "evidence": "static",
            "tool": "ruff",
            "code": "X",
        }
        merged = combine_mode.merge_static_findings(
            [dict(self.TRUE_FINDING)], [hint]
        )
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["title"], self.TRUE_FINDING["title"])

    def test_verifier_error_fails_soft(self) -> None:
        findings = [dict(self.TRUE_FINDING)]
        meta: dict = {}
        with mock.patch.dict(
            sys.modules, {"finding_verification": None}
        ):
            out = combine_mode.finalize_result(
                {"diff_context": DIFF}, findings, meta, {"MERGEVET_AI_COMBINE": "1"}
            )
        self.assertEqual(meta["verification"], "error")
        self.assertEqual(len(out), 1)

    def test_static_analysis_error_fails_soft(self) -> None:
        # The runner fails open: a broken tool import is recorded, the rest
        # of combine keeps running, and the model findings survive.
        meta: dict = {}
        failing = mock.MagicMock()
        failing.run_static_analysis = mock.MagicMock(side_effect=RuntimeError("boom"))
        with mock.patch.dict(sys.modules, {"static_analysis": failing}):
            out = combine_mode.finalize_result(
                {"diff_context": DIFF}, [dict(self.TRUE_FINDING)], meta,
                {"MERGEVET_AI_COMBINE": "1"},
            )
        self.assertEqual(meta["static_analysis"], "error")
        self.assertEqual(len(out), 1)


class ProbeTests(unittest.TestCase):
    def test_probe_off(self) -> None:
        report = combine_mode.combine_probe({"diff_context": DIFF}, {})
        self.assertEqual(report["enabled"], False)

    def test_probe_reports_no_root_honestly(self) -> None:
        report = combine_mode.combine_probe(
            {"diff_context": DIFF}, {"MERGEVET_AI_COMBINE": "1"}
        )
        self.assertEqual(report["repo_context"], "no_root")

    def test_probe_reports_ready_with_checkout(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            _repo_with_pkg(tmp)
            report = combine_mode.combine_probe(
                {"diff_context": DIFF},
                {"MERGEVET_AI_COMBINE": "1", "MERGEVET_AI_REPO_ROOT": tmp},
            )
            self.assertEqual(report["repo_context"], "ready")
            self.assertGreaterEqual(report["repo_context_snippets"], 1)


class PipelineIntegrationTests(unittest.TestCase):
    """The pipeline wires combine through end to end, off by default."""

    def _pipeline(self, adapter=None):
        from review_pipeline import PipelineConfig

        if adapter is None:
            class Fixed:
                model_name = "fixed"

                def review(self, job):
                    return [
                        {
                            "severity": "high",
                            "file": "pkg/pay.go",
                            "line": 2,
                            "title": "Pay writes user data outside the payments directory",
                            "evidence": 'The new code opens an attacker-chosen path: "f, err := os.Create(u.Path)".',
                            "reproduction": "Call Pay with Path '../../etc/cron.d/evil'; the file lands outside.",
                            "validated": True,
                        }
                    ]

            adapter = Fixed()
        return ReviewPipeline(adapter=adapter, config=PipelineConfig())

    def test_pipeline_off_has_no_combine_key(self) -> None:
        from review_pipeline import PipelineConfig as ReviewPipelineConfig

        pipeline = self._pipeline()
        job = {
            "job_id": "j1",
            "repository": "a/b",
            "commit_sha": "c" * 40,
            "mode": "review",
            "contents": [{"path": "pay.go", "content": "package pay\n"}],
            "diff_context": DIFF,
        }
        result = pipeline.run(job)
        self.assertNotIn("combine", result)
        self.assertEqual(len(result["findings"]), 1)

    def test_pipeline_on_runs_end_to_end(self) -> None:
        import tempfile

        from review_pipeline import PipelineConfig as ReviewPipelineConfig

        with tempfile.TemporaryDirectory() as tmp:
            _repo_with_pkg(tmp)
            env = {
                "MERGEVET_AI_COMBINE": "1",
                "MERGEVET_AI_REPO_ROOT": tmp,
            }
            pipeline = self._pipeline()
            job = {
                "job_id": "j1",
                "repository": "a/b",
                "commit_sha": "c" * 40,
                "mode": "review",
                "contents": [{"path": "pay.go", "content": "package pay\n"}],
                "diff_context": DIFF,
            }
            with mock.patch.dict(os.environ, env):
                result = pipeline.run(job)
            self.assertEqual(result.get("combine", {}).get("combine"), "on")
            self.assertEqual(result["combine"]["verification"], "ran")
            self.assertEqual(result["combine"]["kept"], 1)
            self.assertEqual(len(result["findings"]), 1)
            self.assertEqual(
                result["findings"][0]["title"],
                "Pay writes user data outside the payments directory",
            )

    def test_pipeline_on_rejects_hedged_model_finding(self) -> None:
        import tempfile

        from review_pipeline import PipelineConfig as ReviewPipelineConfig

        class Hedged:
            model_name = "hedged"

            def review(self, job):
                return [
                    {
                        "severity": "high",
                        "file": "pkg/pay.go",
                        "line": 2,
                        "title": "Possible issue",
                        "evidence": "might potentially be a problem here",
                        "validated": True,
                    }
                ]

        with tempfile.TemporaryDirectory() as tmp:
            _repo_with_pkg(tmp)
            env = {"MERGEVET_AI_COMBINE": "1", "MERGEVET_AI_REPO_ROOT": tmp}
            pipeline = ReviewPipeline(
                adapter=Hedged(), config=ReviewPipelineConfig()
            )
            job = {
                "job_id": "j1",
                "repository": "a/b",
                "commit_sha": "c" * 40,
                "mode": "review",
                "contents": [{"path": "pay.go", "content": "package pay\n"}],
                "diff_context": DIFF,
            }
            with mock.patch.dict(os.environ, env):
                result = pipeline.run(job)
            self.assertEqual(result["combine"]["kept"], 0)
            self.assertEqual(result["findings"], [])


if __name__ == "__main__":
    unittest.main()

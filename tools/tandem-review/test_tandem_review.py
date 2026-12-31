import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import tandem_review as tr


class ParseTest(unittest.TestCase):
    def test_mergevet_json(self):
        payload = json.dumps({"findings": [
            {"severity": "high", "file": "a.go", "line": 10,
             "title": "nil deref on empty input"}]})
        out = tr.parse_output(payload, "mergevet")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "high")

    def test_coderabbit_ndjson_and_alias(self):
        text = "\n".join([
            json.dumps({"type": "finding", "severity": "major",
                        "file": "a.go", "line": 12,
                        "message": "nil dereference when input empty"}),
            json.dumps({"type": "summary", "count": 1}),
        ])
        out = tr.parse_output(text, "coderabbit")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "high")


class ClassifyTest(unittest.TestCase):
    def test_both_and_miss(self):
        mv = [tr.normalize_finding(
            {"severity": "high", "file": "a.go", "line": 10,
             "title": "nil deref on empty input"}, "mergevet")]
        cr = [tr.normalize_finding(
            {"severity": "major", "file": "a.go", "line": 12,
             "message": "nil dereference when input empty"}, "coderabbit"),
            tr.normalize_finding(
                {"severity": "major", "file": "b.go", "line": 3,
                 "message": "race on shared map write"}, "coderabbit")]
        result = tr.classify(mv, cr)
        self.assertEqual(len(result["both"]), 1)
        self.assertEqual(len(result["coderabbit_only"]), 1)
        self.assertEqual(len(result["mergevet_only"]), 0)

    def test_queue_dedupe_and_gate(self):
        cr = [tr.normalize_finding(
            {"severity": "major", "file": "b.go", "line": 3,
             "message": "race on shared map write"}, "coderabbit")]
        classified = {"both": [], "mergevet_only": [], "coderabbit_only": cr}
        with tempfile.TemporaryDirectory() as tmp:
            queue = Path(tmp) / "queue.jsonl"
            first = tr.queue_candidates(classified, [], tmp, queue, {"base": "x"})
            second = tr.queue_candidates(classified, [], tmp, queue, {"base": "x"})
            self.assertEqual(len(first), 1)
            self.assertEqual(len(second), 0)
            entry = json.loads(queue.read_text().splitlines()[0])
            self.assertEqual(entry["status"], "pending_adjudication")
            self.assertIn("never auto-promote", entry["gate"])


if __name__ == "__main__":
    unittest.main()


class AdjudicateTest(unittest.TestCase):
    def _queue(self, tmp, kind="outcome_candidate"):
        queue = Path(tmp) / "queue.jsonl"
        entry = {
            "candidate_id": "0123456789abcdef", "kind": kind,
            "status": "pending_adjudication",
            "finding": {"file": "a.go", "line": 10,
                        "title": "nil deref on empty input",
                        "severity": "high", "source": "mergevet"},
        }
        queue.write_text(json.dumps(entry) + "\n")
        return queue

    def test_pending_verdict_never_feeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = self._queue(tmp)
            with self.assertRaises(ValueError):
                tr.adjudicate(queue, "0123456789abcdef",
                              "pending_adjudication",
                              poster=lambda *a: self.fail("must not post"))
            entry = json.loads(queue.read_text().splitlines()[0])
            self.assertEqual(entry["status"], "pending_adjudication")

    def test_decided_verdict_feeds_and_marks_adjudicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = self._queue(tmp)
            calls = []

            def poster(url, payload, token):
                calls.append((url, payload, token))
                return {"id": "out-abc", "outcome": "accepted",
                        "recorded": True, "updated": False}

            entry = tr.adjudicate(queue, "0123456789abcdef", "real",
                                  api_url="http://127.0.0.1:8080",
                                  token="secret-token", poster=poster)
            self.assertEqual(entry["status"], "adjudicated")
            self.assertEqual(entry["verdict"], "real")
            self.assertEqual(len(calls), 1)
            payload = calls[0][1]
            self.assertEqual(payload["candidate_id"], "0123456789abcdef")
            self.assertEqual(payload["language"], "Go")
            # Only the fingerprint hash is sent, never finding text.
            self.assertNotIn("title", payload)
            self.assertEqual(len(payload["finding_fingerprint"]), 64)
            saved = json.loads(queue.read_text().splitlines()[0])
            self.assertEqual(saved["outcome_feed"]["outcome_id"], "out-abc")

    def test_coderabbit_only_candidate_refuses_outcome_feed(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = self._queue(tmp, kind="bank_pattern_candidate")
            with self.assertRaises(ValueError):
                tr.adjudicate(queue, "0123456789abcdef", "real",
                              poster=lambda *a: self.fail("must not post"))
            entry = tr.adjudicate(queue, "0123456789abcdef", "real",
                                  feed=False)
            self.assertEqual(entry["status"], "adjudicated")

    def test_failed_post_leaves_entry_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = self._queue(tmp)

            def poster(url, payload, token):
                raise RuntimeError("boom")

            with self.assertRaises(RuntimeError):
                tr.adjudicate(queue, "0123456789abcdef", "fixed",
                              poster=poster)
            entry = json.loads(queue.read_text().splitlines()[0])
            self.assertEqual(entry["status"], "pending_adjudication")

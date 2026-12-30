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

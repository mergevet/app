import unittest

from eviction_postfinder import merge_eviction_findings
from length_leak_postfinder import merge_length_leak_findings
from proof_ticket import apply_proof_ticket

SECRET_TS = """import { timingSafeEqual } from "node:crypto";
/**
 * Content comparison is constant time. The length pre-check only compares
 * lengths, which are not secret: callers send the length in the clear.
 */
export function secretsEqual(provided: string, expected: string): boolean {
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(a, b);
}

export function keyFingerprint(key: string): string {
  return `len:${key.length}`;
}
"""

EVICT_GO = """package store

type recorder struct{}
func (r *recorder) archiveAcked(id string) bool { return true }
func isPublicRecord(rec *record) bool { return rec.public }
func (s *store) pruneExpired(now int64) {
	for _, rec := range s.records {
		if rec.terminal && isPublicRecord(rec) && rec.expired(now) {
			s.remove(rec.id)
		}
	}
}
"""

EVICT_GO_GUARDED = EVICT_GO.replace(
    "if rec.terminal", "if s.archiveProtected(rec) && rec.terminal"
).replace(
    "func (r *recorder) archiveAcked",
    "func (s *store) archiveProtected(rec *record) bool { return true }\nfunc (r *recorder) archiveAcked",
)


def finding(title, file, line, evidence=""):
    return {
        "severity": "high",
        "file": file,
        "line": line,
        "title": title,
        "evidence": evidence,
        "validated": False,
    }


class LengthLeakTest(unittest.TestCase):
    def job(self, content=SECRET_TS):
        return {"contents": [{"path": "secret-compare.ts", "content": content}]}

    def test_sibling_fingerprint_length_claim_suppressed(self):
        claim = finding(
            "keyFingerprint leaks secret length", "secret-compare.ts", 16,
            "return `len:${key.length}`;",
        )
        self.assertEqual(merge_length_leak_findings(self.job(), [claim]), [])

    def test_plain_compare_in_claim_function_kept(self):
        content = SECRET_TS + """
export function checkKey(provided: string, expected: string): boolean {
  return provided === expected;
}
"""
        claim = finding(
            "Length leak via early return in checkKey", "secret-compare.ts", 20,
            "return provided === expected;",
        )
        self.assertEqual(len(merge_length_leak_findings(self.job(content), [claim])), 1)

    def test_no_rationale_kept(self):
        content = SECRET_TS.replace(
            "lengths, which are not secret: callers send the length in the clear.",
            "lengths are checked first.",
        )
        claim = finding(
            "keyFingerprint leaks secret length", "secret-compare.ts", 16,
            "return `len:${key.length}`;",
        )
        self.assertEqual(len(merge_length_leak_findings(self.job(content), [claim])), 1)


class EvictionTest(unittest.TestCase):
    def test_unguarded_eviction_found(self):
        job = {"contents": [{"path": "persistence.go", "content": EVICT_GO}]}
        out = merge_eviction_findings(job, [])
        self.assertEqual(len(out), 1)
        self.assertIn("unarchived", out[0]["title"])

    def test_guarded_eviction_quiet_and_claim_dropped(self):
        job = {"contents": [{"path": "persistence.go", "content": EVICT_GO_GUARDED}]}
        claim = finding(
            "Prune evicts unarchived public records", "persistence.go", 8, "s.remove(rec.id)"
        )
        self.assertEqual(merge_eviction_findings(job, [claim]), [])


class ProofTicketTest(unittest.TestCase):
    def test_removed_symbol_absent_refuted(self):
        job = {"contents": [{"path": "a.py", "content": "def build():\n    return 1\n"}]}
        claim = finding(
            "module_locations removed but still referenced in build call", "a.py", 1
        )
        self.assertEqual(apply_proof_ticket(job, [claim]), [])

    def test_swallowed_json_refuted(self):
        head = (
            'send = ["thread", "send", thread_id, message]\n'
            'if "--wait" in tail:\n    send.append("--wait")\n'
            'send.append("--json")\n'
        )
        job = {"contents": [{"path": "cli.py", "content": head}]}
        claim = finding(
            "Wrapper --json flag can be swallowed by trailing flag", "cli.py", 4
        )
        self.assertEqual(apply_proof_ticket(job, [claim]), [])

    def test_pre_existing_dropped_introduced_kept(self):
        base = "def f():\n    return queue.poll()  # drops when full\n"
        job = {
            "contents": [{"path": "a.py", "content": base + "x = 1\n"}],
            "base_contents": [{"path": "a.py", "content": base}],
            "diff_context": "--- a/a.py\n+++ b/a.py\n@@ -1 +1,2 @@\n+x = 1\n",
        }
        old = finding("Queue silently dropped", "a.py", 2, "return queue.poll()  # drops when full")
        self.assertEqual(apply_proof_ticket(job, [old]), [])
        job["diff_context"] += "+    return queue.poll()  # drops when full\n"
        self.assertEqual(len(apply_proof_ticket(job, [old])), 1)

    def test_no_context_fail_open(self):
        claim = finding("Queue silently dropped when full", "a.py", 2, "queue.poll()")
        self.assertEqual(len(apply_proof_ticket({}, [claim])), 1)


if __name__ == "__main__":
    unittest.main()

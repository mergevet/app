import unittest

from channel_gate import apply_channel_gate


def f(title, evidence="", severity="medium"):
    return {"severity": severity, "title": title, "evidence": evidence, "validated": False}


JOB = {"contents": [{"path": "a.ts", "content": "if end <= offset { return }\nonsuccess = cb\ntimingSafeEqual(a,b) // length is not secret\nsetAttribute(x); removeAttribute(y)"}]}


class ChannelGateTest(unittest.TestCase):
    def test_message_only_dropped(self):
        self.assertEqual(apply_channel_gate(JOB, [f("Error misreported as malformed input")]), [])

    def test_display_only_dropped(self):
        self.assertEqual(apply_channel_gate(JOB, [f("Division by zero shows Infinity label")]), [])

    def test_display_with_crash_kept(self):
        out = apply_channel_gate(JOB, [f("Division by zero crash when before=0")])
        self.assertEqual(len(out), 1)

    def test_guard_refuted_dropped(self):
        self.assertEqual(apply_channel_gate(JOB, [f("Clamp missing bounds check")]), [])
        self.assertEqual(apply_channel_gate(JOB, [f("Async read not awaited")]), [])
        self.assertEqual(apply_channel_gate(JOB, [f("Length leak in secret compare")]), [])

    def test_real_finding_kept(self):
        out = apply_channel_gate(JOB, [f("Queue silently drops critical when full")])
        self.assertEqual(len(out), 1)

    def test_fail_open(self):
        bad = [f("Queue silently drops critical when full")]
        self.assertEqual(apply_channel_gate({"contents": "bad"}, bad), bad)


if __name__ == "__main__":
    unittest.main()

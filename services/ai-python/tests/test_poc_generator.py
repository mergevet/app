import json
import unittest

from poc_generator import (
    InvalidPocRequest,
    PocModelError,
    build_messages,
    generate_poc,
    parse_poc_response,
    validate_poc_request,
)


class FakeAdapter:
    def __init__(self, text):
        self.text = text
        self.calls = []

    def complete_chat(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        return self.text


GOOD = json.dumps(
    {
        "oracle": "call f([]) via real caller; harm is IndexError escaping",
        "intent_documented": False,
        "intent_citation": "",
        "language": "python",
        "script": "print('POC_RESULT:NOT_PROVEN:guarded')\n",
    }
)


class PocGeneratorTests(unittest.TestCase):
    def test_validate_rejects_unknown_fields_and_bad_attempt(self):
        with self.assertRaises(InvalidPocRequest):
            validate_poc_request({"title": "x", "file": "a.py", "nope": 1})
        with self.assertRaises(InvalidPocRequest):
            validate_poc_request({"title": "x", "file": "a.py", "attempt": 4})

    def test_prompt_locks_oracle_reachability_intent_and_nearest_test(self):
        req = validate_poc_request(
            {
                "title": "boom",
                "file": "a.py",
                "line": 3,
                "nearest_test": "def test_a(): pass",
                "feedback": "SyntaxError line 2",
                "attempt": 2,
            }
        )
        messages = build_messages(req)
        system = messages[0]["content"]
        self.assertIn("ORACLE FIRST", system)
        self.assertIn("Reachable inputs only", system)
        self.assertIn("documented trade-off", system)
        self.assertIn("Never stub", system)
        self.assertIn("Nearest existing test", messages[1]["content"])
        self.assertIn("SyntaxError line 2", messages[1]["content"])

    def test_parse_requires_oracle_and_verdict_line(self):
        with self.assertRaises(PocModelError):
            parse_poc_response(json.dumps({"oracle": "", "script": "POC_RESULT:PROVEN:x"}))
        with self.assertRaises(PocModelError):
            parse_poc_response(json.dumps({"oracle": "harm", "script": "print(1)"}))
        parsed = parse_poc_response("```json\n" + GOOD + "\n```")
        self.assertEqual(parsed["language"], "python")
        self.assertFalse(parsed["intent_documented"])

    def test_generate_uses_adapter_with_timeout_cap(self):
        adapter = FakeAdapter(GOOD)
        result = generate_poc({"title": "boom", "file": "a.py"}, adapter)
        self.assertEqual(result["attempt"], 1)
        self.assertEqual(adapter.calls[0][1]["timeout_seconds"], 55.0)

    def test_generate_without_adapter_fails_closed(self):
        with self.assertRaises(PocModelError):
            generate_poc({"title": "boom", "file": "a.py"}, None)


if __name__ == "__main__":
    unittest.main()

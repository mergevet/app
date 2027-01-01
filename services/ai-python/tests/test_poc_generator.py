import json
import unittest

from poc_generator import (
    InvalidPocRequest,
    PocModelError,
    build_messages,
    generate_poc,
    parse_poc_response,
    poc_fallback_enabled,
    validate_poc_request,
)
from review_pipeline import ModelAdapterError


class FakeAdapter:
    def __init__(self, text, model_name="primary-model"):
        self.text = text
        self.model_name = model_name
        self.calls = []

    def complete_chat(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        return self.text


class UsageAdapter(FakeAdapter):
    def complete_chat_with_usage(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        return self.text, {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}


class FailingAdapter:
    def __init__(self, exc, model_name="primary-model"):
        self.exc = exc
        self.model_name = model_name
        self.calls = []

    def complete_chat_with_usage(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        raise self.exc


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
            validate_poc_request({"title": "x", "file": "a.py", "attempt": 5})
        self.assertEqual(
            validate_poc_request({"title": "x", "file": "a.py", "attempt": 4})["attempt"], 4
        )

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
        self.assertIn("keep the same oracle verbatim", messages[1]["content"])
        self.assertNotIn("unless the oracle itself was unreachable", messages[1]["content"])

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
        self.assertEqual(adapter.calls[0][1]["timeout_seconds"], 45.0)
        # Physically consistent budget: 2,500 tokens, minimal reasoning.
        self.assertEqual(adapter.calls[0][1]["max_tokens"], 2500)
        self.assertEqual(adapter.calls[0][1]["reasoning_effort"], "minimal")

    def test_parse_classes_are_named(self):
        cases = [
            ("no json here", "no_json_object"),
            ('{"oracle": ', "no_json_object"),
            ('{"oracle": "harm", "script": "print(1)"}', "script_no_verdict"),
            ('{"oracle": "", "script": "POC_RESULT:PROVEN:x"}', "oracle_missing_or_oversized"),
        ]
        for text, parse_class in cases:
            with self.subTest(parse_class=parse_class):
                with self.assertRaises(PocModelError) as ctx:
                    parse_poc_response(text)
                self.assertEqual(ctx.exception.parse_class, parse_class)
                self.assertIn(f"parse_class={parse_class}", ctx.exception.message)

    def test_fallback_on_parse_invalid_primary(self):
        fallback = UsageAdapter(GOOD, model_name="fallback-model")
        result = generate_poc(
            {"title": "boom", "file": "a.py"},
            FakeAdapter("not json at all"),
            fallback_adapter=fallback,
            environ={},
        )
        self.assertEqual(result["generator"], "fallback")
        self.assertEqual(result["fallback_reason"], "primary_parse_no_json_object")
        self.assertEqual(len(fallback.calls), 1)

    def test_parse_invalid_both_models_names_both_classes(self):
        with self.assertRaises(PocModelError) as ctx:
            generate_poc(
                {"title": "boom", "file": "a.py"},
                FakeAdapter("not json"),
                fallback_adapter=FakeAdapter('{"oracle": "harm", "script": "print(1)"}'),
                environ={},
            )
        self.assertEqual(ctx.exception.code, "invalid_poc_output")
        self.assertEqual(ctx.exception.parse_class, "script_no_verdict")
        self.assertIn("primary parse_no_json_object", ctx.exception.message)
        self.assertIn("fallback parse_script_no_verdict", ctx.exception.message)

    def test_prompt_import_failure_is_inconclusive_never_not_proven(self):
        req = validate_poc_request({"title": "boom", "file": "a.py", "line": 3})
        system = build_messages(req)[0]["content"]
        self.assertIn("INCONCLUSIVE:import_failed", system)
        self.assertIn("never NOT_PROVEN", system)

    def test_generate_without_adapter_fails_closed(self):
        with self.assertRaises(PocModelError):
            generate_poc({"title": "boom", "file": "a.py"}, None)

    def test_prompt_go_driver_uses_test_file_not_main_driver(self):
        req = validate_poc_request({"title": "boom", "file": "main.go", "line": 3})
        system = build_messages(req)[0]["content"]
        self.assertIn("veriforge_poc_driver_test.go", system)
        self.assertIn("package main", system)
        self.assertIn("NEVER write a non-test .go driver", system)

    def test_fallback_on_provider_errors_records_generator_and_usage(self):
        for exc in (
            ModelAdapterError("model_error", "failed", http_status=400),
            ModelAdapterError("model_error", "failed", http_status=429),
            ModelAdapterError("model_error", "failed", http_status=503),
            ModelAdapterError("model_timeout", "timed out"),
            ModelAdapterError("model_timeout", "timed out", http_status=504),
        ):
            with self.subTest(exc=exc.code, status=exc.http_status):
                fallback = UsageAdapter(GOOD, model_name="fallback-model")
                result = generate_poc(
                    {"title": "boom", "file": "a.py"},
                    FailingAdapter(exc),
                    fallback_adapter=fallback,
                    environ={},
                )
                self.assertEqual(result["generator"], "fallback")
                self.assertEqual(result["model"], "fallback-model")
                self.assertIn("primary_", result["fallback_reason"])
                self.assertEqual(result["usage"]["total_tokens"], 15)
                self.assertEqual(len(fallback.calls), 1)
                self.assertEqual(fallback.calls[0][1]["timeout_seconds"], 45.0)

    def test_no_fallback_on_auth_error_or_success(self):
        fallback = FakeAdapter(GOOD, model_name="fallback-model")
        with self.assertRaises(PocModelError):
            generate_poc(
                {"title": "boom", "file": "a.py"},
                FailingAdapter(
                    ModelAdapterError("model_error", "unauthorized", http_status=401)
                ),
                fallback_adapter=fallback,
                environ={},
            )
        self.assertEqual(fallback.calls, [])
        result = generate_poc(
            {"title": "boom", "file": "a.py"},
            FakeAdapter(GOOD),
            fallback_adapter=fallback,
            environ={},
        )
        self.assertEqual(result["generator"], "primary")
        self.assertEqual(fallback.calls, [])

    def test_fallback_failure_fails_closed_with_both_statuses(self):
        with self.assertRaises(PocModelError) as ctx:
            generate_poc(
                {"title": "boom", "file": "a.py"},
                FailingAdapter(
                    ModelAdapterError("model_error", "failed", http_status=503)
                ),
                fallback_adapter=FailingAdapter(
                    ModelAdapterError("model_error", "failed", http_status=429),
                    model_name="fallback-model",
                ),
                environ={},
            )
        self.assertIn("primary http_503", str(ctx.exception))
        self.assertIn("fallback http_429", str(ctx.exception))

    def test_fallback_disabled_by_env(self):
        self.assertTrue(poc_fallback_enabled({}))
        self.assertFalse(poc_fallback_enabled({"MERGEVET_LLM_POC_FALLBACK": "0"}))
        fallback = FakeAdapter(GOOD, model_name="fallback-model")
        with self.assertRaises(PocModelError):
            generate_poc(
                {"title": "boom", "file": "a.py"},
                FailingAdapter(
                    ModelAdapterError("model_error", "failed", http_status=503)
                ),
                fallback_adapter=fallback,
                environ={"MERGEVET_LLM_POC_FALLBACK": "off"},
            )
        self.assertEqual(fallback.calls, [])

    def test_prompt_requires_real_package_relative_imports_without_fabrication(self):
        req = validate_poc_request({"title": "boom", "file": "a.py"})
        system = build_messages(req)[0]["content"]
        self.assertIn("importlib.import_module", system)
        self.assertIn("namespace package", system)
        self.assertIn("no trailing .__init__", system)
        self.assertIn("missing_module:", system)
        self.assertIn("Never fabricate a repo-internal module", system)


GO_TRIGGER_RESPONSE = json.dumps(
    {
        "oracle": "Resolve(-3) returns -3 through the real caller",
        "intent_documented": False,
        "intent_citation": "",
        "trigger": 'if Resolve(-3) != -3 {\n\tvfPocVerdict("PROVEN", "negative input")\n}',
        "imports": ["strings"],
    }
)

RUST_TRIGGER_RESPONSE = json.dumps(
    {
        "oracle": "clamp_low(1, 5) returns 1 through the real entry point",
        "intent_documented": False,
        "intent_citation": "",
        "trigger": 'if clamp_low(1, 5) == 1 {\n    vf_poc_verdict("PROVEN", "below low")\n}',
        "imports": ["ignored-crate"],
    }
)


class PocDriverTemplateTests(unittest.TestCase):
    def test_validate_accepts_driver_template_and_rejects_bad_values(self):
        req = validate_poc_request({"title": "x", "file": "main.go", "driver_template": "go"})
        self.assertEqual(req["driver_template"], "go")
        self.assertEqual(validate_poc_request({"title": "x", "file": "a.py"})["driver_template"], "")
        with self.assertRaises(InvalidPocRequest):
            validate_poc_request({"title": "x", "file": "main.go", "driver_template": "ruby"})
        with self.assertRaises(InvalidPocRequest):
            validate_poc_request({"title": "x", "file": "main.go", "driver_template": 1})

    def test_go_prompt_fills_only_trigger_and_keeps_fixed_driver_contract(self):
        req = validate_poc_request({"title": "boom", "file": "svc/app/main.go", "line": 3})
        system = build_messages(req)[0]["content"]
        for needle in (
            "veriforge_poc_driver_test.go",
            "package main",
            "NEVER write a non-test .go driver",
            "vfPocVerdict",
            '"trigger"',
            '"imports"',
            "INCONCLUSIVE:import_failed",
            "never NOT_PROVEN",
            "ORACLE FIRST",
            "Reachable inputs only",
            "documented trade-off",
            "Never stub",
        ):
            self.assertIn(needle, system)
        self.assertNotIn("func main", system)

    def test_rust_prompt_fills_only_trigger_into_fixed_harness(self):
        req = validate_poc_request({"title": "boom", "file": "crate/src/lib.rs", "driver_template": "rust"})
        system = build_messages(req)[0]["content"]
        for needle in (
            "veriforge_poc_driver.rs",
            "vf_poc_verdict",
            "fn main()",
            '"trigger"',
            "INCONCLUSIVE:import_failed",
            "never NOT_PROVEN",
        ):
            self.assertIn(needle, system)
        self.assertNotIn('"imports"', system)

    def test_parse_go_trigger_response_returns_trigger_and_imports(self):
        req = validate_poc_request({"title": "boom", "file": "svc/app/main.go", "driver_template": "go"})
        parsed = parse_poc_response(GO_TRIGGER_RESPONSE, req)
        self.assertEqual(parsed["script"], "")
        self.assertEqual(parsed["language"], "python")
        self.assertTrue(parsed["trigger"].startswith("if Resolve(-3) != -3 {"))
        self.assertEqual(parsed["imports"], ["strings"])
        self.assertEqual(parsed["oracle"], "Resolve(-3) returns -3 through the real caller")

    def test_parse_go_script_only_response_is_rejected_for_trigger_missing(self):
        req = validate_poc_request({"title": "boom", "file": "svc/app/main.go"})
        with self.assertRaises(PocModelError) as ctx:
            parse_poc_response(GOOD, req)
        self.assertEqual(ctx.exception.parse_class, "trigger_missing_or_oversized")

    def test_parse_trigger_oversized_or_empty_is_rejected(self):
        req = validate_poc_request({"title": "boom", "file": "svc/app/main.go", "driver_template": "go"})
        for trigger in ("   ", "x" * 16001):
            with self.assertRaises(PocModelError) as ctx:
                parse_poc_response(json.dumps({"oracle": "o", "trigger": trigger}), req)
            self.assertEqual(ctx.exception.parse_class, "trigger_missing_or_oversized")

    def test_parse_go_invalid_imports_is_rejected(self):
        req = validate_poc_request({"title": "boom", "file": "svc/app/main.go", "driver_template": "go"})
        for imports in ("strings", [1], ["x"] * 17):
            with self.assertRaises(PocModelError) as ctx:
                parse_poc_response(json.dumps({"oracle": "o", "trigger": "vfPocVerdict(\"NOT_PROVEN\", \"x\")", "imports": imports}), req)
            self.assertEqual(ctx.exception.parse_class, "imports_invalid")

    def test_parse_rust_trigger_response_ignores_imports(self):
        req = validate_poc_request({"title": "boom", "file": "crate/src/lib.rs", "driver_template": "rust"})
        parsed = parse_poc_response(RUST_TRIGGER_RESPONSE, req)
        self.assertEqual(parsed["imports"], [])
        self.assertIn("clamp_low(1, 5)", parsed["trigger"])
        self.assertEqual(parsed["script"], "")

    def test_generate_poc_for_go_target_returns_trigger_only(self):
        req = validate_poc_request({"title": "boom", "file": "svc/app/main.go", "line": 3, "driver_template": "go"})
        result = generate_poc(req, FakeAdapter(GO_TRIGGER_RESPONSE), environ={})
        self.assertEqual(result["trigger"], json.loads(GO_TRIGGER_RESPONSE)["trigger"])
        self.assertEqual(result["imports"], ["strings"])
        self.assertEqual(result["script"], "")
        system = build_messages(req)[0]["content"]
        self.assertIn("fixed Go driver template", system)

    def test_template_feedback_mentions_driver_trigger(self):
        req = validate_poc_request({
            "title": "boom",
            "file": "svc/app/main.go",
            "driver_template": "go",
            "feedback": "compile failed",
        })
        user = build_messages(req)[1]["content"]
        self.assertIn("driver trigger failed validation or execution", user)
        python_req = validate_poc_request({"title": "boom", "file": "a.py", "feedback": "compile failed"})
        self.assertIn("previous script failed validation or execution", build_messages(python_req)[1]["content"])


if __name__ == "__main__":
    unittest.main()

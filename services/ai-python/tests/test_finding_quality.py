import unittest

from finding_quality import is_speculative_finding, suppress_speculative_findings
from review_pipeline import PipelineConfig, ReviewPipeline


TS_TRY_CATCH = """export function countValid(lines: string[]): number {
  let accepted = 0;
  let dropped = 0;
  for (const line of lines) {
    try {
      const record = JSON.parse(line.trim()) as { name?: unknown };
      if (typeof record.name !== "string" || record.name.length === 0) {
        throw new Error("metric has no name");
      }
      accepted += 1;
    } catch {
      dropped += 1;
    }
  }
  return accepted;
}
"""

PY_TRY_EXCEPT = """def parse(lines):
    dropped = 0
    for line in lines:
        try:
            record = json.loads(line)
            if record["name"] == "":
                raise ValueError("missing name")
        except Exception:
            dropped += 1
    return dropped
"""

PY_TRY_RERAISE = """def parse(lines):
    for line in lines:
        try:
            record = json.loads(line)
            if record["name"] == "":
                raise ValueError("missing name")
        except Exception:
            raise
"""

GO_GUARDED_LINE = """package scan

func firstField(lines []string) string {
\tfor _, line := range lines {
\t\tval := strings.TrimSpace(line)
\t\tif val == "" || strings.HasPrefix(val, "var(") {
\t\t\tcontinue
\t\t}
\t\tfirstTok := strings.Fields(val)[0]
\t\treturn firstTok
\t}
\treturn ""
}
"""

GO_UNGUARDED_LINE = """package scan

func firstField(lines []string) string {
\tfor _, line := range lines {
\t\tval := strings.TrimSpace(line)
\t\tfirstTok := strings.Fields(val)[0]
\t\treturn firstTok
\t}
\treturn ""
}
"""

GO_REASSIGNED_LINE = """package scan

func firstField(text string) string {
\tval := strings.TrimSpace(text)
\tif val == "" {
\t\treturn ""
\t}
\tval = strings.TrimSpace(val[1:])
\tfirstTok := strings.Fields(val)[0]
\treturn firstTok
}
"""

PY_GUARDED_SPLIT = """def first_field(text):
    value = text.strip()
    if not value:
        return ""
    return value.split("/")[0]
"""

GO_CLOSE_TWICE = """package persist

func writeSnapshot(dst string) error {
\ttmp, err := os.CreateTemp("", "snapshot-*")
\tif err != nil {
\t\treturn err
\t}
\tif err := tmp.Close(); err != nil {
\t\ttmp.Close()
\t\treturn err
\t}
\treturn nil
}
"""


def job_with(path: str, content: str) -> dict:
    return {"contents": [{"path": path, "content": content}]}


def finding(severity: str, title: str, **extra) -> dict:
    base = {"severity": severity, "title": title, "validated": False}
    base.update(extra)
    return base


class FindingQualityTests(unittest.TestCase):
    def test_handled_claim_low_is_suppressed(self):
        item = finding("low", "Malformed record is counted as dropped")
        self.assertTrue(is_speculative_finding(item))

    def test_handled_claim_is_vetoed_by_concrete_harm(self):
        item = finding(
            "low",
            "Scanner error after bounded read is ignored, leaving partial totals unmarked",
        )
        self.assertFalse(is_speculative_finding(item))

    def test_scanner_error_ignored_low_survives(self):
        for title in (
            "Scanner error ignored after loop",
            "Scanner error ignored after bounded read",
            "Scanner error after oversized line silently drops remaining records",
            "Scanner buffer cap silently truncates log lines",
        ):
            with self.subTest(title=title):
                item = finding("low", title)
                self.assertFalse(is_speculative_finding(item))

    def test_failure_claim_inside_handled_try_is_suppressed(self):
        item = finding(
            "low",
            "null record dereference throws before name check",
            file="metrics.ts",
            line=7,
            evidence='if (typeof record.name !== "string" || record.name.length === 0) {',
        )
        self.assertTrue(is_speculative_finding(item, TS_TRY_CATCH))

    def test_failure_claim_inside_rethrowing_try_is_kept(self):
        source = TS_TRY_CATCH.replace("    } catch {\n      dropped += 1;", "    } catch (err) {\n      throw err;")
        item = finding(
            "low",
            "null record dereference throws before name check",
            file="metrics.ts",
            line=7,
            evidence='if (typeof record.name !== "string") {',
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_failure_claim_outside_try_is_kept(self):
        item = finding(
            "low",
            "null record dereference throws before name check",
            file="plain.ts",
            line=2,
            evidence="return record.name.length;",
        )
        source = "export function read(record) {\n  return record.name.length;\n}\n"
        self.assertFalse(is_speculative_finding(item, source))

    def test_python_try_except_counts_as_handled(self):
        item = finding(
            "low",
            "record access raises exception on empty name",
            file="parse.py",
            line=6,
            evidence='if record["name"] == "":',
        )
        self.assertTrue(is_speculative_finding(item, PY_TRY_EXCEPT))

    def test_python_try_except_reraise_is_kept(self):
        item = finding(
            "low",
            "record access raises exception on empty name",
            file="parse.py",
            line=6,
            evidence='if record["name"] == "":',
        )
        self.assertFalse(is_speculative_finding(item, PY_TRY_RERAISE))

    def test_idempotent_cleanup_repeat_is_suppressed(self):
        for severity in ("low", "medium"):
            for title in (
                "tmp.Close error path calls Close a second time",
                "tmp.Close error path calls Close twice",
            ):
                with self.subTest(severity=severity, title=title):
                    item = finding(severity, title, file="persist.go", line=10)
                    self.assertTrue(is_speculative_finding(item, GO_CLOSE_TWICE))

    def test_idempotent_cleanup_with_concrete_harm_is_kept(self):
        for title in (
            "double close of tmp leaks a file descriptor",
            "Close called twice closes a reused descriptor",
        ):
            with self.subTest(title=title):
                item = finding("medium", title, file="persist.go", line=10)
                self.assertFalse(is_speculative_finding(item, GO_CLOSE_TWICE))

    def test_guarded_bounds_claim_is_suppressed(self):
        item = finding(
            "low",
            "Index out of range on empty value in firstField",
            file="scan.go",
            line=9,
            evidence="firstTok := strings.Fields(val)[0]",
        )
        self.assertTrue(is_speculative_finding(item, GO_GUARDED_LINE))

    def test_bounds_claim_without_guard_is_kept(self):
        item = finding(
            "low",
            "Index out of range on empty value in firstField",
            file="scan.go",
            line=6,
            evidence="firstTok := strings.Fields(val)[0]",
        )
        self.assertFalse(is_speculative_finding(item, GO_UNGUARDED_LINE))

    def test_bounds_claim_after_reassignment_is_kept(self):
        item = finding(
            "low",
            "Index out of range on empty value in firstField",
            file="scan.go",
            line=9,
            evidence="firstTok := strings.Fields(val)[0]",
        )
        self.assertFalse(is_speculative_finding(item, GO_REASSIGNED_LINE))

    def test_bounds_claim_with_untrusted_veto_is_kept(self):
        item = finding(
            "low",
            "Index out of range on empty value from untrusted input",
            file="scan.go",
            line=9,
            evidence="firstTok := strings.Fields(val)[0]",
        )
        self.assertFalse(is_speculative_finding(item, GO_GUARDED_LINE))

    def test_python_guard_suppresses_bounds_claim(self):
        item = finding(
            "low",
            "Index out of range on empty value in first_field",
            file="fields.py",
            line=5,
            evidence='return value.split("/")[0]',
        )
        self.assertTrue(is_speculative_finding(item, PY_GUARDED_SPLIT))

    def test_security_mechanism_low_survives(self):
        for title in (
            "OAuth scope constant requests repo access beyond identity",
            "OAuth scope constant requests repo write access beyond identity",
        ):
            with self.subTest(title=title):
                item = finding("low", title)
                self.assertFalse(is_speculative_finding(item))

    def test_low_without_any_named_harm_is_suppressed(self):
        item = finding(
            "low",
            "idempotencyKey overwritten with a fresh value instead of reusing request.idempotencyKey",
            file="retry.ts",
            line=2,
        )
        source = "export function retry(request) {\n  const idempotencyKey = request.idempotencyKey;\n}\n"
        self.assertTrue(is_speculative_finding(item, source))

    def test_unlocated_low_finding_is_left_alone(self):
        item = finding("low", "Checked")
        self.assertFalse(is_speculative_finding(item))

    def test_ordering_only_medium_is_suppressed(self):
        item = finding("medium", "OAuth error parameter handled before state validation")
        self.assertTrue(is_speculative_finding(item))

    def test_ordering_with_stated_bypass_is_kept(self):
        item = finding(
            "medium",
            "OAuth error parameter handled before state validation allows bypass",
        )
        self.assertFalse(is_speculative_finding(item))

    def test_bookkeeping_only_medium_is_suppressed(self):
        item = finding(
            "medium",
            "Dropped terminal record leaves its excerpt entry unreferenced and its admission ID unaccounted",
        )
        self.assertTrue(is_speculative_finding(item))

    def test_bookkeeping_with_leak_is_kept(self):
        item = finding(
            "medium",
            "Dropped terminal record leaves its excerpt entry unreferenced and leaks memory",
        )
        self.assertFalse(is_speculative_finding(item))

    def test_medium_and_high_concrete_findings_are_kept(self):
        medium = finding("medium", "Admin allowlist matches unverified email")
        high = finding(
            "high",
            "Multiline secret screening bypass: credential check runs only on the anchor line",
        )
        critical = finding("critical", "Malformed record is counted as dropped")
        self.assertFalse(is_speculative_finding(medium))
        self.assertFalse(is_speculative_finding(high))
        self.assertFalse(is_speculative_finding(critical))

    def test_missing_fields_and_non_dict_entries_are_safe(self):
        findings = [
            "not-a-dict",
            {"severity": "low", "title": "Vague robustness note"},
            {"title": "Missing severity is left alone"},
            finding("low", "Scanner error ignored after loop"),
        ]
        kept = suppress_speculative_findings({}, findings)
        self.assertEqual(len(kept), 4)
        self.assertEqual(kept[0], "not-a-dict")
        self.assertEqual(kept[1]["title"], "Vague robustness note")
        self.assertEqual(kept[2]["title"], "Missing severity is left alone")
        self.assertEqual(kept[3]["title"], "Scanner error ignored after loop")

    def test_pipeline_result_suppresses_speculative_findings(self):
        class FindingAdapter:
            def review(self, job):
                return [
                    finding(
                        "low",
                        "null record dereference throws before name check",
                        file="metrics.ts",
                        line=7,
                        evidence='if (typeof record.name !== "string") {',
                    ),
                    finding(
                        "low",
                        "OAuth scope constant requests repo write access beyond identity",
                    ),
                    finding("high", "Secret screening bypass on continuation lines"),
                ]

        job = {
            "job_id": "job-fq-1",
            "repository": "org/repo",
            "commit_sha": "abcdef1",
            "mode": "review",
            "contents": [{"path": "metrics.ts", "content": TS_TRY_CATCH}],
        }
        result = ReviewPipeline(FindingAdapter(), config=PipelineConfig(max_retries=0)).run(job)
        self.assertEqual(result["status"], "completed")
        titles = [item["title"] for item in result["findings"]]
        self.assertNotIn("null record dereference throws before name check", titles)
        self.assertIn("OAuth scope constant requests repo write access beyond identity", titles)
        self.assertIn("Secret screening bypass on continuation lines", titles)

    def test_guard_is_invalidated_by_collection_mutation(self):
        source = """function first(items) {
  if (!items || items.length === 0) {
    return null;
  }
  items.clear();
  return items[0];
}
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.js",
            line=6,
            evidence="return items[0];",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_unfamiliar_impact_wording_is_kept(self):
        item = finding(
            "low",
            ">= operator rejects the supported maximum size",
            file="a.ts",
            line=1,
            evidence="if (size >= MAX_SIZE) return false;",
        )
        self.assertFalse(
            is_speculative_finding(item, "if (size >= MAX_SIZE) return false;\n")
        )

    def test_deferred_callback_throw_is_not_treated_as_handled(self):
        source = """function run(cb) {
  try {
    setTimeout(() => {
      cb();
      throw new Error("boom");
    }, 0);
  } catch (err) {
    return null;
  }
}
"""
        nested = finding(
            "low",
            "Function throws Error inside callback",
            file="a.js",
            line=4,
            evidence='throw new Error("boom");',
        )
        inline = finding(
            "low",
            "Function throws Error inside callback",
            file="a.js",
            line=3,
            evidence='setTimeout(() => { throw new Error("boom"); }, 0);',
        )
        self.assertFalse(is_speculative_finding(nested, source))
        self.assertFalse(is_speculative_finding(inline, source))

    def test_guard_must_match_first_element_access(self):
        source = """def first(items):
    if not items:
        return None
    return items[1]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=4,
            evidence="return items[1]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_guard_must_reach_the_cited_branch(self):
        source = """def first(items, enabled):
    if enabled:
        if not items:
            return None
    else:
        return items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=6,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_guard_block_must_exit_unconditionally(self):
        source = """def first(items, enabled):
    if not items:
        if enabled:
            return None
    return items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=5,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_non_idempotent_cleanup_repeat_is_kept(self):
        source = """def cleanup(pending, task):
    pending.remove(task)
    pending.remove(task)
"""
        item = finding(
            "low",
            "pending.remove called a second time",
            file="a.py",
            line=3,
            evidence="pending.remove(task)",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_specific_except_clause_must_match_exception_type(self):
        source = """def divide(a, b):
    try:
        return a / b
    except ValueError:
        return 0
"""
        item = finding(
            "low",
            "Division by zero raises ZeroDivisionError",
            file="a.py",
            line=3,
            evidence="return a / b",
        )
        self.assertFalse(is_speculative_finding(item, source))
        broad = source.replace("except ValueError:", "except Exception:")
        self.assertTrue(is_speculative_finding(item, broad))

    def test_negated_handled_claim_is_kept(self):
        source = """def parse(blob, schema):
    return loads(blob)
"""
        item = finding(
            "low",
            "No parse errors are caught for malformed input",
            file="a.py",
            line=2,
            evidence="return loads(blob)",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_short_circuit_nil_guard_requires_direct_receiver(self):
        nested_source = """def check(dto, id):
    if dto is None or dto.Job.JobID != id:
        return 1
    return 0
"""
        nested = "if dto is None or dto.Job.JobID != id:"
        low = finding("low", "Nil pointer dereferenced in validation", file="a.go", line=2, evidence=nested)
        medium = finding("medium", "Nil job pointer dereferenced in validation", file="a.go", line=2, evidence=nested)
        high = finding("high", "Nil job pointer dereferenced in validation", file="a.go", line=2, evidence=nested)
        self.assertFalse(is_speculative_finding(low, nested_source))
        self.assertFalse(is_speculative_finding(medium, nested_source))
        self.assertFalse(is_speculative_finding(high, nested_source))
        direct_source = """def check(dto, id):
    if dto is None or dto.Job != id:
        return 1
    return 0
"""
        direct = finding(
            "medium",
            "Nil job pointer dereferenced in validation",
            file="a.go",
            line=2,
            evidence="if dto is None or dto.Job != id:",
        )
        self.assertTrue(is_speculative_finding(direct, direct_source))

    def test_valid_records_dropped_counts_as_concrete_harm(self):
        item = finding("medium", "Valid records are counted as dropped")
        self.assertFalse(is_speculative_finding(item))

    def test_throw_inside_helper_arrow_in_callback_is_kept(self):
        source = """function run(cb) {
  try {
    setTimeout(() => {
      const helper = () => {
        throw new Error("boom");
      };
      helper();
    }, 0);
  } catch (err) {
    return null;
  }
}
"""
        item = finding(
            "low",
            "Function throws Error inside callback",
            file="a.js",
            line=5,
            evidence='throw new Error("boom");',
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_lock_released_twice_is_kept(self):
        source = """import threading

def run(lock):
    lock.acquire()
    lock.release()
    lock.release()
"""
        item = finding(
            "medium",
            "Lock released twice",
            file="a.py",
            line=5,
            evidence="lock.release()",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_enum_error_except_is_not_a_broad_handler(self):
        source = """class Error(Exception):
    pass

def first(items):
    try:
        return items[0]
    except Error:
        return None
"""
        item = finding(
            "low",
            "Empty list access raises IndexError in first",
            file="a.py",
            line=6,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))
        broad = source.replace("except Error:", "except Exception:")
        self.assertTrue(is_speculative_finding(item, broad))

    def test_short_circuit_guard_does_not_cover_or_branch(self):
        source = """def read(obj, enabled):
    if obj is not None and enabled or obj.value:
        return 1
    return 0
"""
        item = finding(
            "medium",
            "Nil pointer dereferenced on obj.value",
            file="a.py",
            line=2,
            evidence="if obj is not None and enabled or obj.value:",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_mixed_boolean_guard_condition_is_not_a_guard(self):
        source = """def first(items, enabled):
    if not items and enabled:
        return None
    return items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=4,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_wrapping_or_condition_is_not_a_guard(self):
        source = """def first(items, enabled):
    if items is not None or enabled:
        return None
    return items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=4,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_guard_invalidated_on_cited_line_is_kept(self):
        source = """def first(items):
    if not items:
        return None
    items.clear(); return items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=4,
            evidence="items.clear(); return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_call_result_bounds_guard_requires_trimmed_input(self):
        source = """package scan
func firstField(line string) string {
    val := line
    if val == "" {
        return ""
    }
    return strings.Fields(val)[0]
}
"""
        item = finding(
            "low",
            "Index out of range on empty value in firstField",
            file="scan.go",
            line=7,
            evidence="return strings.Fields(val)[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_augmented_assignment_invalidates_guard(self):
        source = """def first(items):
    if not items:
        return None
    items *= 0
    return items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=5,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_exception_handler_does_not_catch_base_exceptions(self):
        source = """import sys
def run():
    try:
        sys.exit(1)
    except Exception:
        return None
"""
        item = finding(
            "low",
            "Library call raises SystemExit in run",
            file="a.py",
            line=4,
            evidence="sys.exit(1)",
        )
        self.assertFalse(is_speculative_finding(item, source))
        broad = source.replace("except Exception:", "except BaseException:")
        self.assertTrue(is_speculative_finding(item, broad))

    def test_alias_mutation_invalidates_guard(self):
        source = """def first(items):
    alias = items
    if not items:
        return None
    alias.clear()
    return items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=6,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_python_handler_chain_does_not_span_separate_try(self):
        source = """def first(items):
    try:
        return items[0]
    except ValueError:
        return None

    try:
        return items[0]
    except Exception:
        return None
"""
        item = finding(
            "low",
            "Empty list access raises IndexError in first",
            file="a.py",
            line=3,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_unknown_typed_catch_is_not_catch_all(self):
        source = """function run() {
  try {
    work();
  } catch (Retryable e) {
    return null;
  }
}
"""
        item = finding(
            "low",
            "Library call raises Retryable in run",
            file="a.js",
            line=3,
            evidence="work();",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_mixed_or_and_guard_condition_is_not_a_guard(self):
        source = """def first(items, enabled, bypass):
    if not items and enabled or bypass:
        return None
    return items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=4,
            evidence="return items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_content_resolution_normalizes_separators_and_rejects_ambiguous_basename(self):
        guarded = """def f(items):
    x = 0
    if not items:
        return None
    return items[0]
"""
        mutated = """def f(items):
    x = 0
    if not items:
        return None
    items.clear(); return items[0]
"""
        job = {
            "contents": [
                {"path": "tests\\a.py", "content": guarded},
                {"path": "src\\a.py", "content": mutated},
            ]
        }
        item = finding(
            "low",
            "Index out of range on empty value in f",
            file="src/a.py",
            line=5,
            evidence="items.clear(); return items[0]",
        )
        self.assertEqual(len(suppress_speculative_findings(job, [item])), 1)
        ambiguous = {
            "contents": [
                {"path": "a/f.py", "content": guarded},
                {"path": "b/f.py", "content": "def f(items):\n    x = 0\n    y = 0\n    z = 0\n    return items[0]\n"},
            ]
        }
        item = finding(
            "low",
            "Index out of range on empty value in f",
            file="f.py",
            line=5,
            evidence="return items[0]",
        )
        self.assertEqual(len(suppress_speculative_findings(ambiguous, [item])), 1)

    def test_nil_short_circuit_does_not_prove_index_bounds(self):
        source = """def first(items):
    return items is not None and items[0]
"""
        item = finding(
            "low",
            "Index out of range on empty value in first",
            file="a.py",
            line=2,
            evidence="return items is not None and items[0]",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_js_null_guard_does_not_guard_undefined(self):
        source = """function read(obj) {
  return obj === null || obj.value;
}
"""
        item = finding(
            "medium",
            "Undefined pointer dereferenced on obj.value",
            file="a.js",
            line=2,
            evidence="return obj === null || obj.value;",
        )
        self.assertFalse(is_speculative_finding(item, source))
        safe = source.replace("=== null", "=== undefined")
        self.assertTrue(is_speculative_finding(item, safe))

    def test_short_circuit_guard_must_cover_all_accesses(self):
        source = """function read(obj) {
  return obj && obj.value || obj.fallback;
}
"""
        item = finding(
            "medium",
            "Null pointer dereferenced on obj.value",
            file="a.js",
            line=2,
            evidence="return obj && obj.value || obj.fallback;",
        )
        self.assertFalse(is_speculative_finding(item, source))

    def test_csharp_exception_filter_keeps_finding(self):
        source = """using System;
class C {
  string Read() {
    try {
      return Load();
    } catch (InvalidOperationException e) when (recover) {
      return null;
    }
  }
}
"""
        item = finding(
            "low",
            "Load raises InvalidOperationException in Read",
            file="a.cs",
            line=5,
            evidence="return Load();",
        )
        self.assertFalse(is_speculative_finding(item, source))


if __name__ == "__main__":
    unittest.main()

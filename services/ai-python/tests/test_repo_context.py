"""Tests for repo_context: deterministic, offline repository-context packs.

Fixtures follow the module contract: the repository on disk holds the
post-change (head) state, and the diff describes how it got there.
"""

import json
import os
import tempfile
import unittest

from repo_context import (
    RepoContextConfig,
    build_repo_context,
    estimate_tokens,
)


class RepoContextTestBase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def write(self, rel: str, content: str) -> str:
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return rel


class DiffParsingTests(RepoContextTestBase):
    def test_hunk_added_lines_track_context_lines_across_hunks(self) -> None:
        # Post state: inserts at new lines 2 and 12.
        post = (
            ["line1 = 1", "line1b = 2", "line2 = 2", "line3 = 3"]
            + [f"line{i} = {i}" for i in range(4, 11)]
            + ["line10 = 10", "line10b = 11", "line11 = 11", "line12 = 12"]
        )
        self.write("mod/vals.py", "\n".join(post) + "\n")
        diff = (
            "diff --git a/mod/vals.py b/mod/vals.py\n"
            "--- a/mod/vals.py\n"
            "+++ b/mod/vals.py\n"
            "@@ -1,3 +1,4 @@\n"
            " line1 = 1\n"
            "+line1b = 2\n"
            " line2 = 2\n"
            " line3 = 3\n"
            "@@ -10,3 +11,4 @@\n"
            " line10 = 10\n"
            "+line10b = 11\n"
            " line11 = 11\n"
            " line12 = 12\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual(len(ctx.files), 1)
        f = ctx.files[0]
        self.assertEqual(f.path, "mod/vals.py")
        self.assertEqual(f.status, "modified")
        self.assertEqual(f.added_count, 2)
        self.assertEqual(f.removed_count, 0)
        self.assertEqual(len(f.hunks), 2)
        self.assertEqual(f.hunks[0].added_lines, (2,))
        self.assertEqual(f.hunks[1].added_lines, (12,))

    def test_added_modified_deleted_statuses(self) -> None:
        self.write("new.py", "alpha = 1\nbeta = 2\n")
        self.write("keep.py", "value = 1\nextra = 2\n")
        diff = (
            "diff --git a/new.py b/new.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/new.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+alpha = 1\n"
            "+beta = 2\n"
            "diff --git a/keep.py b/keep.py\n"
            "--- a/keep.py\n"
            "+++ b/keep.py\n"
            "@@ -1,1 +1,2 @@\n"
            " value = 1\n"
            "+extra = 2\n"
            "diff --git a/gone.py b/gone.py\n"
            "deleted file mode 100644\n"
            "--- a/gone.py\n"
            "+++ /dev/null\n"
            "@@ -1,1 +0,0 @@\n"
            "-value = 1\n"
        )
        ctx = build_repo_context(diff, self.root)
        statuses = {f.path: f.status for f in ctx.files}
        self.assertEqual(
            statuses,
            {"new.py": "added", "keep.py": "modified", "gone.py": "deleted"},
        )
        self.assertEqual(
            {f.path: (f.added_count, f.removed_count) for f in ctx.files},
            {"new.py": (2, 0), "keep.py": (1, 0), "gone.py": (0, 1)},
        )

    def test_removed_header_lookalike_inside_hunk(self) -> None:
        self.write(
            "doc.py",
            "keep = 1\nopen('--- not-a-header')\nopen('+++ also-not')\n",
        )
        diff = (
            "diff --git a/doc.py b/doc.py\n"
            "--- a/doc.py\n"
            "+++ b/doc.py\n"
            "@@ -1,1 +1,3 @@\n"
            " keep = 1\n"
            "+open('--- not-a-header')\n"
            "+open('+++ also-not')\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual(len(ctx.files), 1)
        self.assertEqual(ctx.files[0].added_count, 2)
        self.assertEqual(ctx.files[0].hunks[0].added_lines, (2, 3))

    def test_empty_and_malformed_diffs_fail_soft(self) -> None:
        empty = build_repo_context("", self.root)
        self.assertEqual(empty.files, ())
        self.assertEqual(empty.snippets, ())
        self.assertEqual(empty.warnings, ())
        self.assertEqual(empty.budget.total_tokens, 0)

        garbage = build_repo_context("this is not a diff at all\n", self.root)
        self.assertEqual(garbage.files, ())
        self.assertTrue(
            any("no recognizable file headers" in w for w in garbage.warnings)
        )


class PythonContextTests(RepoContextTestBase):
    def test_cross_file_caller_found(self) -> None:
        self.write(
            "pkg/helpers.py",
            "def format_price(cents):\n"
            "    return f\"${cents / 100:.2f}\"\n"
            "\n"
            "def format_discounted(cents, pct):\n"
            "    return format_price(int(cents * (100 - pct)))\n",
        )
        self.write(
            "pkg/service.py",
            "from pkg.helpers import format_price, format_discounted\n"
            "\n"
            "def run(order):\n"
            "    return format_discounted(order.total, 10)\n",
        )
        diff = (
            "diff --git a/pkg/helpers.py b/pkg/helpers.py\n"
            "--- a/pkg/helpers.py\n"
            "+++ b/pkg/helpers.py\n"
            "@@ -1,2 +1,5 @@\n"
            " def format_price(cents):\n"
            "     return f\"${cents / 100:.2f}\"\n"
            "+\n"
            "+def format_discounted(cents, pct):\n"
            "+    return format_price(int(cents * (100 - pct)))\n"
        )
        ctx = build_repo_context(diff, self.root)

        defs = [s.name for s in ctx.changed_symbols if s.kind == "definition"]
        self.assertIn("format_discounted", defs)

        callers = [
            r for r in ctx.relations if r.kind == "caller" and r.symbol == "format_discounted"
        ]
        self.assertEqual(len(callers), 1)
        rel = callers[0]
        self.assertEqual(rel.caller_path, "pkg/service.py")
        self.assertEqual(rel.caller_symbol, "run")
        self.assertEqual(rel.target_path, "pkg/helpers.py")
        self.assertEqual(rel.target_line, 4)

        caller_snips = [
            s for s in ctx.snippets if s.source == "caller" and s.symbol == "format_discounted"
        ]
        self.assertEqual(len(caller_snips), 1)
        self.assertEqual(caller_snips[0].path, "pkg/service.py")
        self.assertEqual(caller_snips[0].role, "context")
        self.assertIn("format_discounted(order.total, 10)", caller_snips[0].content)

    def test_python_callee_and_definition_context(self) -> None:
        self.write(
            "pkg/helpers.py",
            "def format_price(cents):\n    return f\"${cents / 100:.2f}\"\n",
        )
        self.write(
            "pkg/service.py",
            "from pkg.helpers import format_price\n"
            "\n"
            "def run(order):\n"
            "    label = format_price(order.total)\n"
            "    return label.upper()\n",
        )
        diff = (
            "diff --git a/pkg/service.py b/pkg/service.py\n"
            "--- a/pkg/service.py\n"
            "+++ b/pkg/service.py\n"
            "@@ -2,3 +2,4 @@\n"
            "\n"
            " def run(order):\n"
            "+    label = format_price(order.total)\n"
            "+    return label.upper()\n"
        )
        ctx = build_repo_context(diff, self.root)
        callees = [r for r in ctx.relations if r.kind == "callee"]
        self.assertEqual(len(callees), 1)
        self.assertEqual(callees[0].symbol, "format_price")
        self.assertEqual(callees[0].caller_path, "pkg/service.py")
        self.assertEqual(callees[0].target_path, "pkg/helpers.py")
        self.assertEqual(callees[0].target_line, 1)

        def_snips = [s for s in ctx.snippets if s.source == "definition"]
        self.assertEqual(len(def_snips), 1)
        self.assertEqual(def_snips[0].path, "pkg/helpers.py")
        self.assertIn("format_price", def_snips[0].content)

    def test_surrounding_function_region_for_in_body_change(self) -> None:
        self.write(
            "pkg/helpers.py",
            "def format_price(cents):\n    return f\"${cents / 100:.2f}\"\n",
        )
        self.write(
            "pkg/service.py",
            "from pkg.helpers import format_price\n"
            "\n"
            "def run(order):\n"
            "    order.validate()\n"
            "    return format_price(order.total)\n",
        )
        diff = (
            "diff --git a/pkg/service.py b/pkg/service.py\n"
            "--- a/pkg/service.py\n"
            "+++ b/pkg/service.py\n"
            "@@ -2,3 +2,4 @@\n"
            "\n"
            " def run(order):\n"
            "+    order.validate()\n"
            "     return format_price(order.total)\n"
        )
        ctx = build_repo_context(diff, self.root)
        code = [s for s in ctx.code_snippets if s.path == "pkg/service.py"]
        self.assertEqual(len(code), 1)
        self.assertEqual((code[0].start_line, code[0].end_line), (3, 5))
        self.assertIn("def run(order):", code[0].content)
        self.assertIn("order.validate()", code[0].content)

    def test_added_file_uses_whole_body_as_region(self) -> None:
        self.write(
            "pkg/helpers.py",
            "def format_price(cents):\n    return f\"${cents / 100:.2f}\"\n",
        )
        self.write("pkg/extra.py", "def shout(text):\n    return text.upper()\n\n")
        diff = (
            "diff --git a/pkg/extra.py b/pkg/extra.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/pkg/extra.py\n"
            "@@ -0,0 +1,3 @@\n"
            "+def shout(text):\n"
            "+    return text.upper()\n"
            "+\n"
        )
        ctx = build_repo_context(diff, self.root)
        code = [s for s in ctx.code_snippets if s.path == "pkg/extra.py"]
        self.assertEqual(len(code), 1)
        self.assertEqual((code[0].start_line, code[0].end_line), (1, 3))
        self.assertIn("shout", [s.name for s in ctx.changed_symbols if s.kind == "definition"])

    def test_imports_extracted_python(self) -> None:
        self.write(
            "pkg/service.py",
            "from pkg.helpers import format_price\n"
            "import os\n"
            "\n"
            "def run(order):\n"
            "    return format_price(order.total)\n",
        )
        diff = (
            "diff --git a/pkg/service.py b/pkg/service.py\n"
            "--- a/pkg/service.py\n"
            "+++ b/pkg/service.py\n"
            "@@ -1,1 +1,2 @@\n"
            " from pkg.helpers import format_price\n"
            "+import os\n"
        )
        ctx = build_repo_context(diff, self.root)
        modules = {(i.path, i.module) for i in ctx.imports}
        self.assertEqual(
            modules,
            {("pkg/service.py", "pkg.helpers.format_price"), ("pkg/service.py", "os")},
        )

    def test_changed_test_file_is_packed_as_test_context(self) -> None:
        self.write(
            "pkg/helpers.py",
            "def format_price(cents):\n    return f\"${cents / 100:.2f}\"\n",
        )
        self.write(
            "tests/test_service.py",
            "from pkg.helpers import format_price\n"
            "\n"
            "def test_format():\n"
            "    assert format_price(150) == '$1.50'\n"
            "\n"
            "def test_zero():\n"
            "    assert format_price(0) == '$0.00'\n"
            "\n"
            "def test_negative():\n"
            "    assert format_price(-1) == '$-0.01'\n"
            "\n"
            "def test_two():\n"
            "    assert format_price(2) == '$0.02'\n"
            "\n"
            "def test_hundred():\n"
            "    assert format_price(100) == '$1.00'\n",
        )
        diff = (
            "diff --git a/tests/test_service.py b/tests/test_service.py\n"
            "--- a/tests/test_service.py\n"
            "+++ b/tests/test_service.py\n"
            "@@ -3,3 +3,6 @@\n"
            " def test_format():\n"
            "     assert format_price(150) == '$1.50'\n"
            "+\n"
            "+def test_zero():\n"
            "+    assert format_price(0) == '$0.00'\n"
            " \n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertTrue(ctx.tests)
        test = ctx.tests[0]
        self.assertEqual(test.source, "test")
        self.assertEqual(test.role, "context")
        self.assertEqual(test.path, "tests/test_service.py")
        # The test view covers the whole file, not just the changed region.
        self.assertIn("def test_hundred():", test.content)
        self.assertIn(
            "test_zero", {s.name for s in ctx.changed_symbols if s.kind == "definition"}
        )
        self.assertIn(
            "format_price",
            {s.name for s in ctx.changed_symbols if s.kind == "reference"},
        )


class RegexLanguageTests(RepoContextTestBase):
    def test_go_cross_file_caller_and_brace_span(self) -> None:
        self.write(
            "email/email.go",
            "package email\n"
            "\n"
            "func SendReminder(addr string) error {\n"
            "\treturn SendInvite(addr)\n"
            "}\n"
            "\n"
            "func SendInvite(addr string) error {\n"
            "\tif addr == \"\" {\n"
            "\t\treturn ErrEmpty\n"
            "\t}\n"
            "\treturn nil\n"
            "}\n",
        )
        self.write(
            "main.go",
            "package main\n"
            "\n"
            "import \"app/email\"\n"
            "\n"
            "func main() {\n"
            "\terr := email.SendInvite(\"a@b.c\")\n"
            "\t_ = err\n"
            "}\n",
        )
        diff = (
            "diff --git a/email/email.go b/email/email.go\n"
            "--- a/email/email.go\n"
            "+++ b/email/email.go\n"
            "@@ -1,3 +1,7 @@\n"
            " package email\n"
            "\n"
            "+func SendReminder(addr string) error {\n"
            "+\treturn SendInvite(addr)\n"
            "+}\n"
            "+\n"
            " func SendInvite(addr string) error {\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertIn(
            "SendReminder",
            [s.name for s in ctx.changed_symbols if s.kind == "definition"],
        )
        reminder = next(d for d in ctx.definitions if d.name == "SendReminder")
        self.assertEqual(reminder.language, "go")
        self.assertEqual(reminder.line, 3)
        self.assertEqual(reminder.end_line, 5)

        self.assertEqual(
            [r for r in ctx.relations if r.kind == "caller" and r.symbol == "SendReminder"],
            [],
        )
        invite_callers = [
            r for r in ctx.relations if r.kind == "caller" and r.symbol == "SendInvite"
        ]
        self.assertEqual(
            {r.caller_path for r in invite_callers},
            {"email/email.go", "main.go"},
        )
        cross = [r for r in invite_callers if r.caller_path == "main.go"]
        self.assertEqual(cross[0].caller_symbol, "main")

        callees = [
            r for r in ctx.relations if r.kind == "callee" and r.symbol == "SendInvite"
        ]
        self.assertEqual(len(callees), 1)
        self.assertEqual(callees[0].caller_path, "email/email.go")
        self.assertEqual(callees[0].target_path, "email/email.go")
        self.assertEqual(callees[0].target_line, 7)

        caller_snips = [
            s for s in ctx.snippets if s.source == "caller" and s.symbol == "SendInvite"
        ]
        # The same-file caller is already inside the changed region; the
        # cross-file caller in main.go is the one packed as context.
        self.assertEqual([s.path for s in caller_snips], ["main.go"])

    def test_go_receiver_method_qualified_name(self) -> None:
        self.write(
            "store/store.go",
            "package store\n"
            "\n"
            "type Store struct{}\n"
            "\n"
            "func (s *Store) Put(key string) {\n"
            "\t_ = key\n"
            "}\n"
            "\n"
            "func (s *Store) Get(key string) string {\n"
            "\treturn key\n"
            "}\n",
        )
        diff = (
            "diff --git a/store/store.go b/store/store.go\n"
            "--- a/store/store.go\n"
            "+++ b/store/store.go\n"
            "@@ -1,5 +1,9 @@\n"
            " package store\n"
            "\n"
            " type Store struct{}\n"
            "+\n"
            "+func (s *Store) Put(key string) {\n"
            "+\t_ = key\n"
            "+}\n"
            "\n"
            " func (s *Store) Get(key string) string {\n"
        )
        ctx = build_repo_context(diff, self.root)
        put = next(d for d in ctx.definitions if d.name == "Put")
        self.assertEqual(put.qualified, "Store.Put")
        self.assertEqual(put.kind, "func")

    def test_typescript_definitions(self) -> None:
        self.write(
            "src/ui.ts",
            "export function render(node: string): string {\n"
            "  const badge = format(node);\n"
            "  const w = new Widget();\n"
            "  w.mount();\n"
            "  const label = build([badge]);\n"
            "  render(badge);\n"
            "  return node.trim();\n"
            "}\n"
            "\n"
            "export const build = (parts: string[]) =>\n"
            "  parts.join(',');\n"
            "\n"
            "export class Widget {\n"
            "  mount(): void {}\n"
            "}\n"
            "\n"
            "function format(node: string): string {\n"
            "  return node.toLowerCase();\n"
            "}\n",
        )
        diff = (
            "diff --git a/src/ui.ts b/src/ui.ts\n"
            "--- a/src/ui.ts\n"
            "+++ b/src/ui.ts\n"
            "@@ -1,3 +1,8 @@\n"
            " export function render(node: string): string {\n"
            "+  const badge = format(node);\n"
            "+  const w = new Widget();\n"
            "+  w.mount();\n"
            "+  const label = build([badge]);\n"
            "+  render(badge);\n"
            "   return node.trim();\n"
            "}\n"
            "@@ -8,3 +13,7 @@\n"
            " export class Widget {\n"
            "   mount(): void {}\n"
            "}\n"
            "+\n"
            "+function format(node: string): string {\n"
            "+  return node.toLowerCase();\n"
            "+}\n"
        )
        ctx = build_repo_context(diff, self.root)
        by_name = {d.name: d for d in ctx.definitions}
        for name in ("render", "build", "Widget", "mount", "format"):
            self.assertIn(name, by_name)
        self.assertEqual(by_name["render"].kind, "function")
        self.assertEqual(by_name["build"].kind, "function")
        self.assertEqual(by_name["Widget"].kind, "class")
        self.assertEqual(by_name["mount"].kind, "method")
        self.assertEqual(by_name["format"].kind, "function")
        refs = {s.name for s in ctx.changed_symbols if s.kind == "reference"}
        self.assertTrue({"Widget", "mount", "build", "render"} <= refs)
        # A symbol defined on a changed line is a definition, not a reference.
        self.assertNotIn("format", refs)
        self.assertIn(
            "format", {s.name for s in ctx.changed_symbols if s.kind == "definition"}
        )

    def test_rust_and_java_definitions(self) -> None:
        self.write(
            "src/lib.rs",
            "pub struct Meter;\n"
            "\n"
            "impl Meter {\n"
            "    pub fn reset(&self) {}\n"
            "\n"
            "    pub fn measure(&self) -> u32 {\n"
            "        1\n"
            "    }\n"
            "}\n",
        )
        self.write(
            "java/src/app/Calc.java",
            "package app;\n"
            "\n"
            "public class Calc {\n"
            "    public int sub(int a, int b) {\n"
            "        return a - b;\n"
            "    }\n"
            "\n"
            "    public int add(int a, int b) {\n"
            "        return a + b;\n"
            "    }\n"
            "}\n",
        )
        diff = (
            "diff --git a/src/lib.rs b/src/lib.rs\n"
            "--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n"
            "@@ -3,3 +3,5 @@\n"
            " impl Meter {\n"
            "+    pub fn reset(&self) {}\n"
            "+\n"
            "     pub fn measure(&self) -> u32 {\n"
            "         1\n"
            "     }\n"
            "diff --git a/java/src/app/Calc.java b/java/src/app/Calc.java\n"
            "--- a/java/src/app/Calc.java\n"
            "+++ b/java/src/app/Calc.java\n"
            "@@ -3,2 +3,6 @@\n"
            " public class Calc {\n"
            "+    public int sub(int a, int b) {\n"
            "+        return a - b;\n"
            "+    }\n"
            "+\n"
            "     public int add(int a, int b) {\n"
        )
        ctx = build_repo_context(diff, self.root)
        by_name = {d.name: d for d in ctx.definitions}
        self.assertIn("reset", by_name)
        self.assertEqual(by_name["reset"].language, "rust")
        self.assertEqual(by_name["reset"].qualified, "Meter::reset")
        self.assertIn("sub", by_name)
        self.assertEqual(by_name["sub"].language, "java")
        self.assertEqual(by_name["sub"].qualified, "Calc.sub")
        self.assertEqual(
            {s.name for s in ctx.changed_symbols if s.kind == "definition"},
            {"reset", "sub"},
        )

    def test_regex_caller_fallback_for_go(self) -> None:
        self.write(
            "util.go",
            "package util\n"
            "\n"
            "// Clamp now guards negatives.\n"
            "func Clamp(v int) int {\n"
            "\treturn v\n"
            "}\n",
        )
        self.write(
            "api.go",
            "package main\n"
            "\n"
            "import \"app/util\"\n"
            "\n"
            "func handler() int {\n"
            "\treturn util.Clamp(5)\n"
            "}\n",
        )
        diff = (
            "diff --git a/util.go b/util.go\n"
            "--- a/util.go\n"
            "+++ b/util.go\n"
            "@@ -1,3 +1,4 @@\n"
            " package util\n"
            "\n"
            "+// Clamp now guards negatives.\n"
            " func Clamp(v int) int {\n"
        )
        ctx = build_repo_context(diff, self.root)
        callers = [
            r for r in ctx.relations if r.kind == "caller" and r.symbol == "Clamp"
        ]
        self.assertEqual(len(callers), 1)
        self.assertEqual(callers[0].caller_path, "api.go")
        self.assertEqual(callers[0].caller_symbol, "handler")
        self.assertEqual(callers[0].target_path, "util.go")

    def test_imports_for_regex_languages(self) -> None:
        self.write(
            "a/main.go",
            "package main\n"
            "// touch\n"
            "\n"
            "import (\n"
            "\t\"fmt\"\n"
            "\t\"app/util\"\n"
            ")\n"
            "\n"
            "func main() { fmt.Print(util.X) }\n",
        )
        self.write("a/mod.rs", "use std::collections::HashMap;\n// touch\npub fn f() {}\n")
        diff = (
            "diff --git a/a/main.go b/a/main.go\n"
            "--- a/a/main.go\n"
            "+++ b/a/main.go\n"
            "@@ -1,2 +1,3 @@\n"
            " package main\n"
            "+// touch\n"
            "\n"
            "diff --git a/a/mod.rs b/a/mod.rs\n"
            "--- a/a/mod.rs\n"
            "+++ b/a/mod.rs\n"
            "@@ -1,2 +1,3 @@\n"
            " use std::collections::HashMap;\n"
            "+// touch\n"
            " pub fn f() {}\n"
        )
        ctx = build_repo_context(diff, self.root)
        modules = {(i.path, i.module) for i in ctx.imports}
        self.assertIn(("a/main.go", "fmt"), modules)
        self.assertIn(("a/main.go", "app/util"), modules)
        self.assertIn(("a/mod.rs", "std::collections::HashMap"), modules)


def _added_file_diff(name: str, body_lines: list[str]) -> str:
    header = (
        f"diff --git a/{name} b/{name}\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        f"+++ b/{name}\n"
        f"@@ -0,0 +1,{len(body_lines)} @@\n"
    )
    return header + "".join(f"+{line}\n" for line in body_lines)


def _filler_body(count: int) -> list[str]:
    lines: list[str] = []
    for i in range(count):
        lines.append(f"def filler_{i}():")
        lines.append(f"    return {i} * 2")
    return lines


class BudgetTests(RepoContextTestBase):
    def test_one_to_one_split_respected_on_both_sides(self) -> None:
        diff_parts: list[str] = []
        for n in range(4):
            body = _filler_body(8)
            self.write(f"big_{n}.py", "\n".join(body) + "\n")
            diff_parts.append(_added_file_diff(f"big_{n}.py", body))
        for n in range(15):
            self.write(
                f"caller_{n}.py",
                "def user():\n"
                "    a = filler_0()\n"
                "    b = filler_1()\n"
                "    c = filler_2()\n"
                "    total = a + b + c\n"
                "    scaled = total * 3\n"
                "    adjusted = scaled - 7\n"
                "    verified = adjusted > 0\n"
                "    flagged = verified and scaled > 2\n"
                "    return flagged\n",
            )
        diff = "".join(diff_parts)
        config = RepoContextConfig(max_total_tokens=400)
        ctx = build_repo_context(diff, self.root, config=config)

        self.assertEqual(ctx.budget.half_tokens, 200)
        self.assertLessEqual(ctx.budget.code_tokens, 200)
        self.assertLessEqual(ctx.budget.context_tokens, 200)
        self.assertEqual(
            ctx.budget.total_tokens,
            ctx.budget.code_tokens + ctx.budget.context_tokens,
        )
        self.assertGreater(ctx.budget.code_tokens, 150)
        self.assertGreater(ctx.budget.context_tokens, 150)
        self.assertGreater(ctx.budget.code_omitted, 0)
        self.assertGreater(ctx.budget.context_omitted, 0)

    def test_halves_are_independent_no_spillover(self) -> None:
        self.write(
            "helper.py",
            "def helper_fn():\n    helper_fn()\n    return 1\n",
        )
        for n in range(8):
            self.write(
                f"user_{n}.py",
                f"def run_user_{n}():\n    step_one()\n    return helper_fn()\n",
            )
        diff = (
            "diff --git a/helper.py b/helper.py\n"
            "--- a/helper.py\n"
            "+++ b/helper.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def helper_fn():\n"
            "+    helper_fn()\n"
            "     return 1\n"
        )
        config = RepoContextConfig(max_total_tokens=400)
        ctx = build_repo_context(diff, self.root, config=config)
        self.assertLessEqual(ctx.budget.code_tokens, 200)
        self.assertLessEqual(ctx.budget.context_tokens, 200)
        self.assertLess(ctx.budget.code_tokens, 100)
        self.assertGreater(ctx.budget.context_tokens, 100)
        # The same-file caller region duplicates the changed region and is
        # not packed twice.
        self.assertEqual(
            [s.path for s in ctx.snippets if s.source == "caller"],
            [f"user_{n}.py" for n in range(8)],
        )

    def test_snippet_truncation_respects_max_snippet_tokens(self) -> None:
        body = _filler_body(200)
        self.write("big.py", "\n".join(body) + "\n")
        diff = _added_file_diff("big.py", body)
        config = RepoContextConfig(max_total_tokens=12000, max_snippet_tokens=100)
        ctx = build_repo_context(diff, self.root, config=config)
        self.assertTrue(ctx.snippets)
        for snippet in ctx.snippets:
            self.assertLessEqual(snippet.tokens, 100)
        self.assertTrue(any(s.truncated for s in ctx.snippets))
        for snippet in ctx.snippets:
            self.assertEqual(snippet.tokens, estimate_tokens(snippet.content))

    def test_config_validation(self) -> None:
        with self.assertRaises(ValueError):
            RepoContextConfig(max_total_tokens=0)
        with self.assertRaises(ValueError):
            RepoContextConfig(max_total_tokens=31)
        with self.assertRaises(ValueError):
            RepoContextConfig(max_snippet_tokens=-1)
        with self.assertRaises(ValueError):
            RepoContextConfig(max_scan_files=True)
        with self.assertRaises(TypeError):
            build_repo_context(b"bytes diff", self.root)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            build_repo_context("diff", 123)  # type: ignore[arg-type]


class FailSoftTests(RepoContextTestBase):
    def test_missing_changed_file_fails_soft_with_warning(self) -> None:
        self.write(
            "present.py",
            "def survivor():\n    return 1\n\ndef kick():\n    return survivor()\n",
        )
        diff = (
            "diff --git a/absent.py b/absent.py\n"
            "--- a/absent.py\n"
            "+++ b/absent.py\n"
            "@@ -1,1 +1,2 @@\n"
            " def gone():\n"
            "+    return 2\n"
            "diff --git a/present.py b/present.py\n"
            "--- a/present.py\n"
            "+++ b/present.py\n"
            "@@ -1,2 +1,5 @@\n"
            " def survivor():\n"
            "     return 1\n"
            "+\n"
            "+def kick():\n"
            "+    return survivor()\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual([f.path for f in ctx.files], ["absent.py", "present.py"])
        self.assertTrue(
            any(w.startswith("changed file not readable: absent.py") for w in ctx.warnings)
        )
        self.assertEqual(
            [s.name for s in ctx.changed_symbols if s.kind == "definition"],
            ["kick"],
        )
        self.assertTrue(ctx.snippets)
        callees = [r for r in ctx.relations if r.kind == "callee" and r.symbol == "survivor"]
        self.assertEqual(len(callees), 1)
        self.assertEqual(callees[0].target_line, 1)

    def test_deleted_file_absent_on_disk_is_not_a_warning(self) -> None:
        diff = (
            "diff --git a/gone.py b/gone.py\n"
            "deleted file mode 100644\n"
            "--- a/gone.py\n"
            "+++ /dev/null\n"
            "@@ -1,1 +0,0 @@\n"
            "-value = 1\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual(ctx.files[0].status, "deleted")
        self.assertEqual(ctx.warnings, ())
        self.assertEqual(ctx.snippets, ())

    def test_unsafe_diff_paths_are_rejected(self) -> None:
        diff = (
            "diff --git a/../evil.py b/../evil.py\n"
            "--- a/../evil.py\n"
            "+++ b/../evil.py\n"
            "@@ -1,1 +1,2 @@\n"
            "-x\n"
            "+y\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual(ctx.files, ())
        self.assertTrue(any("unsafe diff path skipped" in w for w in ctx.warnings))
        self.assertEqual(ctx.snippets, ())

    def test_oversized_repo_files_are_skipped_with_warning(self) -> None:
        self.write("big_data.py", "x = 1\n" * 400)
        self.write("small.py", "def tiny():\n    tiny()\n    return 1\n")
        diff = (
            "diff --git a/small.py b/small.py\n"
            "--- a/small.py\n"
            "+++ b/small.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def tiny():\n"
            "+    tiny()\n"
            "     return 1\n"
        )
        config = RepoContextConfig(max_file_bytes=256)
        ctx = build_repo_context(diff, self.root, config=config)
        self.assertTrue(
            any("file too large, skipped: big_data.py" in w for w in ctx.warnings)
        )
        self.assertIn("tiny", [d.name for d in ctx.definitions])

    def test_oversized_changed_file_fails_soft(self) -> None:
        self.write("huge.py", "y = 2\n" * 400)
        diff = (
            "diff --git a/huge.py b/huge.py\n"
            "--- a/huge.py\n"
            "+++ b/huge.py\n"
            "@@ -1,1 +1,2 @@\n"
            " y = 2\n"
            "+z = 3\n"
        )
        config = RepoContextConfig(max_file_bytes=128)
        ctx = build_repo_context(diff, self.root, config=config)
        self.assertTrue(any("changed file too large: huge.py" in w for w in ctx.warnings))
        self.assertEqual(ctx.changed_symbols, ())

    def test_scan_bounds_stop_early_with_warning(self) -> None:
        self.write("one.py", "a = 1\nb = a\n")
        self.write("two.py", "b = 2\n")
        diff = (
            "diff --git a/one.py b/one.py\n"
            "--- a/one.py\n"
            "+++ b/one.py\n"
            "@@ -1,1 +1,2 @@\n"
            " a = 1\n"
            "+b = a\n"
        )
        config = RepoContextConfig(max_scan_files=1)
        ctx = build_repo_context(diff, self.root, config=config)
        self.assertTrue(any("scan stopped early" in w for w in ctx.warnings))

    def test_missing_repo_root_fails_soft(self) -> None:
        diff = (
            "diff --git a/x.py b/x.py\n"
            "--- a/x.py\n"
            "+++ b/x.py\n"
            "@@ -1,1 +1,2 @@\n"
            " a = 1\n"
            "+b = 2\n"
        )
        ctx = build_repo_context(diff, os.path.join(self.root, "does-not-exist"))
        self.assertEqual(len(ctx.files), 1)
        self.assertTrue(
            any(w.startswith("repository root not found") for w in ctx.warnings)
        )
        self.assertEqual(ctx.snippets, ())

    def test_binary_and_text_files_are_ignored(self) -> None:
        self.write("logo.png", "pretend binary")
        self.write("notes.txt", "plain text\nmore text\n")
        diff = (
            "diff --git a/logo.png b/logo.png\n"
            "--- a/logo.png\n"
            "+++ b/logo.png\n"
            "GIT binary patch\n"
            "literal 10\n"
            "\n"
            "diff --git a/notes.txt b/notes.txt\n"
            "--- a/notes.txt\n"
            "+++ b/notes.txt\n"
            "@@ -1,1 +1,2 @@\n"
            " plain text\n"
            "+more text\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual(
            {f.path: (f.status, f.language) for f in ctx.files},
            {"logo.png": ("modified", "text"), "notes.txt": ("modified", "text")},
        )
        self.assertEqual(ctx.snippets, ())
        self.assertEqual(ctx.changed_symbols, ())

    def test_python_syntax_error_fails_soft(self) -> None:
        self.write("broken.py", "def oops(:\n    return 1\n    pass\n")
        diff = (
            "diff --git a/broken.py b/broken.py\n"
            "--- a/broken.py\n"
            "+++ b/broken.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def oops(:\n"
            "+    return 1\n"
            "     pass\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertTrue(any("failed to parse: broken.py" in w for w in ctx.warnings))


class ReviewRound2FixTests(RepoContextTestBase):
    def test_python_callee_uses_import_binding_not_path_order(self) -> None:
        self.write("alpha.py", "def util_fn():\n    return 1\n")
        self.write("beta.py", "def util_fn():\n    return 2\n")
        self.write(
            "caller.py",
            "from beta import util_fn\n"
            "\n"
            "def run():\n"
            "    first = util_fn()\n"
            "    return first\n",
        )
        diff = (
            "diff --git a/caller.py b/caller.py\n"
            "--- a/caller.py\n"
            "+++ b/caller.py\n"
            "@@ -2,2 +2,4 @@\n"
            "\n"
            " def run():\n"
            "+    first = util_fn()\n"
            "+    return first\n"
        )
        ctx = build_repo_context(diff, self.root)
        callees = [
            r for r in ctx.relations if r.kind == "callee" and r.symbol == "util_fn"
        ]
        self.assertEqual(len(callees), 1)
        self.assertEqual(callees[0].target_path, "beta.py")

    def test_python_callee_ambiguous_without_binding_is_skipped(self) -> None:
        self.write("alpha.py", "def util_fn():\n    return 1\n")
        self.write("beta.py", "def util_fn():\n    return 2\n")
        self.write(
            "caller.py",
            "\n"
            "def run():\n"
            "    first = util_fn()\n"
            "    return first\n",
        )
        diff = (
            "diff --git a/caller.py b/caller.py\n"
            "--- a/caller.py\n"
            "+++ b/caller.py\n"
            "@@ -1,2 +1,4 @@\n"
            "\n"
            " def run():\n"
            "+    first = util_fn()\n"
            "+    return first\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual(
            [r for r in ctx.relations if r.kind == "callee"], []
        )

    def test_go_aliased_and_dot_single_imports(self) -> None:
        self.write(
            "a/main.go",
            "package main\n"
            "// touch\n"
            "\n"
            "import jsoniter \"example/json\"\n"
            "import . \"fmt\"\n"
            "\n"
            "func main() { _ = jsoniter.Config{} }\n",
        )
        diff = (
            "diff --git a/a/main.go b/a/main.go\n"
            "--- a/a/main.go\n"
            "+++ b/a/main.go\n"
            "@@ -1,2 +1,3 @@\n"
            " package main\n"
            "+// touch\n"
            "\n"
        )
        ctx = build_repo_context(diff, self.root)
        modules = {(i.path, i.module) for i in ctx.imports}
        self.assertIn(("a/main.go", "example/json"), modules)
        self.assertIn(("a/main.go", "fmt"), modules)

    def test_braceless_declaration_spans_stop_early(self) -> None:
        self.write(
            "src/stats.ts",
            "export const total = (xs: number[]) =>\n"
            "  xs.reduce((a, b) => a + b, 0);\n"
            "\n"
            "export class Bucket {\n"
            "  fill(): void {}\n"
            "}\n",
        )
        ts_diff = (
            "diff --git a/src/stats.ts b/src/stats.ts\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/src/stats.ts\n"
            "@@ -0,0 +1,6 @@\n"
            "+export const total = (xs: number[]) =>\n"
            "+  xs.reduce((a, b) => a + b, 0);\n"
            "+\n"
            "+export class Bucket {\n"
            "+  fill(): void {}\n"
            "+}\n"
        )
        ctx = build_repo_context(ts_diff, self.root)
        by_name = {d.name: d for d in ctx.definitions}
        self.assertEqual((by_name["total"].line, by_name["total"].end_line), (1, 2))
        self.assertEqual((by_name["Bucket"].line, by_name["Bucket"].end_line), (4, 6))

        self.write(
            "src/point.rs",
            "pub struct Point;\n"
            "\n"
            "impl Point {\n"
            "    pub fn coord(&self) -> u32 {\n"
            "        1\n"
            "    }\n"
            "}\n",
        )
        rs_diff = (
            "diff --git a/src/point.rs b/src/point.rs\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/src/point.rs\n"
            "@@ -0,0 +1,8 @@\n"
            "+pub struct Point;\n"
            "+\n"
            "+impl Point {\n"
            "+    pub fn coord(&self) -> u32 {\n"
            "+        1\n"
            "+    }\n"
            "+}\n"
            "+\n"
        )
        ctx = build_repo_context(rs_diff, self.root)
        by_name = {d.name: d for d in ctx.definitions}
        self.assertEqual(by_name["Point"].end_line, 1)
        self.assertEqual(by_name["coord"].qualified, "Point::coord")

    def test_unrelated_tests_are_not_packed(self) -> None:
        self.write(
            "helpers.py",
            "def used_fn():\n    return 1\n",
        )
        self.write(
            "tests/test_other.py",
            "def test_something_else():\n    assert True\n",
        )
        diff = (
            "diff --git a/helpers.py b/helpers.py\n"
            "--- a/helpers.py\n"
            "+++ b/helpers.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def used_fn():\n"
            "+    used_fn()\n"
            "     return 1\n"
        )
        config = RepoContextConfig(max_total_tokens=400)
        ctx = build_repo_context(diff, self.root, config=config)
        self.assertEqual(ctx.tests, ())
        empty = build_repo_context("", self.root, config=config)
        self.assertEqual(empty.snippets, ())
        self.assertEqual(empty.budget.total_tokens, 0)



    def _fixture(self) -> str:
        self.write(
            "pkg/helpers.py",
            "def format_price(cents):\n    cents = max(0, cents)\n"
            "    return f\"${cents / 100:.2f}\"\n",
        )
        self.write(
            "pkg/service.py",
            "from pkg.helpers import format_price\n"
            "\n"
            "def run(order):\n    return format_price(order.total)\n",
        )
        self.write(
            "tests/test_service.py",
            "from pkg.helpers import format_price\n"
            "def test_it():\n    assert format_price(1)\n",
        )
        return (
            "diff --git a/pkg/helpers.py b/pkg/helpers.py\n"
            "--- a/pkg/helpers.py\n"
            "+++ b/pkg/helpers.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def format_price(cents):\n"
            "+    cents = max(0, cents)\n"
            "     return f\"${cents / 100:.2f}\"\n"
        )

    def test_same_inputs_produce_identical_packs(self) -> None:
        diff = self._fixture()
        first = build_repo_context(diff, self.root)
        second = build_repo_context(diff, self.root)
        self.assertEqual(first.to_dict(), second.to_dict())

    def test_to_dict_is_json_serializable(self) -> None:
        diff = self._fixture()
        ctx = build_repo_context(diff, self.root)
        payload = json.dumps(ctx.to_dict())
        self.assertIn("relations", payload)
        self.assertIn("budget", payload)
        self.assertIn("tests", payload)

    def test_module_has_no_network_or_subprocess_imports(self) -> None:
        module_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "repo_context.py"
        )
        with open(module_path, "r", encoding="utf-8") as fh:
            source = fh.read()
        for forbidden in (
            "socket", "urllib", "http.client", "requests", "urlopen",
            "subprocess", "httpx", "aiohttp",
        ):
            self.assertNotIn(forbidden, source)



class Round3FixTests(RepoContextTestBase):
    """Regression tests for the round-3 review findings."""

    def test_deeply_nested_expression_fails_soft(self) -> None:
        # A long addition chain nests the AST deeply enough to exhaust the
        # interpreter stack; one hostile file must degrade to a warning,
        # never abort the whole build.
        source = "x = " + "(" * 4000 + "1" + ")" * 4000 + "\n"
        self.write("deep.py", source)
        diff = (
            "diff --git a/deep.py b/deep.py\n"
            "--- a/deep.py\n"
            "+++ b/deep.py\n"
            "@@ -1,1 +1,1 @@\n"
            "-x = 1\n"
            "+x = 2\n"
        )
        self.write("deep.py", "x = 2\n" + source)
        ctx = build_repo_context(diff, self.root)
        self.assertTrue(
            any("deep.py" in w or "failed to parse" in w for w in ctx.warnings),
            ctx.warnings,
        )

    def test_plain_diff_dev_null_addition_is_added(self) -> None:
        diff = (
            "--- /dev/null\n"
            "+++ b/new.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+value = 1\n"
            "+print(value)\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual([f.status for f in ctx.files], ["added"])
        self.assertEqual(ctx.files[0].path, "new.py")

    def test_mode_only_git_patch_is_modified(self) -> None:
        diff = (
            "diff --git a/run.sh b/run.sh\n"
            "old mode 100644\n"
            "new mode 100755\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual([f.status for f in ctx.files], ["modified"])
        self.assertEqual(ctx.files[0].path, "run.sh")

    def test_plain_diff_consecutive_files_keep_their_own_hunks(self) -> None:
        diff = (
            "--- a/one.py\n"
            "+++ b/one.py\n"
            "@@ -1,1 +1,2 @@\n"
            " a = 1\n"
            "+b = 2\n"
            "--- a/two.py\n"
            "+++ b/two.py\n"
            "@@ -1,1 +1,2 @@\n"
            " c = 3\n"
            "+d = 4\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual([f.path for f in ctx.files], ["one.py", "two.py"])
        by_path = {f.path: f for f in ctx.files}
        self.assertEqual(by_path["one.py"].hunks[0].added_lines, (2,))
        self.assertEqual(by_path["two.py"].hunks[0].added_lines, (2,))

    def test_git_quoted_path_gets_code_context(self) -> None:
        # +++ "b/caf\303\251.py" is café.py; keeping the quotes broke
        # language detection and the file contributed no code context.
        header = (
            'diff --git a/caf\\303\\251.py b/caf\\303\\251.py\n'
            '--- "a/caf\\303\\251.py"\n'
            '+++ "b/caf\\303\\251.py"\n'
        )
        self.write("café.py", "def CAFE():\n    return 1\n    return 2\n")
        diff = header + "@@ -1,1 +1,2 @@\n def CAFE():\n+    return 2\n"
        ctx = build_repo_context(diff, self.root)
        self.assertEqual([f.path for f in ctx.files], ["café.py"])
        self.assertEqual([f.language for f in ctx.files], ["python"])
        self.assertTrue(
            any(s.path == "café.py" for s in ctx.snippets),
            [s.path for s in ctx.snippets],
        )

    def test_embedded_nul_in_diff_path_is_rejected(self) -> None:
        diff = (
            "diff --git a/bad\x00.py b/bad\x00.py\n"
            "--- a/bad\x00.py\n"
            "+++ b/bad\x00.py\n"
            "@@ -1,1 +1,1 @@\n"
            "-x = 1\n"
            "+x = 2\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual(ctx.files, ())
        self.assertTrue(
            any("unsafe diff path" in w for w in ctx.warnings), ctx.warnings
        )

    def test_removal_only_hunk_keeps_context_anchors(self) -> None:
        # Removing a guard from a surviving function still needs the
        # surrounding function region and its callers as context.
        self.write(
            "guard.py",
            "def check(x):\n    return x\n\n\ndef run(x):\n    return check(x)\n",
        )
        diff = (
            "diff --git a/guard.py b/guard.py\n"
            "--- a/guard.py\n"
            "+++ b/guard.py\n"
            "@@ -2,1 +2,0 @@\n"
            "-    if not x:\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertTrue(ctx.snippets)
        code_paths = [s.path for s in ctx.code_snippets]
        self.assertIn("guard.py", code_paths)

    def test_truncated_snippet_reports_the_retained_range(self) -> None:
        # A snippet cut to the token budget must not claim lines its
        # content does not include, and the cut must keep the changed
        # lines: a tail edit in a huge function cannot be reviewed from a
        # prefix cut of that function's beginning.
        config = RepoContextConfig(max_total_tokens=400, max_snippet_tokens=40)
        body = "".join(f"    line{i} = {i}\n" for i in range(1, 61))
        # file lines: 1 = def, 2..61 = line1..line60, 62 = return changed
        # the on-disk file is the post-change (head) state
        self.write("big.py", "def big():\n" + body + "    return changed(marker)\n")
        diff = (
            "diff --git a/big.py b/big.py\n"
            "--- a/big.py\n"
            "+++ b/big.py\n"
            "@@ -61,2 +61,2 @@\n"
            "     line60 = 60\n"
            "-    return changed\n"
            "+    return changed(marker)\n"
        )
        ctx = build_repo_context(diff, self.root, config=config)
        truncated = [s for s in ctx.snippets if s.truncated]
        self.assertTrue(truncated, "expected at least one truncated snippet")
        for snippet in truncated:
            content_lines = snippet.content.count("\n") + (
                1 if snippet.content and not snippet.content.endswith("\n") else 0
            )
            self.assertLessEqual(
                snippet.end_line, snippet.start_line + content_lines,
                (snippet.path, snippet.start_line, snippet.end_line),
            )
        self.assertTrue(
            any("changed(marker)" in s.content for s in ctx.snippets),
            "the changed line must survive truncation",
        )

    def test_resolved_callee_source_is_included_despite_definition_cap(self) -> None:
        # Two same-named defs in different modules; the resolved callee (the
        # second by path order) must still contribute its source even when
        # the definition cap keeps only the first.
        self.write(
            "alpha.py",
            "def util_fn():\n    return 1\n",
        )
        self.write(
            "beta.py",
            "def util_fn():\n    return 2\n",
        )
        self.write(
            "caller.py",
            "from beta import util_fn\n\ndef main():\n    return util_fn()\n    util_fn()\n",
        )
        diff = (
            "diff --git a/caller.py b/caller.py\n"
            "--- a/caller.py\n"
            "+++ b/caller.py\n"
            "@@ -2,2 +2,3 @@\n"
            " \n"
            " def main():\n"
            "+    util_fn()\n"
        )
        config = RepoContextConfig(max_definitions_per_symbol=1)
        ctx = build_repo_context(diff, self.root, config=config)
        snippet_paths = [s.path for s in ctx.snippets if s.source in ("callee", "definition")]
        # The cap keeps only alpha.py in `definitions`; the resolved callee
        # beta.py must still contribute its source.
        self.assertIn("beta.py", snippet_paths, snippet_paths)


    def test_malformed_octal_escape_in_quoted_path_is_kept_literal(self) -> None:
        # \888 is not a valid octal escape; decoding must not raise.
        header = (
            'diff --git a/bad.py b/bad.py\n'
            '--- "a/bad\\888.py"\n'
            '+++ "b/bad\\888.py"\n'
        )
        diff = header + "@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n"
        ctx = build_repo_context(diff, self.root)
        self.assertEqual(len(ctx.files), 1)

    def test_new_file_mode_does_not_split_the_git_section(self) -> None:
        # new file mode sets status=added before the section's --- arrives;
        # the section must stay one entry, not finalize twice.
        diff = (
            "diff --git a/added.py b/added.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/added.py\n"
            "@@ -0,0 +1,1 @@\n"
            "+value = 1\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual([f.path for f in ctx.files], ["added.py"])
        self.assertEqual([f.status for f in ctx.files], ["added"])
        self.assertEqual(ctx.files[0].added_count, 1)

    def test_deleted_file_mode_does_not_split_the_git_section(self) -> None:
        diff = (
            "diff --git a/gone.py b/gone.py\n"
            "deleted file mode 100644\n"
            "--- a/gone.py\n"
            "+++ /dev/null\n"
            "@@ -1,1 +0,0 @@\n"
            "-value = 1\n"
        )
        ctx = build_repo_context(diff, self.root)
        self.assertEqual([f.path for f in ctx.files], ["gone.py"])
        self.assertEqual([f.status for f in ctx.files], ["deleted"])

if __name__ == "__main__":  # pragma: no cover
    unittest.main()

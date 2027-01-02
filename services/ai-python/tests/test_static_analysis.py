"""Tests for static_analysis using fake tool scripts (no real linters, no new deps)."""

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import static_analysis as sa


def _write_tool(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("#!/bin/sh\nPATH=/usr/bin:/bin; export PATH\n" + body)
    os.chmod(path, 0o755)
    return path


CONTENT = "import os\nvalue = 1\nprint(value)\n"

# Adds line 2 (+value = 1) to app.py.
DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,2 +1,3 @@\n"
    " import os\n"
    "+value = 1\n"
    " print(value)\n"
)


def _job(contents=None, diff=DIFF):
    return {
        "contents": contents
        if contents is not None
        else [{"path": "app.py", "content": CONTENT}],
        "diff_context": diff,
    }


class StaticAnalysisTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="static-analysis-test-")
        self.bin_dir = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin_dir)
        self.old_path = os.environ["PATH"]
        # Only the fake tool dir is on PATH: absent-tool tests are deterministic.
        os.environ["PATH"] = self.bin_dir
        os.environ["FAKE_LOG"] = os.path.join(self.tmp, "argv.log")

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        shutil.rmtree(self.tmp, ignore_errors=True)
        for name in ("FAKE_LOG", "GITLEAKS_REPORT"):
            os.environ.pop(name, None)

    def _argv_log(self):
        with open(os.environ["FAKE_LOG"], encoding="utf-8") as handle:
            return handle.read()

    def _run(self, job, **kwargs):
        kwargs.setdefault("repo_root", self.tmp)
        kwargs.setdefault("timeout_seconds", 30)
        return sa.run_static_analysis(job, **kwargs)

    # --- absent tool: fail open -------------------------------------------------

    def test_absent_tool_reported_missing_and_never_raises(self):
        # find_spec is mocked so a pip-installed ruff/semgrep can never
        # make the python -m fallback appear available here.
        with mock.patch("importlib.util.find_spec", return_value=None):
            report = self._run(_job(), tools=("ruff",))
        self.assertEqual(report["available"], [])
        self.assertEqual(report["missing"], ["ruff"])
        self.assertEqual(report["ran"], [])
        self.assertEqual(report["failed"], [])
        self.assertEqual(report["findings"], [])

    def test_empty_job_never_raises_and_marks_all_tools_missing(self):
        with mock.patch("importlib.util.find_spec", return_value=None):
            report = self._run({})
        self.assertEqual(report["findings"], [])
        self.assertEqual(set(report["missing"]), set(sa.TOOL_SPECS))
        self.assertEqual(report["ran"], [])

    def test_detect_tools_split(self):
        _write_tool(self.bin_dir, "ruff", "exit 0\n")
        detection = sa.detect_tools(("ruff", "govet"))
        self.assertEqual(detection, {"available": ["ruff"], "missing": ["govet"]})

    # --- normalize + scope + proximity ------------------------------------------

    def test_ruff_normalize_scope_and_proximity(self):
        _write_tool(
            self.bin_dir,
            "ruff",
            'for a in "$@"; do echo "$a" >> "$FAKE_LOG"; done\n'
            "cat <<'JSON'\n"
            "["
            '{"code":"F401","message":"\'os\' imported but unused",'
            '"filename":"app.py","location":{"row":2,"column":8}},'
            '{"code":"E501","message":"line too long (120 > 88)",'
            '"filename":"app.py","location":{"row":50,"column":1}}'
            "]\n"
            "JSON\n",
        )
        job = _job(
            contents=[
                {"path": "app.py", "content": CONTENT},
                {"path": "lib.ts", "content": "let a = 1;\n"},
                {"path": "other/sub.py", "content": "x = 1\n"},
            ]
        )
        report = self._run(job, tools=("ruff",))
        self.assertEqual(report["ran"], ["ruff"])
        self.assertEqual(report["suppressed"], 1)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(
            report["findings"][0],
            {
                "severity": "high",
                "file": "app.py",
                "line": 2,
                "title": "'os' imported but unused",
                "evidence": "'os' imported but unused",
                "validated": False,
                "tool": "ruff",
                "code": "F401",
            },
        )
        argv_log = self._argv_log()
        self.assertIn("app.py", argv_log)
        self.assertIn("other/sub.py", argv_log)
        self.assertNotIn("lib.ts", argv_log)

    def test_ruff_module_fallback_when_binary_absent(self):
        module_dir = os.path.join(self.tmp, "modpath")
        package = os.path.join(module_dir, "ruff")
        os.makedirs(package)
        with open(os.path.join(package, "__init__.py"), "w", encoding="utf-8") as handle:
            handle.write("")
        with open(os.path.join(package, "__main__.py"), "w", encoding="utf-8") as handle:
            handle.write(
                "import json, os, sys\n"
                "with open(os.environ['FAKE_LOG'], 'a') as fh:\n"
                "    fh.write('\\x1f'.join(sys.argv) + '\\n')\n"
                "print(json.dumps([{'code': 'F821', 'message': \"undefined name 'compute'\","
                " 'filename': 'app.py', 'location': {'row': 2, 'column': 8}}]))\n"
        )
        sys.path.insert(0, module_dir)
        # The `python -m ruff` subprocess resolves the module from PYTHONPATH.
        os.environ["PYTHONPATH"] = module_dir
        try:
            report = self._run(_job(), tools=("ruff",))
        finally:
            sys.path.remove(module_dir)
            os.environ.pop("PYTHONPATH", None)
        self.assertEqual(report["ran"], ["ruff"])
        self.assertEqual(report["missing"], [])
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["tool"], "ruff")
        self.assertEqual(finding["code"], "F821")
        self.assertEqual(finding["line"], 2)
        logged = self._argv_log()
        # Inside `python -m ruff` argv[0] is the package __main__.py path.
        self.assertIn("__main__.py", logged)
        self.assertIn("app.py", logged)

    # --- dedupe ------------------------------------------------------------------

    def test_dedupe_identical_findings_keeps_first(self):
        _write_tool(
            self.bin_dir,
            "ruff",
            "cat <<'JSON'\n"
            "["
            '{"code":"F401","message":"unused","filename":"app.py",'
            '"location":{"row":2,"column":8}},'
            '{"code":"F401","message":"unused","filename":"app.py",'
            '"location":{"row":2,"column":8}},'
            '{"code":"F401","message":"different","filename":"app.py",'
            '"location":{"row":2,"column":8}}'
            "]\n"
            "JSON\n",
        )
        report = self._run(_job(diff=""), tools=("ruff",))
        self.assertEqual(report["deduped"], 1)
        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(report["findings"][0]["evidence"], "unused")
        self.assertEqual(report["findings"][1]["evidence"], "different")

    # --- timeout -----------------------------------------------------------------

    def test_timeout_kills_hung_tool_and_fails_open(self):
        _write_tool(self.bin_dir, "ruff", "exec sleep 30\n")
        started = time.monotonic()
        report = self._run(_job(), tools=("ruff",), timeout_seconds=0.3)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 15.0)
        self.assertEqual(report["failed"], [{"tool": "ruff", "reason": "timeout"}])
        self.assertEqual(report["findings"], [])

    # --- nonzero exit / unparseable output ---------------------------------------

    def test_exit_failure_and_unparseable_output_fail_open(self):
        job = _job(contents=[{"path": "app.js", "content": "let x = 1;\n"}], diff="")
        _write_tool(self.bin_dir, "eslint", "echo boom >&2\nexit 2\n")
        report = self._run(job, tools=("eslint",))
        self.assertEqual(report["failed"], [{"tool": "eslint", "reason": "exit"}])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["ran"], ["eslint"])

        _write_tool(self.bin_dir, "eslint", "printf 'definitely not json\\n'\nexit 1\n")
        report = self._run(job, tools=("eslint",))
        self.assertEqual(report["failed"], [{"tool": "eslint", "reason": "parse"}])
        self.assertEqual(report["findings"], [])

    # --- changed-file scoping ------------------------------------------------------

    def test_tool_skipped_when_no_changed_file_matches_extensions(self):
        _write_tool(self.bin_dir, "ruff", "echo '[]'\n")
        _write_tool(self.bin_dir, "eslint", "echo '[]'\n")
        job = _job(contents=[{"path": "app.py", "content": CONTENT}], diff=DIFF)
        report = self._run(job, tools=("ruff", "eslint"))
        self.assertEqual(report["ran"], ["ruff"])
        self.assertEqual(report["failed"], [])

    # --- proximity edges ------------------------------------------------------------

    def test_proximity_edges_and_failopen_without_diff(self):
        _write_tool(
            self.bin_dir,
            "ruff",
            "cat <<'JSON'\n"
            "["
            '{"code":"F401","message":"near","filename":"app.py",'
            '"location":{"row":2,"column":1}},'
            '{"code":"F401","message":"adjacent","filename":"app.py",'
            '"location":{"row":3,"column":1}},'
            '{"code":"F401","message":"far","filename":"app.py",'
            '"location":{"row":50,"column":1}},'
            '{"code":"F401","message":"other file","filename":"aux.py",'
            '"location":{"row":7,"column":1}}'
            "]\n"
            "JSON\n",
        )
        job = _job(
            contents=[
                {"path": "app.py", "content": CONTENT},
                {"path": "aux.py", "content": "x = 7\n"},
            ]
        )

        with_diff = self._run(job, tools=("ruff",))
        self.assertEqual(
            [f["evidence"] for f in with_diff["findings"]],
            ["near", "adjacent", "other file"],
        )
        self.assertEqual(with_diff["suppressed"], 1)

        exact = self._run(job, tools=("ruff",), proximity=0)
        self.assertEqual([f["evidence"] for f in exact["findings"]], ["near", "other file"])
        self.assertEqual(exact["suppressed"], 2)

        no_diff = self._run(
            _job(
                contents=[
                    {"path": "app.py", "content": CONTENT},
                    {"path": "aux.py", "content": "x = 7\n"},
                ],
                diff="",
            ),
            tools=("ruff",),
        )
        self.assertEqual(no_diff["suppressed"], 0)
        self.assertEqual(len(no_diff["findings"]), 4)

    # --- unified diff parser ---------------------------------------------------------

    def test_parse_unified_diff_lines_multi_file_math(self):
        diff_text = (
            "diff --git a/app.py b/app.py\n"
            "index 111..222 100644\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,3 +1,4 @@\n"
            " import os\n"
            "+value = 1\n"
            " print(value)\n"
            "\\ No newline at end of file\n"
            "@@ -20,2 +22,2 @@\n"
            " context\n"
            "-more\n"
            "+changed\n"
            "diff --git a/new.py b/new.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/new.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+alpha\n"
            "+beta\n"
            "diff --git a/gone.py b/gone.py\n"
            "deleted file mode 100644\n"
            "--- a/gone.py\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-dead\n"
            "-lines\n"
        )
        self.assertEqual(
            sa.parse_unified_diff_lines(diff_text),
            {"app.py": {2, 23}, "new.py": {1, 2}},
        )
        self.assertEqual(sa.parse_unified_diff_lines(""), {})

    # --- tool-reported absolute paths ---------------------------------------------

    def test_absolute_tool_reported_path_relativized_and_kept(self):
        _write_tool(
            self.bin_dir,
            "ruff",
            'printf \'[{"code":"F401","message":"abs path","filename":"%s",'
            '"location":{"row":2,"column":1}}]\' "$(pwd)/app.py"\n'
            "echo\n",
        )
        report = self._run(_job(), tools=("ruff",))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["file"], "app.py")
        self.assertEqual(report["findings"][0]["evidence"], "abs path")

    # --- deletion-only files ----------------------------------------------------------

    def test_deletion_only_file_in_changed_files_but_not_scanned(self):
        _write_tool(
            self.bin_dir,
            "ruff",
            'for a in "$@"; do echo "$a" >> "$FAKE_LOG"; done\necho "[]"\n',
        )
        diff = (
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,2 +1,2 @@\n"
            " import os\n"
            "-old = 1\n"
            "+new = 1\n"
            "--- a/only_del.py\n"
            "+++ b/only_del.py\n"
            "@@ -1,2 +1,0 @@\n"
            "-a\n"
            "-b\n"
        )
        self.assertEqual(sa.parse_unified_diff_lines(diff)["only_del.py"], set())
        report = self._run(_job(contents=[{"path": "app.py", "content": CONTENT}], diff=diff), tools=("ruff",))
        self.assertEqual(report["changed_files"], ["app.py", "only_del.py"])
        self.assertIn("app.py", self._argv_log())
        self.assertNotIn("only_del.py", self._argv_log())

    def test_deletion_only_file_with_content_scanned_and_findings_suppressed(self):
        _write_tool(
            self.bin_dir,
            "ruff",
            'for a in "$@"; do echo "$a" >> "$FAKE_LOG"; done\n'
            "cat <<'JSON'\n"
            '[{"code":"F401","message":"pre-existing","filename":"only_del.py",'
            '"location":{"row":2,"column":1}}]\n'
            "JSON\n",
        )
        diff = (
            "--- a/only_del.py\n"
            "+++ b/only_del.py\n"
            "@@ -1,3 +1,1 @@\n"
            " keep = 1\n"
            "-gone_a = 2\n"
            "-gone_b = 3\n"
        )
        job = _job(contents=[{"path": "only_del.py", "content": "keep = 1\n"}], diff=diff)
        report = self._run(job, tools=("ruff",))
        self.assertEqual(report["ran"], ["ruff"])
        self.assertIn("only_del.py", self._argv_log())
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["suppressed"], 1)

    # --- per-tool parsers -------------------------------------------------------------

    def test_semgrep_normalize(self):
        _write_tool(
            self.bin_dir,
            "semgrep",
            "cat <<'JSON'\n"
            '{"results":[{"path":"app.py","start":{"line":2},'
            '"check_id":"python.lang.security.audit",'
            '"extra":{"message":"Possible SQL injection","severity":"ERROR"}}]}\n'
            "JSON\n",
        )
        report = self._run(_job(diff=""), tools=("semgrep",))
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["tool"], "semgrep")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["code"], "python.lang.security.audit")
        self.assertEqual(finding["line"], 2)

    def test_shellcheck_levels_map(self):
        _write_tool(
            self.bin_dir,
            "shellcheck",
            "cat <<'JSON'\n"
            "["
            '{"file":"run.sh","line":3,"code":2086,"level":"error","message":"Quote"},'
            '{"file":"run.sh","line":9,"code":2086,"level":"warning","message":"Quote2"},'
            '{"file":"run.sh","line":12,"code":1009,"level":"info","message":"Meh"}'
            "]\n"
            "JSON\n",
        )
        job = _job(contents=[{"path": "run.sh", "content": "echo $x\n"}], diff="")
        report = self._run(job, tools=("shellcheck",))
        self.assertEqual([f["severity"] for f in report["findings"]], ["high", "medium", "low"])
        self.assertEqual({f["code"] for f in report["findings"]}, {"SC2086", "SC1009"})

    def test_gitleaks_report_file_empty_and_leak(self):
        _write_tool(
            self.bin_dir,
            "gitleaks",
            'for a in "$@"; do\n'
            '  case "$a" in --report-path=*) printf \'%s\' "$GITLEAKS_REPORT" > "${a#--report-path=}" ;; esac\n'
            "done\n"
            "exit 1\n",
        )
        os.environ["GITLEAKS_REPORT"] = ""
        # gitleaks exits 1 when leaks are found; an empty report with a
        # failing exit is a setup failure, not a completed clean scan.
        empty = self._run(_job(diff=""), tools=("gitleaks",))
        self.assertEqual(empty["findings"], [])
        self.assertEqual(empty["failed"], [{"tool": "gitleaks", "reason": "report"}])

        # A clean scan exits 0 with an empty report and no failure.
        _write_tool(
            self.bin_dir,
            "gitleaks",
            'for a in "$@"; do\n'
            '  case "$a" in --report-path=*) printf \'%s\' "$GITLEAKS_REPORT" > "${a#--report-path=}" ;; esac\n'
            "done\n"
            "exit 0\n",
        )
        clean = self._run(_job(diff=""), tools=("gitleaks",))
        self.assertEqual(clean["findings"], [])
        self.assertEqual(clean["failed"], [])

        os.environ["GITLEAKS_REPORT"] = json.dumps(
            [
                {
                    "File": "config/.env",
                    "StartLine": 4,
                    "RuleID": "aws-access-token",
                    "Description": "AWS access key",
                    "Severity": "MEDIUM",
                }
            ]
        )
        job = _job(
            contents=[
                {"path": "app.py", "content": CONTENT},
                {"path": "config/.env", "content": "AWS_KEY=abcd\n"},
            ],
            diff="",
        )
        leak = self._run(job, tools=("gitleaks",))
        self.assertEqual(len(leak["findings"]), 1)
        finding = leak["findings"][0]
        self.assertEqual(finding["tool"], "gitleaks")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["file"], "config/.env")
        self.assertEqual(finding["line"], 4)
        self.assertEqual(finding["code"], "aws-access-token")

    def test_govet_line_format(self):
        # The runner expects a checkout of the reviewed revision on disk.
        os.makedirs(os.path.join(self.tmp, "cmd"), exist_ok=True)
        _write_tool(
            self.bin_dir,
            "go",
            'for a in "$@"; do echo "$a" >> "$FAKE_LOG"; done\n'
            'echo "cmd/main.go:2:2: fmt mixes args" >&2\n'
            "exit 1\n",
        )
        job = _job(contents=[{"path": "cmd/main.go", "content": "package main\n"}], diff="")
        report = self._run(job, tools=("govet",))
        self.assertEqual(report["ran"], ["govet"])
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["tool"], "go vet")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["file"], "cmd/main.go")
        self.assertEqual(finding["line"], 2)
        # go vet takes ./relative package directories, not individual files.
        self.assertIn("./cmd", self._argv_log())

    def test_dash_prefixed_changed_file_is_not_an_option(self):
        _write_tool(
            self.bin_dir,
            "ruff",
            'for a in "$@"; do echo "$a" >> "$FAKE_LOG"; done\necho "[]"\n',
        )
        job = _job(contents=[{"path": "-weird.py", "content": "x = 1\n"}], diff="")
        report = self._run(job, tools=("ruff",))
        self.assertEqual(report["ran"], ["ruff"])
        self.assertEqual(report["changed_files"], ["-weird.py"])
        self.assertIn("./-weird.py", self._argv_log())

    def test_clippy_json_stream(self):
        _write_tool(
            self.bin_dir,
            "cargo",
            "cat <<'JSON'\n"
            '{"reason":"compiler-message","message":{"level":"warning",'
            '"message":"unused variable","code":{"code":"unused_variables"},'
            '"spans":[{"file_name":"lib.rs","is_primary":true,"line_start":5}]}}\n'
            '{"reason":"build-finished","message":{}}\n'
            "JSON\n",
        )
        job = _job(contents=[{"path": "lib.rs", "content": "fn main() {}\n"}], diff="")
        report = self._run(job, tools=("clippy",))
        self.assertEqual(report["ran"], ["clippy"])
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["tool"], "cargo clippy")
        self.assertEqual(finding["code"], "unused_variables")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["file"], "lib.rs")
        self.assertEqual(finding["line"], 5)

    # --- round-2 fixes ------------------------------------------------------------

    def test_clippy_exit_101_with_no_output_is_a_failure(self):
        # cargo clippy exits 101 when the build fails to complete; without
        # compiler-message JSON that is a setup failure, not a clean scan.
        _write_tool(self.bin_dir, "cargo", "exit 101\n")
        report = self._run(_job(contents=[{"path": "lib.rs", "content": CONTENT}], diff=""), tools=("clippy",))
        self.assertEqual(report["findings"], [])
        self.assertIn({"tool": "cargo clippy", "reason": "parse"}, report["failed"])

    def test_clippy_exit_101_with_findings_is_kept(self):
        _write_tool(
            self.bin_dir,
            "cargo",
            "cat <<'JSON'\n"
            '{"reason":"compiler-message","message":{"level":"warning",'
            '"message":"unused variable","code":{"code":"unused_variables"},'
            '"spans":[{"file_name":"lib.rs","is_primary":true,"line_start":5}]}}\n'
            "JSON\n"
            "exit 101\n",
        )
        report = self._run(_job(contents=[{"path": "lib.rs", "content": CONTENT}], diff=""), tools=("clippy",))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["failed"], [])

    def test_gitleaks_scans_only_the_changed_directory(self):
        # The fake gitleaks records its --source argument: a whole-checkout
        # scan would put "." in the log; a scoped scan records the changed
        # directory instead.
        os.makedirs(os.path.join(self.tmp, "config"), exist_ok=True)
        _write_tool(
            self.bin_dir,
            "gitleaks",
            'for a in "$@"; do case "$a" in --*) ;; *) echo "$a" >> "$FAKE_LOG" ;; esac; done\n'
            'for a in "$@"; do case "$a" in --report-path=*) printf \'%s\' "$GITLEAKS_REPORT" > "${a#--report-path=}" ;; esac; done\n'
            "exit 1\n",
        )
        os.environ["GITLEAKS_REPORT"] = json.dumps(
            [{"File": "config/.env", "StartLine": 1, "RuleID": "aws-access-token",
              "Description": "AWS access key", "Severity": "MEDIUM"}]
        )
        job = _job(
            contents=[{"path": "config/.env", "content": "AWS_KEY=abcd\n"}],
            diff="",
        )
        report = self._run(job, tools=("gitleaks",))
        argv = self._argv_log().splitlines()
        # The source is the changed directory (absolute), and the working
        # directory stays at the checkout root so a repository-level
        # .gitleaks.toml is still discovered.
        self.assertIn(os.path.join(self.tmp, "config"), argv)
        self.assertNotIn(".", argv)
        self.assertNotIn("./config", argv)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["file"], "config/.env")

    def test_govet_runs_from_the_owning_module_directory(self):
        # Two modules in one checkout: only the module that owns the changed
        # file is vetted, with the module directory as the working directory.
        os.makedirs(os.path.join(self.tmp, "svc", "api"), exist_ok=True)
        os.makedirs(os.path.join(self.tmp, "svc", "worker"), exist_ok=True)
        for mod in ("api", "worker"):
            with open(os.path.join(self.tmp, "svc", mod, "go.mod"), "w", encoding="utf-8") as h:
                h.write("module example.com/" + mod + "\n\ngo 1.22\n")
        log = os.path.join(self.tmp, "argv.log")
        _write_tool(
            self.bin_dir,
            "go",
            'printf "%s\\n" "$PWD" >> "$GO_LOG"\n'
            'for a in "$@"; do echo "$a" >> "$GO_LOG"; done\n'
            'case "$PWD" in */api) printf "svc/api/main.go:6: bad-api\\n" >&2 ;; '
            '*) printf "svc/worker/run.go:3: bad-worker\\n" >&2 ;; esac\n'
            "exit 0\n",
        )
        os.environ["GO_LOG"] = log
        job = _job(
            contents=[
                {"path": "svc/api/main.go", "content": CONTENT},
                {"path": "svc/worker/run.go", "content": CONTENT},
            ],
            diff="",
        )
        report = self._run(job, tools=("govet",))
        text = open(log, encoding="utf-8").read()
        # One run per module directory, each as the working directory.
        self.assertIn(os.path.join(self.tmp, "svc", "api"), text)
        self.assertIn(os.path.join(self.tmp, "svc", "worker"), text)
        self.assertEqual(len(report["findings"]), 2)

    def test_govet_single_module_keeps_root_behaviour(self):
        os.makedirs(os.path.join(self.tmp, "cmd"), exist_ok=True)
        with open(os.path.join(self.tmp, "go.mod"), "w", encoding="utf-8") as h:
            h.write("module example.com/app\n\ngo 1.22\n")
        log = os.path.join(self.tmp, "argv.log")
        _write_tool(
            self.bin_dir,
            "go",
            'printf "%s\\n" "$PWD" >> "$GO_LOG"\n'
            'for a in "$@"; do echo "$a" >> "$GO_LOG"; done\n'
            'printf "cmd/app/main.go:6: bad\\n" >&2\n'
            "exit 0\n",
        )
        os.environ["GO_LOG"] = log
        job = _job(contents=[{"path": "cmd/app/main.go", "content": CONTENT}], diff="")
        report = self._run(job, tools=("govet",))
        text = open(log, encoding="utf-8").read()
        self.assertEqual(text.splitlines()[0], self.tmp)  # cwd is the root
        self.assertIn("./cmd/app", text)
        self.assertEqual(len(report["findings"]), 1)

    def test_biome_unknown_span_stays_unknown(self):
        # Without source contents a byte span cannot map to a line; the
        # line stays 0 so diff-proximity filtering never suppresses on a
        # guessed line 1.
        _write_tool(
            self.bin_dir,
            "biome",
            "cat <<'JSON'\n"
            '{"diagnostics":[{"location":{"path":"app.js","span":[10,20]},'
            '"category":"lint/x","description":"bad","severity":"warning"}]}\n'
            "JSON\n",
        )
        # Diff-only job: no source contents on disk, so a byte span cannot
        # map to a line and the line must stay unknown (0), not guessed 1.
        job = _job(
            contents=[],
            diff="--- a/app.js\n+++ b/app.js\n@@ -1 +1 @@\n-old\n+code\n",
        )
        report = self._run(job, tools=("biome",))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["line"], 0)
        self.assertEqual(report["suppressed"], 0)

    # --- round-3 fixes (CodeRabbit round 2) ---------------------------------------

    def test_git_quoted_diff_path_is_decoded(self):
        # Git quotes paths with unusual bytes: +++ "b/caf\303\251.py" is
        # café.py. Without decoding the quotes survive, the escapes become
        # separators, and the changed file no longer matches its diff entry.
        header_bytes = 'diff --git a/b/caf\\303\\251.py b/b/caf\\303\\251.py\n'
        header_bytes += '--- "a/b/caf\\303\\251.py"\n'
        header_bytes += '+++ "b/caf\\303\\251.py"\n'
        diff = header_bytes + "@@ -1,1 +1,1 @@\n-old\n+new\n"
        _write_tool(
            self.bin_dir,
            "ruff",
            "cat <<'JSON'\n"
            '[{"code":"F401","message":"one","filename":"caf\u00e9.py",'
            '"location":{"row":1,"column":1}}]\n'
            "JSON\n",
        )
        job = _job(contents=[], diff=diff)
        report = self._run(job, tools=("ruff",))
        self.assertEqual(report["ran"], ["ruff"])
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["file"], "café.py")
        self.assertEqual(report["findings"][0]["line"], 1)

    def test_clippy_build_finished_failure_is_a_failed_scan(self):
        # A build-finished event with success=false is cargo's own failure
        # report even when other JSON lines exist; without diagnostics this
        # is a failed scan, not a clean one.
        _write_tool(
            self.bin_dir,
            "cargo",
            "printf '%s\\n' '{\"reason\":\"build-finished\",\"success\":false}'\n"
            "exit 101\n",
        )
        report = self._run(_job(contents=[{"path": "lib.rs", "content": CONTENT}], diff=""), tools=("clippy",))
        self.assertEqual(report["findings"], [])
        self.assertIn({"tool": "cargo clippy", "reason": "parse"}, report["failed"])

    def test_govet_setup_error_is_a_failed_scan(self):
        # go vet exits 1 for setup errors ("go: go.mod file not found ...")
        # that match no diagnostic line; a failing run with zero parsed
        # findings is a failed scan.
        _write_tool(
            self.bin_dir,
            "go",
            'printf "go: go.mod file not found in current directory\n" >&2\n'
            "exit 1\n",
        )
        report = self._run(_job(contents=[{"path": "main.go", "content": CONTENT}], diff=""), tools=("govet",))
        self.assertEqual(report["findings"], [])
        self.assertIn({"tool": "go vet", "reason": "parse"}, report["failed"])

    def test_file_list_tools_batch_past_the_per_call_cap(self):
        # 501 changed files: two ruff invocations, all findings reviewed,
        # nothing silently dropped after the first 500.
        contents = [{"path": f"pkg/f{i}.py", "content": CONTENT} for i in range(501)]
        calls = {"n": 0}

        script = (
            'for a in "$@"; do case "$a" in --*) ;; *) echo "$a" >> "$FAKE_LOG" ;; esac; done\n'
            "cat <<'JSON'\n"
            '[{"code":"F401","message":"one","filename":"pkg/f500.py",'
            '"location":{"row":2,"column":1}}]\n'
            "JSON\n"
        )
        _write_tool(self.bin_dir, "ruff", script)
        report = self._run(_job(contents=contents, diff=""), tools=("ruff",))
        # The union of both batches must cover every changed file exactly
        # once; lexical sort puts f500 in the FIRST batch, so the last
        # entry (f99) must appear too or the tail was silently dropped.
        file_args = [line for line in self._argv_log().splitlines() if line.startswith("pkg/")]
        self.assertGreaterEqual(len(file_args), 501)
        self.assertIn("pkg/f500.py", file_args)
        self.assertIn("pkg/f99.py", file_args)
        self.assertEqual(len(set(file_args)), len(file_args))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["file"], "pkg/f500.py")

    def test_govet_diagnostics_resolve_against_the_module_directory(self):
        # go vet in a child module reports paths relative to that module
        # directory; the finding must resolve to svc/api/main.go, not be
        # dropped as out-of-scope.
        os.makedirs(os.path.join(self.tmp, "svc", "api"), exist_ok=True)
        with open(os.path.join(self.tmp, "svc", "api", "go.mod"), "w", encoding="utf-8") as h:
            h.write("module example.com/api\n\ngo 1.22\n")
        _write_tool(
            self.bin_dir,
            "go",
            'printf "main.go:6: bad\n" >&2\n'
            "exit 0\n",
        )
        job = _job(contents=[{"path": "svc/api/main.go", "content": CONTENT}], diff="")
        report = self._run(job, tools=("govet",))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["file"], "svc/api/main.go")

    def test_clippy_clean_build_with_no_diagnostics_is_accepted(self):
        # compiler-artifact + build-finished success=true without any
        # compiler-message is a valid clean scan, not a parse failure.
        _write_tool(
            self.bin_dir,
            "cargo",
            "printf '%s\\n' '{\"reason\":\"compiler-artifact\",\"target\":{}}'\n"
            "printf '%s\\n' '{\"reason\":\"build-finished\",\"success\":true}'\n"
            "exit 0\n",
        )
        report = self._run(_job(contents=[{"path": "lib.rs", "content": CONTENT}], diff=""), tools=("clippy",))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["failed"], [])

    def test_module_relative_path_wins_when_both_exist(self):
        # main.go at the root AND svc/api/main.go both changed; a go vet run
        # in svc/api reporting main.go must resolve to svc/api/main.go.
        os.makedirs(os.path.join(self.tmp, "svc", "api"), exist_ok=True)
        with open(os.path.join(self.tmp, "go.mod"), "w", encoding="utf-8") as h:
            h.write("module example.com/app\n\ngo 1.22\n")
        with open(os.path.join(self.tmp, "svc", "api", "go.mod"), "w", encoding="utf-8") as h:
            h.write("module example.com/api\n\ngo 1.22\n")
        _write_tool(
            self.bin_dir,
            "go",
            'printf "main.go:6: bad\n" >&2\n'
            "exit 0\n",
        )
        job = _job(
            contents=[
                {"path": "main.go", "content": CONTENT},
                {"path": "svc/api/main.go", "content": CONTENT},
            ],
            diff="",
        )
        report = self._run(job, tools=("govet",))
        # Two runs (root module and svc/api module); the svc/api run's
        # "main.go" resolves to svc/api/main.go, not the root file.
        files = sorted(f["file"] for f in report["findings"])
        self.assertIn("svc/api/main.go", files)

    def test_added_header_lookalike_line_stays_in_the_hunk(self):
        # A JavaScript statement "++ counter;" renders as "+++ counter;" —
        # a hunk body line, not a file header.
        diff = (
            "--- a/counter.js\n"
            "+++ b/counter.js\n"
            "@@ -1,1 +1,3 @@\n"
            " let c = 0;\n"
            "+++ counter;\n"
            "+c = 1;\n"
        )
        added = sa.parse_unified_diff_lines(diff)
        self.assertEqual(added, {"counter.js": {2, 3}})

    def test_govet_packages_batch_past_the_per_call_cap(self):
        # 501 changed packages under one module: two vet invocations, no
        # silently dropped tail.
        os.makedirs(os.path.join(self.tmp, "go.mod"), exist_ok=True) if False else None
        with open(os.path.join(self.tmp, "go.mod"), "w", encoding="utf-8") as h:
            h.write("module example.com/app\n\ngo 1.22\n")
        for i in range(501):
            d = os.path.join(self.tmp, f"pkg{i}")
            os.makedirs(d, exist_ok=True)
        _write_tool(
            self.bin_dir,
            "go",
            'printf "invoked\n" >> "$FAKE_LOG"\n'
            'for a in "$@"; do case "$a" in vet|.) ;; *) echo "$a" >> "$FAKE_LOG"; break ;; esac; done\n'
            'for a in "$@"; do case "$a" in ./pkg0*) printf "pkg0/x.go:1: bad-zero\n" >&2 ;; '
            './pkg500*) printf "pkg500/x.go:1: bad-last\n" >&2 ;; esac; done\n'
            "exit 0\n",
        )
        contents = [{"path": f"pkg{i}/x.go", "content": CONTENT} for i in range(501)]
        job = _job(contents=contents, diff="")
        report = self._run(job, tools=("govet",))
        self.assertEqual(self._argv_log().count("invoked"), 2)
        self.assertEqual(len(report["findings"]), 2)

    def test_quoted_prefix_is_decoded_before_stripping(self):
        # +++ "b/caf\303\251.py": the b/ prefix sits inside the quotes.
        header = (
            'diff --git a/caf\\303\\251.py b/caf\\303\\251.py\n'
            '--- "a/caf\\303\\251.py"\n'
            '+++ "b/caf\\303\\251.py"\n'
        )
        added = sa.parse_unified_diff_lines(header + "@@ -1,1 +1,1 @@\n-old\n+new\n")
        self.assertEqual(added, {"café.py": {1}})

    def test_workspace_root_search_continues_past_manifestless_dirs(self):
        # backend/Cargo.toml is a workspace; backend/crates/api is a member
        # reached through a manifest-less backend/crates directory.
        os.makedirs(os.path.join(self.tmp, "backend", "crates", "api"), exist_ok=True)
        with open(os.path.join(self.tmp, "backend", "Cargo.toml"), "w", encoding="utf-8") as h:
            h.write("[workspace]\nmembers = [\"crates/*\"]\n")
        with open(os.path.join(self.tmp, "backend", "crates", "api", "Cargo.toml"), "w", encoding="utf-8") as h:
            h.write("[package]\nname = \"api\"\n")
        self.assertEqual(
            sa._cargo_workspace_root(self.tmp, os.path.join("backend", "crates", "api")),
            os.path.join("backend"),
        )

    def test_clippy_span_resolves_against_the_workspace_root(self):
        # A workspace member's changed file, with clippy reporting the span
        # relative to the workspace root: crates/api/src/lib.rs.
        os.makedirs(os.path.join(self.tmp, "backend", "crates", "api", "src"), exist_ok=True)
        with open(os.path.join(self.tmp, "backend", "Cargo.toml"), "w", encoding="utf-8") as h:
            h.write("[workspace]\nmembers = [\"crates/*\"]\n")
        with open(os.path.join(self.tmp, "backend", "crates", "api", "Cargo.toml"), "w", encoding="utf-8") as h:
            h.write("[package]\nname = \"api\"\n")
        _write_tool(
            self.bin_dir,
            "cargo",
            "cat <<'JSON'\n"
            '{"reason":"compiler-message","message":{"level":"warning",'
            '"message":"unused","code":{"code":"unused_variables"},'
            '"spans":[{"file_name":"crates/api/src/lib.rs","is_primary":true,"line_start":5}]}}\n'
            "JSON\n",
        )
        job = _job(contents=[{"path": "backend/crates/api/src/lib.rs", "content": CONTENT}], diff="")
        report = self._run(job, tools=("clippy",))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["file"], "backend/crates/api/src/lib.rs")

    def test_gitleaks_run_stays_at_the_checkout_root(self):
        # A repository-level .gitleaks.toml is discovered from the working
        # directory; the fake records the cwd via $PWD.
        os.makedirs(os.path.join(self.tmp, "config"), exist_ok=True)
        _write_tool(
            self.bin_dir,
            "gitleaks",
            'printf "%s\\n" "$PWD" >> "$FAKE_LOG"\n'
            'for a in "$@"; do case "$a" in --report-path=*) printf \'%s\' "$GITLEAKS_REPORT" > "${a#--report-path=}" ;; esac; done\n'
            "exit 1\n",
        )
        os.environ["GITLEAKS_REPORT"] = json.dumps(
            [{"File": "config/.env", "StartLine": 1, "RuleID": "aws-access-token",
              "Description": "AWS access key", "Severity": "MEDIUM"}]
        )
        job = _job(
            contents=[{"path": "config/.env", "content": "AWS_KEY=abcd\n"}],
            diff="",
        )
        report = self._run(job, tools=("gitleaks",))
        self.assertEqual(self._argv_log().splitlines()[0], self.tmp)
        self.assertEqual(len(report["findings"]), 1)

    # --- caps ---------------------------------------------------------------------

    def test_max_findings_cap(self):
        _write_tool(
            self.bin_dir,
            "ruff",
            "cat <<'JSON'\n"
            "["
            '{"code":"F401","message":"one","filename":"app.py",'
            '"location":{"row":2,"column":1}},'
            '{"code":"F401","message":"two","filename":"app.py",'
            '"location":{"row":2,"column":2}}'
            "]\n"
            "JSON\n",
        )
        report = self._run(_job(diff=""), tools=("ruff",), max_findings=1)
        self.assertEqual(len(report["findings"]), 1)
        self.assertTrue(report["capped"])


if __name__ == "__main__":
    unittest.main()

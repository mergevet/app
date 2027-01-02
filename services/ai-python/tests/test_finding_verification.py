"""Tests for the hard-prompt builder and post-generation verifier.

The finding fixtures mirror the fresh20 random-PR patterns: true-style
findings quote a diff line, name a cause-effect chain and a reproduction;
weak/false-style findings hedge, fabricate quotes, restate bank hints,
point outside the diff, skip the reproduction, or report already-handled
code.
"""

import unittest

from finding_verification import (
    DiffIndex,
    MAX_FINDINGS_PER_REVIEW,
    build_finding_prompt,
    index_diff,
    reject_reasons,
    verification_report,
    verify_findings,
)

DIFF = (
    "diff --git a/services/pay.go b/services/pay.go\n"
    "--- a/services/pay.go\n"
    "+++ b/services/pay.go\n"
    "@@ -10,6 +10,10 @@ func Pay(u User) error {\n"
    " \tif u == nil {\n"
    " \t\treturn ErrNoUser\n"
    " \t}\n"
    "+\tf, err := os.Create(u.Path)\n"
    "+\tif err != nil {\n"
    "+\t\treturn err\n"
    "+\t}\n"
    " \tdefer f.Close()\n"
    " \treturn writeAll(f, u.Data)\n"
    " }\n"
    "diff --git a/internal/store.go b/internal/store.go\n"
    "--- a/internal/store.go\n"
    "+++ b/internal/store.go\n"
    "@@ -40,5 +40,6 @@ func (s *Store) Get(k string) (string, bool) {\n"
    " \ts.mu.Lock()\n"
    " \tdefer s.mu.Unlock()\n"
    "+\tv, ok := s.m[k]\n"
    " \treturn v, ok\n"
    " }\n"
)

TRUE_FINDING = {
    "severity": "high",
    "file": "services/pay.go",
    "line": 13,
    "title": "Pay writes user data outside the payments directory",
    "evidence": (
        'The new code opens an attacker-chosen path: "f, err := os.Create(u.Path)". '
        "Nothing constrains u.Path to the payments directory, so the write that "
        "follows lands wherever the caller points."
    ),
    "reproduction": (
        "Create a user with Path '../../etc/cron.d/evil' and call Pay; "
        "the file is created outside the payments directory."
    ),
}

BANK_HINTS = [
    {
        "category": "error-handling",
        "class": "unchecked error from file open",
        "trigger": "os.Create fails on a read-only target",
        "guard_missing": "no err != nil check after os.Create",
        "example": "f, _ := os.Create(path)",
    }
]


def _rejected_reasons(finding, diff=DIFF, **kwargs):
    report = verification_report([finding], diff, **kwargs)
    for entry in report["rejected"]:
        if entry["finding"] is finding:
            return report, entry["reasons"]
    return report, None


class DiffIndexTests(unittest.TestCase):
    def test_added_and_context_lines_are_indexed_per_file(self):
        index = index_diff(DIFF)
        self.assertEqual(
            index.files, {"services/pay.go", "internal/store.go"}
        )
        self.assertEqual(
            index.added_lines["services/pay.go"], {13, 14, 15, 16}
        )
        self.assertEqual(
            index.hunk_lines["services/pay.go"], {10, 11, 12, 13, 14, 15, 16, 17, 18, 19}
        )
        self.assertEqual(index.added_lines["internal/store.go"], {42})
        self.assertIn("f, err := os.Create(u.Path)", index.added_text)

    def test_removed_lines_after_exhausted_context_stay_indexed(self):
        # A context line can exhaust the new-side count while removed lines
        # of the same hunk still follow: the hunk may only end once BOTH
        # sides are consumed, or a finding quoting the removed guard is
        # wrongly rejected as quote-not-in-diff.
        diff = (
            "diff --git a/validate.go b/validate.go\n"
            "--- a/validate.go\n"
            "+++ b/validate.go\n"
            "@@ -1,4 +1,1 @@\n"
            " package validate\n"
            "-func validate() error {\n"
            "-\treturn nil\n"
            "-}\n"
        )
        index = index_diff(diff)
        self.assertIn("func validate() error {", index.body_lines)
        self.assertIn("return nil", index.body_lines)  # tab normalised away

    def test_body_line_that_looks_like_a_header_is_not_misparsed(self):
        diff = (
            "diff --git a/notes.md b/notes.md\n"
            "--- a/notes.md\n"
            "+++ b/notes.md\n"
            "@@ -1,3 +1,4 @@\n"
            " intro\n"
            "+--- a/quoted header line inside the body\n"
            " tail\n"
        )
        index = index_diff(diff)
        self.assertEqual(index.added_lines["notes.md"], {2})
        self.assertIn(
            "--- a/quoted header line inside the body", index.added_text
        )

    def test_no_newline_marker_does_not_desync_line_numbers(self):
        diff = (
            "diff --git a/tail.go b/tail.go\n"
            "--- a/tail.go\n"
            "+++ b/tail.go\n"
            "@@ -1,2 +1,4 @@\n"
            " head\n"
            "+first added before the marker\n"
            "\\ No newline at end of file\n"
            "+second added after the marker\n"
        )
        index = index_diff(diff)
        self.assertEqual(index.added_lines["tail.go"], {2, 3})
        self.assertIn("second added after the marker", index.added_text)

    def test_malformed_hunk_header_is_skipped(self):
        diff = (
            "diff --git a/odd.go b/odd.go\n"
            "--- a/odd.go\n"
            "+++ b/odd.go\n"
            "@@ not a real hunk header @@\n"
            "+stray line with no start offset\n"
            "@@ -1,1 +1,2 @@\n"
            " base\n"
            "+real added line\n"
        )
        index = index_diff(diff)
        self.assertEqual(index.files, {"odd.go"})
        self.assertEqual(index.added_lines["odd.go"], {2})
        self.assertNotIn("stray line with no start offset", index.added_text)

    def test_quote_of_code_starting_with_minus_is_accepted(self):
        diff = (
            "diff --git a/flags.go b/flags.go\n"
            "--- a/flags.go\n"
            "+++ b/flags.go\n"
            "@@ -1,1 +1,2 @@\n"
            " var args []string\n"
            "+-> pointer arithmetics on args is removed\n"
        )
        finding = {
            "severity": "medium",
            "file": "flags.go",
            "line": 2,
            "title": "Removed pointer arithmetic leaves args unnormalized",
            'evidence': 'The added line notes the removal: "-> pointer arithmetics on args is removed".',
            "reproduction": "Run the flag parser with a combined shorthand and compare the args slice.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)


class VerifierTests(unittest.TestCase):
    def test_true_style_finding_is_kept(self):
        kept = verify_findings([TRUE_FINDING], DIFF)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["title"], TRUE_FINDING["title"])

    def test_fabricated_quote_not_in_diff_is_rejected(self):
        finding = dict(
            TRUE_FINDING,
            title="Trimmed user names before the write",
            evidence='The new code normalizes the path: "u.Name = strings.TrimSpace(u.Name)".',
        )
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("quote-not-in-diff", reasons)

    def test_quote_may_come_from_embedded_quotes(self):
        diff = (
            "diff --git a/auth.py b/auth.py\n"
            "--- a/auth.py\n"
            "+++ b/auth.py\n"
            "@@ -1,1 +1,2 @@\n"
            " import os\n"
            '+x = "secret"\n'
        )
        finding = {
            "severity": "high",
            "file": "auth.py",
            "line": 2,
            "title": "Hard-coded secret assigned to the token variable",
            "evidence": 'The assignment "x = "secret"" overwrites the value with a hard-coded credential.',
            "reproduction": "Run the module with debug enabled and inspect the token variable.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_quoted_code_containing_quotes_stays_one_span(self):
        # Inline evidence that wraps a diff line which itself contains double
        # quotes must be extracted as one outermost span. Pairing every quote
        # character yields fragments ("raise ValueError(" and ")") that match
        # nothing and would reject a valid finding whose evidence embeds the
        # quoted line.
        diff = (
            "diff --git a/input.go b/input.go\n"
            "--- a/input.go\n"
            "+++ b/input.go\n"
            "@@ -1,1 +1,2 @@\n"
            " import fmt\n"
            '+\treturn fmt.Errorf("bad input")\n'
        )
        finding = {
            "severity": "high",
            "file": "input.go",
            "line": 2,
            "title": "Input validation rejects valid requests",
            "evidence": (
                'The statement "return fmt.Errorf("bad input")" rejects every '
                "valid request."
            ),
            "reproduction": "Call the handler with a normal payload and observe the rejection.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_fragment_in_quotes_field_is_still_rejected(self):
        # Outermost-span extraction removes accidental inline fragments, but
        # a fragment the model itself declares in the unambiguous `quotes`
        # field stays subject to the every-quote-matches rule.
        diff = (
            "diff --git a/input.go b/input.go\n"
            "--- a/input.go\n"
            "+++ b/input.go\n"
            "@@ -1,1 +1,2 @@\n"
            " import fmt\n"
            '+\treturn fmt.Errorf("bad input")\n'
        )
        finding = {
            "severity": "high",
            "file": "input.go",
            "line": 2,
            "title": "Input validation rejects valid requests",
            "evidence": (
                'The statement "return fmt.Errorf("bad input")" rejects every '
                "valid request."
            ),
            "quotes": ["return fmt.Errorf("],
            "reproduction": "Call the handler with a normal payload and observe the rejection.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIn("quote-not-in-diff", reasons)
        self.assertEqual(report["kept"], [])

    def test_two_separate_quoted_lines_both_match(self):
        # Two separately quoted diff lines in one sentence are two quotes,
        # not one spanning region: the alternating reading is a candidate
        # alongside the outermost reading and the gate accepts a finding
        # whose quotes both match the diff.
        diff = (
            "diff --git a/cleanup.go b/cleanup.go\n"
            "--- a/cleanup.go\n"
            "+++ b/cleanup.go\n"
            "@@ -1,3 +1,3 @@\n"
            " if err != nil {\n"
            "-\treturn err\n"
            "+\treturn err // cleanup skipped\n"
            " }\n"
        )
        finding = {
            "severity": "high",
            "file": "cleanup.go",
            "line": 2,
            "title": "Error return skips the deferred cleanup",
            "evidence": (
                'The statements "if err != nil {" and "return err" skip '
                "cleanup when the error fires."
            ),
            "reproduction": "Trigger the error path and observe the file handle left open.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_same_title_different_line_is_not_a_duplicate(self):
        # Two functions in one file can fail the same way twice; identical
        # titles only deduplicate at the same location.
        diff = (
            "diff --git a/leak.go b/leak.go\n"
            "--- a/leak.go\n"
            "+++ b/leak.go\n"
            "@@ -1,2 +1,4 @@\n"
            " import os\n"
            "+f1, _ := os.Open(\"a\")\n"
            "+f2, _ := os.Open(\"b\")\n"
            " return\n"
        )
        first = {
            "severity": "high",
            "file": "leak.go",
            "line": 2,
            "title": "File descriptor leaks on the error path",
            "evidence": 'The call "f1, _ := os.Open("a")" leaks the descriptor.',
            "reproduction": "Open a missing file and observe the leaked handle.",
        }
        second = dict(first, line=3, evidence='The call "f2, _ := os.Open("b")" leaks the descriptor.')
        report = verification_report([first, second], diff)
        self.assertEqual(len(report["kept"]), 2)
        self.assertEqual(
            [r["reasons"] for r in report["rejected"] if r["finding"] is second],
            [],
        )

    def test_quoted_hedge_word_is_not_prose(self):
        # A diff line that contains a hedge word must not leak into the
        # wording scan when the whole quoted statement is removed first.
        diff = (
            "diff --git a/resp.go b/resp.go\n"
            "--- a/resp.go\n"
            "+++ b/resp.go\n"
            "@@ -1,1 +1,2 @@\n"
            " import fmt\n"
            '+return fmt.Errorf("may")\n'
        )
        finding = {
            "severity": "high",
            "file": "resp.go",
            "line": 2,
            "title": "Handler returns a malformed error literal",
            "evidence": (
                'The statement "return fmt.Errorf("may")" rejects valid '
                "input by returning a bare string."
            ),
            "reproduction": "Call the handler and observe the malformed error value.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_two_quoted_lines_each_holding_a_string_literal(self):
        # "f1, _ := os.Open("a")" and "f2, _ := os.Open("b")" in one
        # sentence: the outermost reading swallows prose, alternating pairs
        # give fragments; every bounded pairing is a candidate so the two
        # complete lines are found.
        diff = (
            "diff --git a/leak.go b/leak.go\n"
            "--- a/leak.go\n"
            "+++ b/leak.go\n"
            "@@ -1,1 +1,3 @@\n"
            " import os\n"
            "+f1, _ := os.Open(\"a\")\n"
            "+f2, _ := os.Open(\"b\")\n"
        )
        finding = {
            "severity": "high",
            "file": "leak.go",
            "line": 2,
            "title": "Two opened files leak on the error path",
            "evidence": (
                'The calls "f1, _ := os.Open(\"a\")" and '
                '"f2, _ := os.Open(\"b\")" both leak.'
            ),
            "reproduction": "Trigger the error return and observe both handles left open.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_hedge_between_two_quotations_is_seen(self):
        # A hedge sitting between two separately quoted diff lines is prose
        # in the matching reading and must be flagged.
        diff = (
            "diff --git a/cleanup.go b/cleanup.go\n"
            "--- a/cleanup.go\n"
            "+++ b/cleanup.go\n"
            "@@ -1,3 +1,3 @@\n"
            " f, err := os.Create(path)\n"
            "-if err != nil {\n"
            "+if err != nil { return err }\n"
        )
        finding = {
            "severity": "high",
            "file": "cleanup.go",
            "line": 3,
            "title": "Cleanup may be skipped",
            "evidence": (
                'The calls "f, err := os.Create(path)" might bypass cleanup '
                'before "return err".'
            ),
            "reproduction": "Trigger the error path and observe the file handle left open.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIn("vague-wording", reasons)
        self.assertEqual(report["kept"], [])

    def test_matching_interpretation_gets_the_quote_bonus(self):
        # The gate matches the complete statement reading; the fragments of
        # the other reading must not cancel the evidence-strength bonus.
        diff = (
            "diff --git a/input.go b/input.go\n"
            "--- a/input.go\n"
            "+++ b/input.go\n"
            "@@ -1,1 +1,2 @@\n"
            " import fmt\n"
            '+\treturn fmt.Errorf("bad input")\n'
        )
        finding = {
            "severity": "high",
            "file": "input.go",
            "line": 2,
            "title": "Input validation rejects valid requests",
            "evidence": (
                'The statement "return fmt.Errorf("bad input")" rejects every '
                "valid request."
            ),
            "reproduction": "Call the handler with a normal payload and observe the rejection.",
        }
        report = verification_report([finding], diff)
        self.assertEqual(len(report["kept"]), 1)

    def test_deletion_only_hunk_location_is_indexed(self):
        # @@ -10 +9,0 @@ removes validate(user) with no added lines; a
        # finding anchored at the insertion point (line 9) must pass the
        # location check and its removed-line quote must match.
        diff = (
            "diff --git a/auth.go b/auth.go\n"
            "--- a/auth.go\n"
            "+++ b/auth.go\n"
            "@@ -9,1 +8,0 @@\n"
            "-validate(user)\n"
        )
        finding = {
            "severity": "high",
            "file": "auth.go",
            "line": 8,
            "title": "User validation dropped from the login path",
            "evidence": 'The removed "validate(user)" call lets unverified users in.',
            "reproduction": "Call login with an invalid user and observe success.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_factual_consider_is_not_hedging(self):
        # "does not consider the payments directory" is a definite claim, not
        # advisory wording; only advisory "consider <action>" is a hedge.
        diff = (
            "diff --git a/paths.go b/paths.go\n"
            "--- a/paths.go\n"
            "+++ b/paths.go\n"
            "@@ -1,1 +1,2 @@\n"
            " import path\n"
            "+root := path.Join(base, user.Name)\n"
        )
        finding = {
            "severity": "high",
            "file": "paths.go",
            "line": 2,
            "title": "User-controlled name escapes the uploads root",
            "evidence": (
                'The call "root := path.Join(base, user.Name)" does not consider '
                "the uploads directory, so an absolute user name writes outside it."
            ),
            "reproduction": "Request a user name of ../../etc/cron.d/evil and observe the write.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_advisory_consider_is_still_hedging(self):
        diff = (
            "diff --git a/paths.go b/paths.go\n"
            "--- a/paths.go\n"
            "+++ b/paths.go\n"
            "@@ -1,1 +1,2 @@\n"
            " import path\n"
            "+root := path.Join(base, user.Name)\n"
        )
        finding = dict(
            TRUE_FINDING,
            file="paths.go",
            line=2,
            evidence="Consider adding a guard before the join.",
            quotes=["root := path.Join(base, user.Name)"],
            reproduction="Call with an absolute user name.",
        )
        report, reasons = _rejected_reasons(finding, diff)
        self.assertEqual(reasons, ["vague-wording"])
        finding = dict(
            TRUE_FINDING,
            evidence=(
                "The new code opens an attacker-chosen path and the write that "
                "follows lands wherever the caller points."
            ),
            quotes=["f, err := os.Create(u.Path)"],
        )
        report, reasons = _rejected_reasons(finding)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_short_line_quote_is_accepted(self):
        diff = (
            "diff --git a/loop.go b/loop.go\n"
            "--- a/loop.go\n"
            "+++ b/loop.go\n"
            "@@ -1,1 +1,4 @@\n"
            " for {\n"
            "+\tif done {\n"
            "+\t\tbreak\n"
            "+\t}\n"
        )
        finding = {
            "severity": "medium",
            "file": "loop.go",
            "line": 3,
            "title": "Loop exit drops the held mutex before the cleanup",
            'evidence': 'The loop exits without releasing the mutex on this path: "break".',
            "reproduction": "Set done while the mutex is held and observe the unlocked exit.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_unparseable_numeric_line_string_is_rejected_not_fatal(self):
        bad = dict(TRUE_FINDING, line="²")
        good = dict(TRUE_FINDING, line=14)
        report = verification_report([bad, good], DIFF)
        self.assertEqual(
            [entry["reasons"] for entry in report["rejected"]],
            [["location-outside-diff"]],
        )
        self.assertEqual([finding["line"] for finding in report["kept"]], [14])

    def test_repo_directory_named_a_is_preserved(self):
        diff = (
            "diff --git a/a/worker.py b/a/worker.py\n"
            "--- a/a/worker.py\n"
            "+++ b/a/worker.py\n"
            "@@ -1,1 +1,2 @@\n"
            " import os\n"
            "+os.setuid(0)\n"
        )
        finding = {
            "severity": "high",
            "file": "a/worker.py",
            "line": 2,
            "title": "Worker drops to uid zero on untrusted input",
            "evidence": 'The new call elevates the process: "os.setuid(0)". Any caller reaches root.',
            "reproduction": "Invoke the worker entry point as a normal user and read the resulting uid.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(report["kept"][0]["file"], "a/worker.py")

    def test_deleted_line_quote_is_accepted(self):
        diff = (
            "diff --git a/handler.py b/handler.py\n"
            "--- a/handler.py\n"
            "+++ b/handler.py\n"
            "@@ -5,3 +5,2 @@\n"
            " \texecute(user)\n"
            "-\tvalidate(user)\n"
            " \taudit(user)\n"
        )
        finding = {
            "severity": "high",
            "file": "handler.py",
            "line": 5,
            "title": "Removed validation lets the call proceed unchecked",
            "evidence": 'The removed guard ran before the call: "validate(user)". The call now proceeds unchecked.',
            "reproduction": "Send a malformed user through the handler and watch the unchecked execute.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_nested_quote_does_not_trip_the_wording_scan(self):
        diff = (
            "diff --git a/mode.go b/mode.go\n"
            "--- a/mode.go\n"
            "+++ b/mode.go\n"
            "@@ -1,1 +1,2 @@\n"
            " var mode string\n"
            '+mode = "may"\n'
        )
        finding = {
            "severity": "high",
            "file": "mode.go",
            "line": 2,
            "title": "Mode constant is overwritten with a permissive default",
            "evidence": 'The assignment "mode = "may"" overwrites the selected mode with a permissive value every run.',
            "reproduction": "Start the service with any explicit mode setting and observe the overwritten value.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_every_declared_quote_must_match_the_diff(self):
        finding = dict(
            TRUE_FINDING,
            evidence=(
                "The new code opens an attacker-chosen path and the write that "
                "follows lands wherever the caller points."
            ),
            quotes=[
                "f, err := os.Create(u.Path)",
                "f, _ := os.Create(path)",
            ],
        )
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("quote-not-in-diff", reasons)

    def test_operator_quote_is_matched_verbatim(self):
        diff = (
            "diff --git a/flags.go b/flags.go\n"
            "--- a/flags.go\n"
            "+++ b/flags.go\n"
            "@@ -1,1 +1,2 @@\n"
            " func next() {\n"
            "+\t--remaining;\n"
        )
        finding = {
            "severity": "medium",
            "file": "flags.go",
            "line": 2,
            "title": "Counter decrement runs without the bounds check",
            'evidence': 'The added statement decrements the counter directly: "--remaining;".',
            "reproduction": "Call next() until the counter reaches zero and observe the wraparound.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_unicode_title_duplicates_are_detected(self):
        first = dict(TRUE_FINDING, title="写入失败导致数据丢失")
        second = dict(TRUE_FINDING, title="写入失败导致数据丢失", severity="medium")
        report = verification_report([first, second], DIFF)
        self.assertEqual(len(report["kept"]), 1)
        self.assertEqual(report["rejected"][0]["reasons"], ["duplicate"])

    def test_git_quoted_unicode_path_is_decoded(self):
        diff = (
            "diff --git a/caf.py b/caf.py\n"
            "--- a/caf.py\n"
            '+++ "b/caf\\303\\251.py"\n'
            "@@ -1,1 +1,2 @@\n"
            " import os\n"
            "+os.setuid(0)\n"
        )
        finding = {
            "severity": "high",
            "file": "café.py",
            "line": 2,
            "title": "Unicode-named module drops to uid zero on import",
            "evidence": 'The added call elevates the process: "os.setuid(0)". Importing the module reaches it.',
            "reproduction": "Import the module as a normal user and read the resulting uid.",
        }
        report, reasons = _rejected_reasons(finding, diff)
        self.assertIsNone(reasons)
        self.assertEqual(report["kept"][0]["file"], "café.py")

    def test_invalid_octal_escape_in_quoted_path_is_kept_literal(self):
        diff = (
            "diff --git a/weird.py b/weird.py\n"
            "--- a/weird.py\n"
            '+++ "b/we\\999rd.py"\n'
            "@@ -1,1 +1,2 @@\n"
            " import os\n"
            "+os.setuid(0)\n"
        )
        index = index_diff(diff)
        self.assertEqual(index.files, {"we\\999rd.py"})

    def test_hunk_ends_when_declared_counts_are_consumed(self):
        diff = (
            "--- a/x.go\n"
            "+++ b/x.go\n"
            "@@ -1,1 +1,2 @@\n"
            " base\n"
            "+added in first file\n"
            "--- a/y.go\n"
            "+++ b/y.go\n"
            "@@ -1,1 +1,2 @@\n"
            " base\n"
            "+added in second file\n"
        )
        index = index_diff(diff)
        self.assertEqual(index.files, {"x.go", "y.go"})
        self.assertEqual(index.added_lines["y.go"], {2})
        self.assertIn("added in second file", index.added_text)

    def test_partial_token_quote_is_rejected(self):
        finding = dict(
            TRUE_FINDING,
            title="Pay writes user data outside the payments directory",
            evidence='The branch ends mid-statement: "urn err". The caller sees a bare error.',
        )
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("quote-not-in-diff", reasons)

    def test_finding_without_any_quote_is_rejected(self):
        finding = dict(
            TRUE_FINDING,
            evidence="The new code opens a path without constraining it to the payments directory.",
        )
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("missing-quote", reasons)

    def test_vague_hedged_finding_is_rejected(self):
        finding = dict(
            TRUE_FINDING,
            title="This might potentially cause an issue in some cases",
            evidence='It seems the code could be problematic: "f, err := os.Create(u.Path)".',
            reproduction="Maybe a failing input triggers it eventually.",
        )
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("vague-wording", reasons)

    def test_weak_suggestion_finding_is_rejected(self):
        finding = dict(
            TRUE_FINDING,
            title="Consider wrapping the Create error with more context",
            evidence='The error return could carry more context: "f, err := os.Create(u.Path)".',
        )
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("vague-wording", reasons)

    def test_false_already_handled_claim_is_rejected(self):
        finding = dict(
            TRUE_FINDING,
            severity="low",
            line=14,
            title="Create error is already handled by the caller",
            evidence='The new code checks the error: "if err != nil {". Nothing more to do.',
            reproduction="Trigger a Create failure on a read-only mount and observe the early return.",
        )
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("non-finding-claim", reasons)

    def test_hint_restated_without_diff_evidence_is_rejected(self):
        finding = {
            "severity": "high",
            "file": "services/pay.go",
            "line": 13,
            "title": "Unchecked error from file open",
            "evidence": 'The bug bank lists this pattern: "f, _ := os.Create(path)".',
            "reproduction": "os.Create fails on a read-only target and the error is ignored.",
        }
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("quote-not-in-diff", reasons)

    def test_finding_without_reproduction_is_rejected(self):
        finding = dict(TRUE_FINDING)
        del finding["reproduction"]
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("missing-reproduction", reasons)

    def test_reproduction_section_inside_evidence_is_accepted(self):
        finding = dict(
            TRUE_FINDING,
            reproduction="",
            evidence=(
                'The new code opens an attacker-chosen path: "f, err := os.Create(u.Path)". '
                "Reproduction: call Pay with Path '../../etc/cron.d/evil' and the file lands "
                "outside the payments directory."
            ),
        )
        report, reasons = _rejected_reasons(finding)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_out_of_diff_file_is_rejected(self):
        finding = dict(TRUE_FINDING, file="cmd/main.go", line=3)
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("location-outside-diff", reasons)

    def test_out_of_diff_line_is_rejected(self):
        finding = dict(TRUE_FINDING, line=500)
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("location-outside-diff", reasons)

    def test_finding_without_location_is_rejected(self):
        finding = dict(TRUE_FINDING)
        del finding["file"]
        del finding["line"]
        report, reasons = _rejected_reasons(finding)
        self.assertEqual(report["kept"], [])
        self.assertIn("location-outside-diff", reasons)

    def test_line_number_as_string_is_accepted(self):
        finding = dict(TRUE_FINDING, line="13")
        report, reasons = _rejected_reasons(finding)
        self.assertIsNone(reasons)
        self.assertEqual(len(report["kept"]), 1)

    def test_duplicate_finding_is_rejected(self):
        duplicate = dict(TRUE_FINDING, severity="medium")
        report = verification_report([TRUE_FINDING, duplicate], DIFF)
        self.assertEqual(len(report["kept"]), 1)
        rejected = [entry["finding"] for entry in report["rejected"]]
        self.assertEqual(rejected, [duplicate])
        self.assertEqual(report["rejected"][0]["reasons"], ["duplicate"])

    def test_near_duplicate_title_on_same_location_is_rejected(self):
        near = dict(
            TRUE_FINDING,
            title="Pay writes user data outside the payments root directory",
            severity="medium",
        )
        report = verification_report([TRUE_FINDING, near], DIFF)
        self.assertEqual(len(report["kept"]), 1)
        self.assertEqual(report["rejected"][0]["reasons"], ["duplicate"])

    def test_all_reasons_are_reported_together(self):
        finding = {
            "severity": "low",
            "file": "cmd/main.go",
            "line": 3,
            "title": "This might be a potential issue",
            "evidence": "The code looks fragile.",
        }
        report = verification_report([finding], DIFF)
        reasons = set(report["rejected"][0]["reasons"])
        self.assertLessEqual(
            {"vague-wording", "location-outside-diff", "missing-reproduction"},
            reasons,
        )

    def test_non_mapping_finding_is_rejected(self):
        report = verification_report(["junk", 42], DIFF)
        self.assertEqual(report["kept"], [])
        self.assertEqual(report["total"], 2)
        self.assertEqual(
            [entry["reasons"] for entry in report["rejected"]],
            [["invalid-finding"], ["invalid-finding"]],
        )

    def test_findings_input_must_be_a_list(self):
        self.assertEqual(verify_findings(None, DIFF), [])
        self.assertEqual(verify_findings(TRUE_FINDING, DIFF), [])

    def test_empty_diff_rejects_everything(self):
        report = verification_report([TRUE_FINDING], "")
        self.assertEqual(report["kept"], [])
        self.assertIn(
            "location-outside-diff", report["rejected"][0]["reasons"]
        )

    def test_diff_context_mapping_is_accepted_as_diff(self):
        kept = verify_findings([TRUE_FINDING], {"diff_context": DIFF})
        self.assertEqual(len(kept), 1)


class RankingTests(unittest.TestCase):
    def test_survivors_are_ranked_strongest_first(self):
        critical = {
            "severity": "critical",
            "file": "internal/store.go",
            "line": 42,
            "title": "Store read races with concurrent writers after lock change",
            "evidence": 'The read now happens outside the lock: "v, ok := s.m[k]". A concurrent Set can tear the read.',
            "reproduction": "Run Get concurrently with a Set on the same key and observe a torn read.",
        }
        medium = {
            "severity": "medium",
            "file": "services/pay.go",
            "line": 14,
            "title": "Create failure leaves a stale partial file behind",
            "evidence": 'The error branch returns early: "if err != nil {". The partial file from the previous run stays on disk.',
            "reproduction": "Trigger a Create failure on a read-only mount and inspect the payments directory.",
        }
        low = {
            "severity": "low",
            "file": "services/pay.go",
            "line": 15,
            "title": "Error return skips the descriptor setup path",
            "evidence": 'The branch returns before setup completes: "return err". The caller sees a bare error.',
            "reproduction": "Call Pay on a read-only mount and inspect the returned error value.",
        }
        report = verification_report(
            [low, medium, TRUE_FINDING, critical], DIFF, max_findings=None
        )
        self.assertEqual(
            [finding["severity"] for finding in report["kept"]],
            ["critical", "high", "medium", "low"],
        )
        self.assertEqual(report["rejected"], [])

    def test_severity_is_the_primary_sort_key(self):
        low = {
            "severity": "low",
            "file": "services/pay.go",
            "line": 15,
            "title": "Error return skips the descriptor setup path",
            'evidence': 'The branch returns early: "return err".',
            "reproduction": "Call Pay on a read-only mount and inspect the returned error value.",
        }
        info = {
            "severity": "info",
            "file": "services/pay.go",
            "line": 17,
            "title": "Descriptor close stays attached to the function scope",
            'evidence': 'The call still runs at scope exit: "defer f.Close()", and the descriptor closes late but reliably every time.',
            "reproduction": "Call Pay on any mount and trace the deferred close with the descriptor audit log.",
        }
        report = verification_report([info, low], DIFF, max_findings=None)
        self.assertEqual(
            [finding["severity"] for finding in report["kept"]], ["low", "info"]
        )

    def test_survivors_are_capped_at_max_findings(self):
        findings = []
        severities = ["critical", "high", "medium", "low"]
        lines = [13, 14, 15, 16]
        titles = [
            "Pay writes user data outside the payments directory",
            "Create failure leaves a stale partial file behind",
            "Error return skips the descriptor setup path",
            "Create error path ignores the descriptor state",
        ]
        for severity, line, title in zip(severities, lines, titles):
            findings.append(
                dict(
                    TRUE_FINDING,
                    severity=severity,
                    line=line,
                    title=title,
                    evidence=(
                        f'The new code opens the path: "f, err := os.Create(u.Path)". '
                        f"{title} and the caller keeps going."
                    ),
                )
            )
        report = verification_report(findings, DIFF)
        self.assertEqual(len(report["kept"]), MAX_FINDINGS_PER_REVIEW)
        self.assertEqual(
            [entry["reasons"] for entry in report["rejected"]],
            [["over-max-findings"]],
        )
        self.assertEqual(
            [finding["severity"] for finding in report["kept"]],
            ["critical", "high", "medium"],
        )

    def test_cap_can_be_disabled_for_internal_callers(self):
        medium = dict(
            TRUE_FINDING,
            severity="medium",
            line=14,
            title="Create failure leaves a stale partial file behind",
            evidence='The error branch returns early: "if err != nil {". The partial file from the previous run stays on disk.',
            reproduction="Trigger a Create failure on a read-only mount and inspect the payments directory.",
        )
        report = verification_report(
            [TRUE_FINDING, medium], DIFF, max_findings=None
        )
        self.assertEqual(len(report["kept"]), 2)

    def test_negative_cap_is_ignored_not_sliced(self):
        report = verification_report([TRUE_FINDING], DIFF, max_findings=-1)
        self.assertEqual(len(report["kept"]), 1)
        self.assertEqual(report["rejected"], [])


class PromptTests(unittest.TestCase):
    JOB = {"diff_context": DIFF, "bug_bank_hints": BANK_HINTS}

    def test_prompt_caps_findings_at_three(self):
        prompt = build_finding_prompt(self.JOB)
        self.assertIn("at most 3 findings", prompt)
        self.assertEqual(MAX_FINDINGS_PER_REVIEW, 3)

    def test_prompt_demands_quoted_diff_lines(self):
        prompt = build_finding_prompt(self.JOB)
        self.assertIn("QUOTE THE DIFF", prompt)
        self.assertIn("double quotes", prompt)
        self.assertIn("do not quote lines that are not in the diff", prompt)

    def test_prompt_demands_cause_effect_and_reproduction(self):
        prompt = build_finding_prompt(self.JOB)
        self.assertIn("CAUSE-EFFECT", prompt)
        self.assertIn("REPRODUCTION", prompt)

    def test_prompt_tells_the_model_to_stay_silent_when_unsure(self):
        prompt = build_finding_prompt(self.JOB)
        self.assertIn("STAY SILENT IF UNSURE", prompt)
        self.assertIn("zero is a valid answer", prompt)

    def test_prompt_labels_bank_hints_as_hint_only(self):
        prompt = build_finding_prompt(self.JOB)
        self.assertIn("HINT ONLY", prompt)
        self.assertIn("never cite a hint as evidence", prompt)
        self.assertIn("unchecked error from file open", prompt)

    def test_prompt_includes_the_diff(self):
        prompt = build_finding_prompt(self.JOB)
        self.assertIn("diff --git a/services/pay.go b/services/pay.go", prompt)
        self.assertIn("f, err := os.Create(u.Path)", prompt)

    def test_prompt_without_hints_says_none(self):
        prompt = build_finding_prompt({"diff_context": DIFF})
        self.assertIn("none attached", prompt)
        self.assertNotIn("HINT ONLY", prompt)

    def test_prompt_asks_for_json_array_output(self):
        prompt = build_finding_prompt(self.JOB)
        self.assertIn('"reproduction"', prompt)
        self.assertIn("Return []", prompt)


if __name__ == "__main__":
    unittest.main()

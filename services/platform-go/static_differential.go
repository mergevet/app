package main

import (
	"context"
	"fmt"
	"go/parser"
	"go/scanner"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Static differential (Kiro step 2).
//
// A finding may skip the sandbox PoC only when a deterministic tool
// produces the evidence and that evidence appears on head and not on
// base: a new compile/syntax error, a new undefined name, an unused Go
// import (a compiler error), a committed provider-format secret on an
// added line, or the repo's own staged tests failing on head while
// passing on base. The diagnostic must sit on a changed line at the
// finding location. Everything else stays on the PoC path and remains
// fail-closed to advisory.
//
// Python compile/undefined/test checks and JS syntax checks run inside
// the existing E2B sandbox broker; Go syntax/import and secret checks
// run in-process. No LLM judgment is involved.

const (
	staticDifferentialFlagEnv = "MERGEVET_STATIC_DIFFERENTIAL"

	staticStatusStrict        = "strict"
	staticStatusAdvisory      = "advisory"
	staticStatusInconclusive  = "inconclusive"
	staticStatusNotApplicable = "not_applicable"
	staticStatusDisabled      = "disabled"
)

// StaticDiagnostic is one deterministic tool diagnostic.
type StaticDiagnostic struct {
	Tool    string `json:"tool"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// StaticDifferentialResult is stored on a gated finding under
// proof_gate.static_differential.
type StaticDifferentialResult struct {
	Status      string             `json:"status"`                // strict, advisory, inconclusive, not_applicable, disabled
	Diagnostics []StaticDiagnostic `json:"diagnostics,omitempty"` // head-only diagnostics
	Reason      string             `json:"reason,omitempty"`
	DurationMS  int64              `json:"duration_ms"`
}

// staticSandboxRunner runs the sandbox static checks for one finding.
// Implementations return head-only diagnostics already diffed against
// base, or an error when the sandbox cannot decide.
type staticSandboxRunner interface {
	RunStatic(ctx context.Context, finding ReviewFinding, headFiles, baseFiles []ReviewContentItem, changedLines map[int]bool) ([]StaticDiagnostic, error)
}

func staticDifferentialEnabledFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(mergevetGetenv(staticDifferentialFlagEnv))) {
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

// changedLineNumbers returns the added line numbers (new-side) for the
// finding file from the unified diff.
func changedLineNumbers(diff string, finding ReviewFinding) map[int]bool {
	out := map[int]bool{}
	parsed := parseUnifiedDiff(diff)
	df, ok := diffFileForFinding(parsed, finding.File)
	if !ok {
		return out
	}
	for _, hunk := range df.hunks {
		lineNo := hunk.newStart
		for _, line := range hunk.lines {
			switch {
			case strings.HasPrefix(line, "+"):
				out[lineNo] = true
				lineNo++
			case strings.HasPrefix(line, "-"), strings.HasPrefix(line, "\\"):
				// removed / no-newline marker: new-side number unchanged
			default:
				lineNo++
			}
		}
	}
	return out
}

var staticSecretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"github_token", regexp.MustCompile(`\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{"aws_access_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"api_secret_key", regexp.MustCompile(`\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`)},
	{"private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
}

// staticSecretDiagnostics scans added lines of the finding file for
// provider-format secrets. Added-line presence is head-only by
// construction of the diff. Messages never contain the secret value.
func staticSecretDiagnostics(finding ReviewFinding, files []ReviewContentItem, changed map[int]bool) []StaticDiagnostic {
	var head *ReviewContentItem
	for i := range files {
		if files[i].Path == finding.File {
			head = &files[i]
			break
		}
	}
	if head == nil {
		return nil
	}
	lines := strings.Split(head.Content, "\n")
	var out []StaticDiagnostic
	for lineNo := range changed {
		if lineNo < 1 || lineNo > len(lines) {
			continue
		}
		for _, pattern := range staticSecretPatterns {
			if pattern.re.MatchString(lines[lineNo-1]) {
				out = append(out, StaticDiagnostic{
					Tool:    "secret_pattern",
					File:    finding.File,
					Line:    lineNo,
					Message: "committed " + pattern.name + " on an added line (value redacted)",
				})
			}
		}
	}
	return out
}

func staticGoDiagnostics(path, content string) []StaticDiagnostic {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, content, parser.AllErrors)
	var out []StaticDiagnostic
	if err != nil {
		if list, ok := err.(scanner.ErrorList); ok {
			for _, e := range list {
				out = append(out, StaticDiagnostic{Tool: "go_parse", File: path, Line: e.Pos.Line, Message: "syntax error: " + e.Msg})
			}
		} else {
			out = append(out, StaticDiagnostic{Tool: "go_parse", File: path, Line: 0, Message: "syntax error: " + err.Error()})
		}
		return out
	}
	// Unused imports are Go compiler errors and file-local, so they are
	// deterministic without the rest of the package.
	used := map[string]bool{}
	qualifierRe := regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\.`)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "import") || strings.HasPrefix(trimmed, "\"") {
			continue
		}
		for _, m := range qualifierRe.FindAllStringSubmatch(line, -1) {
			used[m[1]] = true
		}
	}
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := ""
		if imp.Name != nil {
			name = imp.Name.Name
		} else {
			name = filepath.Base(importPath)
			name = strings.ReplaceAll(name, "-", "_")
		}
		if name == "_" || name == "." {
			continue
		}
		if !used[name] {
			pos := fset.Position(imp.Pos())
			out = append(out, StaticDiagnostic{
				Tool:    "go_unused_import",
				File:    path,
				Line:    pos.Line,
				Message: fmt.Sprintf("imported and not used: %q", importPath),
			})
		}
	}
	return out
}

var (
	staticSecretClaimRe    = regexp.MustCompile(`(?i)secret|token|api[-_ ]?key|credential|password|private key|hardcoded|committed`)
	staticUndefinedClaimRe = regexp.MustCompile(`(?i)undefined|not defined|name ?error|missing import|unused import|imported and not used|unknown (name|symbol|identifier)|cannot find|no such (name|symbol)`)
	staticSyntaxClaimRe    = regexp.MustCompile(`(?i)syntax|compile|parse error|does not (compile|parse)|build (error|failure|breaks)|invalid (syntax|code)`)
)

// staticClaimMatches reports whether a diagnostic tool proves the
// defect class the finding claims. Existing-test failures are the
// exception: a red-on-head/green-on-base repo test proves a behavior
// regression claim of any class, and the sandbox script already
// requires the failure output to name the target module.
func staticClaimMatches(tool string, finding ReviewFinding) bool {
	claim := finding.Title + "\n" + finding.Evidence
	switch tool {
	case "secret_pattern":
		return staticSecretClaimRe.MatchString(claim)
	case "python_undefined", "go_unused_import":
		return staticUndefinedClaimRe.MatchString(claim)
	case "go_parse", "python_compile", "js_syntax":
		return staticSyntaxClaimRe.MatchString(claim)
	case "python_existing_tests":
		return true
	default:
		return false
	}
}

func staticDiagnosticKey(d StaticDiagnostic) string {
	return d.Tool + "|" + d.File + "|" + d.Message
}

// evaluateStaticDifferential runs the deterministic checks head vs base
// and decides strict eligibility. A sandbox error or a missing base is
// inconclusive, never strict.
func evaluateStaticDifferential(ctx context.Context, runner staticSandboxRunner, finding ReviewFinding, files []ReviewContentItem, diff string) (result StaticDifferentialResult) {
	started := time.Now()
	result = StaticDifferentialResult{Status: staticStatusAdvisory}
	defer func() { result.DurationMS = time.Since(started).Milliseconds() }()

	changed := changedLineNumbers(diff, finding)
	if len(changed) == 0 {
		result.Status = staticStatusInconclusive
		result.Reason = "no changed lines for the finding file in the diff; static differential cannot establish head-only evidence"
		return result
	}

	var diagnostics []StaticDiagnostic
	diagnostics = append(diagnostics, staticSecretDiagnostics(finding, files, changed)...)

	baseFiles, baseErr := reconstructBaseFiles(files, finding, diff)
	ext := strings.ToLower(filepath.Ext(finding.File))
	switch ext {
	case ".go":
		var headContent, baseContent string
		for _, f := range files {
			if f.Path == finding.File {
				headContent = f.Content
			}
		}
		if baseErr == nil {
			for _, f := range baseFiles {
				if f.Path == finding.File {
					baseContent = f.Content
				}
			}
			baseKeys := map[string]bool{}
			for _, d := range staticGoDiagnostics(finding.File, baseContent) {
				baseKeys[staticDiagnosticKey(d)] = true
			}
			for _, d := range staticGoDiagnostics(finding.File, headContent) {
				if !baseKeys[staticDiagnosticKey(d)] {
					diagnostics = append(diagnostics, d)
				}
			}
		}
	case ".py", ".js", ".mjs", ".cjs":
		if baseErr != nil {
			if len(diagnostics) == 0 {
				result.Status = staticStatusInconclusive
				result.Reason = "base version cannot be reconstructed (" + baseErr.Error() + "); static differential is inconclusive"
				return result
			}
		} else if runner == nil {
			if len(diagnostics) == 0 {
				result.Status = staticStatusInconclusive
				result.Reason = "sandbox static runner is not configured; static differential is inconclusive"
				return result
			}
		} else {
			sandboxDiagnostics, err := runner.RunStatic(ctx, finding, files, baseFiles, changed)
			if err != nil {
				if len(diagnostics) == 0 {
					result.Status = staticStatusInconclusive
					result.Reason = "sandbox static checks could not decide: " + auditProofDetail(err.Error())
					return result
				}
			} else {
				diagnostics = append(diagnostics, sandboxDiagnostics...)
			}
		}
	default:
		if len(diagnostics) == 0 {
			result.Status = staticStatusNotApplicable
			result.Reason = "no deterministic static checker for this file type; finding stays on the sandbox PoC path"
			return result
		}
	}

	// Strict only for a head-only diagnostic on a changed line at the
	// finding location (same line, or within three lines for syntax
	// errors reported at the following token), and only when the
	// diagnostic proves the finding's claimed defect class: an
	// undefined-name diagnostic on a command-injection line does not
	// prove the injection.
	var strict []StaticDiagnostic
	for _, d := range diagnostics {
		if d.File != finding.File {
			continue
		}
		// Syntax errors are reported at the following token, which may
		// sit a line or two past the changed line; other diagnostics
		// must sit exactly on a changed line.
		onChanged := changed[d.Line]
		if !onChanged && (d.Tool == "go_parse" || d.Tool == "python_compile" || d.Tool == "js_syntax") {
			for delta := -3; delta <= 3; delta++ {
				if changed[d.Line+delta] {
					onChanged = true
					break
				}
			}
		}
		if !onChanged {
			continue
		}
		if finding.Line > 0 && (d.Line < finding.Line-3 || d.Line > finding.Line+3) {
			continue
		}
		if !staticClaimMatches(d.Tool, finding) {
			continue
		}
		strict = append(strict, d)
	}
	result.Diagnostics = diagnostics
	if len(strict) > 0 {
		result.Status = staticStatusStrict
		result.Diagnostics = strict
		result.Reason = fmt.Sprintf("deterministic %s diagnostic on head changed line %d, absent on base; strict without sandbox PoC", strict[0].Tool, strict[0].Line)
		return result
	}
	if len(diagnostics) > 0 {
		result.Reason = "head-only static diagnostics exist but none sits on a changed line at the finding location; finding stays on the sandbox PoC path"
	} else {
		result.Reason = "no head-only deterministic static diagnostic at the finding location; finding stays on the sandbox PoC path"
	}
	return result
}

package main

import (
	"regexp"
	"strings"
)

// Deterministic refutation rules for repo guard retrieval. Every rule
// returns citations that evaluateRepoGuard verifies against the staged
// files before any downgrade. Rules are narrow by design: they fire only
// on a concrete contradicting line, never on absence of evidence.

var (
	guardBrowserClaimRe = regexp.MustCompile(`(?i)\b(window|document|localstorage)\b`)
	guardBrowserHarmRe  = regexp.MustCompile(`(?i)non-browser|server|ssr|undefined|not defined|unguarded|referenceerror|throws`)
	guardLeakClaimRe    = regexp.MustCompile(`(?i)leak|not closed|never closed|unclosed|file descriptor|fd\b`)
	guardErrorClaimRe   = regexp.MustCompile(`(?i)error.*(discarded|ignored|silently|swallowed|not propagated|dropped)|(discarded|ignored|swallowed).*error`)
	guardNoneClaimRe    = regexp.MustCompile(`(?i)possibly[- ]none|none (deref|dereference|check)|without (a )?null check|null (deref|dereference)|undefined (deref|dereference)|without null|no null check`)
)

// Browser-only runtime: a claim that window/document access throws
// outside a browser is contradicted when the file is a browser script
// (multiple browser globals, no CommonJS entry) — non-browser execution
// is not a supported environment for it.
func guardRuleBrowserOnlyRuntime(finding ReviewFinding, flagged guardFile, _ []guardFile, _ string, claim string) ([]RepoGuardCitation, string) {
	if !guardBrowserClaimRe.MatchString(claim) || !guardBrowserHarmRe.MatchString(claim) {
		return nil, ""
	}
	if guardRuntime(flagged) != "browser" {
		return nil, ""
	}
	content := strings.Join(flagged.lines, "\n")
	if strings.Contains(content, "module.exports") || strings.Contains(content, "require(") || strings.Contains(content, "typeof window") {
		return nil, ""
	}
	var citations []RepoGuardCitation
	seen := map[string]bool{}
	for i, line := range flagged.lines {
		for _, global := range []string{"window.", "document.", "localStorage"} {
			if strings.Contains(line, global) && !seen[global] {
				seen[global] = true
				citations = append(citations, guardCitation("browser_only_runtime", flagged, i, strings.TrimSuffix(global, ".")))
			}
		}
		if len(citations) >= 2 {
			break
		}
	}
	if len(citations) < 2 {
		return nil, ""
	}
	return citations, "flagged file is a browser-only script (browser globals throughout, no server entry point); non-browser execution is not a supported environment"
}

var (
	guardReturnCloseRe = regexp.MustCompile(`return\s+(?:func\s*\(\s*\)\s*\{|\(\s*\)\s*=>\s*\{?|lambda\s*:)[^}]*\.(?:Close|close)\s*\(\s*\)`)
	guardUnlockDefRe   = regexp.MustCompile(`^\s*(?:func|def)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
)

// Returned unlock/close closure: a leak claim is contradicted when the
// function returns a closure that closes the resource — closing is the
// caller's unlock step by contract.
func guardRuleReturnedClosureCloses(finding ReviewFinding, flagged guardFile, _ []guardFile, _ string, claim string) ([]RepoGuardCitation, string) {
	if !guardLeakClaimRe.MatchString(claim) {
		return nil, ""
	}
	for i, line := range flagged.lines {
		if guardReturnCloseRe.MatchString(line) {
			symbol := "Close()"
			if !strings.Contains(line, symbol) {
				symbol = "close()"
			}
			return []RepoGuardCitation{guardCitation("returned_closure_closes", flagged, i, symbol)},
				"the function returns an unlock closure that closes the resource; closing is the caller's unlock step by contract, not a leak in this function"
		}
	}
	// Python/Go named unlock helper: def unlock(): x.close() ... return unlock
	for i, line := range flagged.lines {
		m := guardUnlockDefRe.FindStringSubmatch(line)
		if m == nil || (!strings.Contains(strings.ToLower(m[1]), "unlock") && !strings.Contains(strings.ToLower(m[1]), "close")) {
			continue
		}
		closes := false
		for j := i + 1; j < len(flagged.lines) && j < i+8; j++ {
			if strings.Contains(flagged.lines[j], ".close()") || strings.Contains(flagged.lines[j], ".Close()") {
				closes = true
			}
			if strings.Contains(flagged.lines[j], "return "+m[1]) && closes {
				return []RepoGuardCitation{guardCitation("returned_closure_closes", flagged, j, "return "+m[1])},
					"the function returns an unlock helper that closes the resource; closing is the caller's unlock step by contract"
			}
		}
	}
	return nil, ""
}

var (
	guardNamedErrRe  = regexp.MustCompile(`\([^()]*\berr\s+error\s*\)`)
	guardErrAssignRe = regexp.MustCompile(`(?:,\s*err\s*:=|\berr\s*=)`)
)

// Named-return error: a discarded-error claim is contradicted when err
// is the named return value, the call assigns into it with := in the
// same scope, and a bare return propagates it.
func guardRuleNamedReturnError(finding ReviewFinding, flagged guardFile, _ []guardFile, _ string, claim string) ([]RepoGuardCitation, string) {
	if !guardErrorClaimRe.MatchString(claim) || !strings.HasSuffix(flagged.path, ".go") {
		return nil, ""
	}
	// Find a signature/assignment/bare-return triple that encloses the
	// finding line. A function may assign err and bare-return several
	// times; only the segment containing the finding counts.
	sigIdx, assignIdx, returnIdx := -1, -1, -1
	for i, line := range flagged.lines {
		if strings.Contains(line, "func ") && guardDefName(line) != "" {
			if guardNamedErrRe.MatchString(line) {
				sigIdx = i
			} else {
				sigIdx = -1
			}
			assignIdx = -1
			continue
		}
		if sigIdx < 0 {
			continue
		}
		if guardErrAssignRe.MatchString(line) {
			assignIdx = i
			continue
		}
		if assignIdx >= 0 && strings.TrimSpace(line) == "return" {
			if finding.Line == 0 || (finding.Line >= sigIdx+1 && finding.Line <= i+4 && assignIdx+1 >= finding.Line-15) {
				returnIdx = i
				break
			}
			assignIdx = -1
		}
	}
	if sigIdx < 0 || assignIdx < 0 || returnIdx < 0 {
		return nil, ""
	}
	return []RepoGuardCitation{
			guardCitation("named_return_error", flagged, sigIdx, "err error"),
			guardCitation("named_return_error", flagged, assignIdx, "err"),
			guardCitation("named_return_error", flagged, returnIdx, "return"),
		},
		"err is the named return value; the assignment writes into it in the same scope and the bare return propagates it, so the error is not discarded"
}

var (
	guardPyNoneGuardRe = regexp.MustCompile(`^\s*if\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+None\s*:\s*(return|raise|continue|break)?`)
	guardJSNullGuardRe = regexp.MustCompile(`^\s*if\s*\(\s*!\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*(return|throw|continue|break)?`)
	guardAssertNoneRe  = regexp.MustCompile(`^\s*assert\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+not\s+None`)
)

// Guard before deref: a possibly-None/null deref claim is contradicted
// when the same function guards the claimed variable before the finding
// line with an early return/raise/continue.
func guardRuleGuardBeforeDeref(finding ReviewFinding, flagged guardFile, _ []guardFile, _ string, claim string) ([]RepoGuardCitation, string) {
	if !guardNoneClaimRe.MatchString(claim) || finding.Line < 2 || finding.Line > len(flagged.lines) {
		return nil, ""
	}
	// Claimed variable: identifier before a dot in the evidence, or the
	// variable named in the title.
	claimed := map[string]bool{}
	for _, m := range regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\.`).FindAllStringSubmatch(finding.Evidence, -1) {
		claimed[m[1]] = true
	}
	if len(claimed) == 0 {
		return nil, ""
	}
	start := 0
	for i := finding.Line - 1; i >= 0; i-- {
		if guardDefName(flagged.lines[i]) != "" {
			start = i
			break
		}
	}
	for i := start; i < finding.Line-1 && i < len(flagged.lines); i++ {
		line := flagged.lines[i]
		for _, re := range []*regexp.Regexp{guardPyNoneGuardRe, guardJSNullGuardRe, guardAssertNoneRe} {
			m := re.FindStringSubmatch(line)
			if m == nil || !claimed[m[1]] {
				continue
			}
			// Guard must exit the path: inline return/raise, assert, or a
			// following indented return/raise/continue line.
			exits := re == guardAssertNoneRe || (len(m) > 2 && m[2] != "")
			if !exits && i+1 < len(flagged.lines) {
				next := strings.TrimSpace(flagged.lines[i+1])
				exits = strings.HasPrefix(next, "return") || strings.HasPrefix(next, "raise") ||
					strings.HasPrefix(next, "continue") || strings.HasPrefix(next, "throw")
			}
			if exits {
				return []RepoGuardCitation{guardCitation("guard_before_deref", flagged, i, m[1])},
					"the claimed variable is guarded with an early exit before the flagged line in the same function"
			}
		}
	}
	return nil, ""
}

var (
	guardAppendNoneRe = regexp.MustCompile(`^\s*if\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+not\s+None\s*:`)
	guardAppendRe     = regexp.MustCompile(`\.append\(\s*(?:\([^)]*,\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\)?\s*\)`)
	guardCalleeCallRe = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:,\s*[A-Za-z_][A-Za-z0-9_]*\s*)?=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)`)
	guardReturnNoneRe = regexp.MustCompile(`return\s+None\b`)
)

// Producer None guard (Python): a possibly-None claim on items of a
// produced collection is contradicted when the producer appends the
// value only under `if table is not None:` where table comes from a
// callee that returns None first exactly when the value is None.
func guardRuleProducerNoneGuard(finding ReviewFinding, flagged guardFile, files []guardFile, _ string, claim string) ([]RepoGuardCitation, string) {
	if !guardNoneClaimRe.MatchString(claim) || !strings.HasSuffix(flagged.path, ".py") {
		return nil, ""
	}
	for _, f := range files {
		if !strings.HasSuffix(f.path, ".py") {
			continue
		}
		for i, line := range f.lines {
			guard := guardAppendNoneRe.FindStringSubmatch(line)
			if guard == nil {
				continue
			}
			tableVar := guard[1]
			// Append of some value var inside the guarded block.
			valueVar, appendIdx := "", -1
			for j := i + 1; j < len(f.lines) && j < i+4; j++ {
				if m := guardAppendRe.FindStringSubmatch(f.lines[j]); m != nil {
					valueVar, appendIdx = m[1], j
					break
				}
			}
			if valueVar == "" {
				continue
			}
			// tableVar assigned from a callee call passing valueVar;
			// remember the argument position so the callee guard must
			// cover exactly that parameter.
			callee, callIdx, argIdx := "", -1, -1
			for j := i - 1; j >= 0 && j >= i-6; j-- {
				m := guardCalleeCallRe.FindStringSubmatch(f.lines[j])
				if m == nil || m[1] != tableVar {
					continue
				}
				for pos, arg := range strings.Split(m[3], ",") {
					if strings.TrimSpace(arg) == valueVar {
						callee, callIdx, argIdx = m[2], j, pos
					}
				}
				if callee != "" {
					break
				}
			}
			if callee == "" {
				continue
			}
			// Callee returns None when its corresponding parameter is None.
			if cit, ok := guardCalleeReturnsNoneOnNone(files, callee, argIdx); ok {
				return []RepoGuardCitation{
						cit,
						guardCitation("producer_none_guard", f, callIdx, callee),
						guardCitation("producer_none_guard", f, i, tableVar),
						guardCitation("producer_none_guard", f, appendIdx, valueVar),
					},
					"the producer appends the value only when the callee's result is not None, and the callee returns None exactly when the value is None, so the collection cannot contain None"
			}
		}
	}
	return nil, ""
}

func guardCalleeReturnsNoneOnNone(files []guardFile, callee string, argIdx int) (RepoGuardCitation, bool) {
	defRe := regexp.MustCompile(`^\s*(?:async\s+)?def\s+` + regexp.QuoteMeta(callee) + `\s*\(([^)]*)\)`)
	for _, f := range files {
		for i, line := range f.lines {
			m := defRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			params := []string{}
			for _, p := range strings.Split(m[1], ",") {
				name := strings.TrimSpace(strings.Split(strings.Split(p, ":")[0], "=")[0])
				if name != "" {
					params = append(params, name)
				}
			}
			for j := i + 1; j < len(f.lines) && j < i+30; j++ {
				if j > i+1 && guardDefName(f.lines[j]) != "" {
					break
				}
				if !regexp.MustCompile(`^\s*if\s+.*\bis None\b.*:`).MatchString(f.lines[j]) {
					continue
				}
				// `if a is None or b is None:` also matches the first var;
				// accept any param guarded on that line.
				guarded := argIdx >= 0 && argIdx < len(params) &&
					strings.Contains(f.lines[j], params[argIdx]+" is None")
				if !guarded {
					continue
				}
				for k := j; k < len(f.lines) && k < j+3; k++ {
					if guardReturnNoneRe.MatchString(f.lines[k]) {
						return guardCitation("producer_none_guard", f, k, "return None"), true
					}
				}
			}
		}
	}
	return RepoGuardCitation{}, false
}

package main

import (
	"fmt"
	"regexp"
	"strings"
)

// Repo guard retrieval (Kiro step 1).
//
// Before any sandbox proof runs, the gate retrieves the context around a
// finding from the staged files (changed head files plus repo context
// files): callers of the flagged symbol, callees it relies on, tests that
// mention it, and the file's runtime (browser, server, test, script).
// A small set of deterministic refutation rules then checks whether that
// context contradicts the claim outright (caller already filters, callee
// returns None on the claimed path, browser-only runtime, unlock closure
// closes the resource, named-return error propagation, guard before the
// claimed deref).
//
// A finding is downgraded only when a rule cites specific file:line
// evidence and a deterministic check confirms each cited line exists and
// contains the cited symbol. No citation, no downgrade. Retrieval is
// bounded to the staged files; when no rule fires the finding continues
// to the static differential and sandbox proof stages unchanged
// (fail-closed: the guard can only remove contradicted claims from the
// strict channel, it can never promote one).

const (
	repoGuardFlagEnv = "MERGEVET_REPO_GUARD"

	repoGuardStatusRefuted    = "refuted"
	repoGuardStatusNotRefuted = "not_refuted"
	repoGuardStatusNoContext  = "no_context"
	repoGuardStatusDisabled   = "disabled"
)

// RepoGuardCitation is one deterministically verified piece of refuting
// evidence: the cited line exists in the staged files and contains the
// cited symbol.
type RepoGuardCitation struct {
	Rule   string `json:"rule"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Symbol string `json:"symbol"`
	Text   string `json:"text"`
}

// RepoGuardResult is stored on a gated finding under
// proof_gate.repo_guard.
type RepoGuardResult struct {
	Status    string              `json:"status"` // refuted, not_refuted, no_context, disabled
	Symbol    string              `json:"symbol,omitempty"`
	Runtime   string              `json:"runtime,omitempty"` // browser, server, test, script, unknown
	Callers   int                 `json:"callers"`
	Callees   int                 `json:"callees"`
	Tests     int                 `json:"tests"`
	Citations []RepoGuardCitation `json:"citations,omitempty"`
	Reason    string              `json:"reason,omitempty"`
}

func repoGuardEnabledFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(mergevetGetenv(repoGuardFlagEnv))) {
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

type guardFile struct {
	path  string
	lines []string
}

func guardFiles(files []ReviewContentItem) []guardFile {
	out := make([]guardFile, 0, len(files))
	for _, f := range files {
		out = append(out, guardFile{path: f.Path, lines: strings.Split(f.Content, "\n")})
	}
	return out
}

func guardFlaggedFile(files []guardFile, finding ReviewFinding) (guardFile, bool) {
	for _, f := range files {
		if f.path == finding.File {
			return f, true
		}
	}
	base := finding.File
	if j := strings.LastIndex(base, "/"); j >= 0 {
		base = base[j+1:]
	}
	var found guardFile
	matches := 0
	for _, f := range files {
		name := f.path
		if j := strings.LastIndex(name, "/"); j >= 0 {
			name = name[j+1:]
		}
		if name == base && base != "" {
			found = f
			matches++
		}
	}
	if matches == 1 {
		return found, true
	}
	return guardFile{}, false
}

var (
	guardDefPatterns = []*regexp.Regexp{
		regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
		regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
		regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`),
		regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:function\s*)?\(`),
		regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?[A-Za-z_$][A-Za-z0-9_$]*\s*=>`),
		regexp.MustCompile(`^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
	}
	guardIdentRe = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]{2,}`)
)

func guardDefName(line string) string {
	for _, re := range guardDefPatterns {
		if m := re.FindStringSubmatch(line); m != nil {
			return m[1]
		}
	}
	return ""
}

// guardSymbol resolves the flagged symbol: the definition at or just
// above the finding line, else the first title identifier that is defined
// in the staged files.
func guardSymbol(finding ReviewFinding, flagged guardFile, files []guardFile) string {
	if finding.Line >= 1 && finding.Line <= len(flagged.lines) {
		for i := finding.Line - 1; i >= 0 && i >= finding.Line-4; i-- {
			if name := guardDefName(flagged.lines[i]); name != "" {
				return name
			}
		}
	}
	// Title identifier defined in the staged files beats the enclosing
	// definition: titles usually name the flagged helper directly.
	defined := map[string]bool{}
	for _, f := range files {
		for _, line := range f.lines {
			if name := guardDefName(line); name != "" {
				defined[name] = true
			}
		}
	}
	for _, ident := range guardIdentRe.FindAllString(finding.Title, -1) {
		if defined[ident] {
			return ident
		}
	}
	if finding.Line >= 1 && finding.Line <= len(flagged.lines) {
		for i := finding.Line - 1; i >= 0; i-- {
			if name := guardDefName(flagged.lines[i]); name != "" {
				return name
			}
		}
	}
	return ""
}

func guardCallSites(files []guardFile, symbol string) []RepoGuardCitation {
	if symbol == "" {
		return nil
	}
	callRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(symbol) + `\s*\(`)
	var out []RepoGuardCitation
	for _, f := range files {
		for i, line := range f.lines {
			if guardDefName(line) == symbol {
				continue
			}
			if callRe.MatchString(line) {
				out = append(out, RepoGuardCitation{File: f.path, Line: i + 1, Symbol: symbol, Text: guardLineText(line)})
			}
		}
	}
	return out
}

func guardLineText(line string) string {
	return truncateUTF8Runes(strings.TrimSpace(redactSecretsInText(line)), 160, "...")
}

var guardBrowserGlobals = []string{"window.", "document.", "localStorage", "navigator.", "location.href"}

func guardRuntime(flagged guardFile) string {
	lower := strings.ToLower(flagged.path)
	base := lower
	if j := strings.LastIndex(base, "/"); j >= 0 {
		base = base[j+1:]
	}
	if strings.Contains(lower, "/test") || strings.Contains(lower, "__tests__") ||
		strings.HasPrefix(base, "test_") || strings.Contains(base, "_test.") ||
		strings.Contains(base, ".spec.") || strings.Contains(base, "_spec.") {
		return "test"
	}
	content := strings.Join(flagged.lines, "\n")
	browser := 0
	for _, g := range guardBrowserGlobals {
		if strings.Contains(content, g) {
			browser++
		}
	}
	if browser >= 2 && !strings.Contains(content, "module.exports") && !strings.Contains(content, "require(") {
		return "browser"
	}
	for _, marker := range []string{"listen(", "http.Server", "express()", "createServer", "uvicorn", "Flask(", "FastAPI("} {
		if strings.Contains(content, marker) {
			return "server"
		}
	}
	if browser >= 1 {
		return "browser"
	}
	return "unknown"
}

func guardCalleeCount(flagged guardFile, finding ReviewFinding, files []guardFile) int {
	defined := map[string]bool{}
	for _, f := range files {
		for _, line := range f.lines {
			if name := guardDefName(line); name != "" {
				defined[name] = true
			}
		}
	}
	start := 0
	if finding.Line >= 1 && finding.Line <= len(flagged.lines) {
		start = finding.Line - 1
		for i := start; i >= 0; i-- {
			if guardDefName(flagged.lines[i]) != "" {
				start = i
				break
			}
		}
	}
	seen := map[string]bool{}
	callRe := regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	for i := start; i < len(flagged.lines) && i < start+120; i++ {
		if i > start && guardDefName(flagged.lines[i]) != "" {
			break
		}
		for _, m := range callRe.FindAllStringSubmatch(flagged.lines[i], -1) {
			if defined[m[1]] {
				seen[m[1]] = true
			}
		}
	}
	return len(seen)
}

func guardTestCount(files []guardFile, symbol string) int {
	if symbol == "" {
		return 0
	}
	count := 0
	for _, f := range files {
		lower := strings.ToLower(f.path)
		if !strings.Contains(lower, "test") && !strings.Contains(lower, "spec") {
			continue
		}
		symbolRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(symbol) + `\b`)
		for _, line := range f.lines {
			if symbolRe.MatchString(line) {
				count++
				break
			}
		}
	}
	return count
}

// verifyGuardCitations deterministically confirms every citation: the
// file is staged, the line exists, and the line contains the symbol.
func verifyGuardCitations(files []guardFile, citations []RepoGuardCitation) bool {
	if len(citations) == 0 {
		return false
	}
	byPath := map[string]guardFile{}
	for _, f := range files {
		byPath[f.path] = f
	}
	for _, c := range citations {
		f, ok := byPath[c.File]
		if !ok || c.Line < 1 || c.Line > len(f.lines) {
			return false
		}
		if c.Symbol == "" || !strings.Contains(f.lines[c.Line-1], c.Symbol) {
			return false
		}
	}
	return true
}

func guardCitation(rule string, f guardFile, lineIdx int, symbol string) RepoGuardCitation {
	return RepoGuardCitation{
		Rule:   rule,
		File:   f.path,
		Line:   lineIdx + 1,
		Symbol: symbol,
		Text:   guardLineText(f.lines[lineIdx]),
	}
}

// evaluateRepoGuard runs retrieval plus the deterministic refutation
// rules. It never promotes a finding; refuted means the staged context
// contradicts the claim with verified citations.
func evaluateRepoGuard(finding ReviewFinding, files []ReviewContentItem) RepoGuardResult {
	gfiles := guardFiles(files)
	flagged, ok := guardFlaggedFile(gfiles, finding)
	if !ok || len(flagged.lines) == 0 {
		return RepoGuardResult{Status: repoGuardStatusNoContext, Reason: "flagged file content is not staged; guard retrieval has no context"}
	}
	symbol := guardSymbol(finding, flagged, gfiles)
	result := RepoGuardResult{
		Status:  repoGuardStatusNotRefuted,
		Symbol:  symbol,
		Runtime: guardRuntime(flagged),
		Callers: len(guardCallSites(gfiles, symbol)),
		Callees: guardCalleeCount(flagged, finding, gfiles),
		Tests:   guardTestCount(gfiles, symbol),
	}
	claim := strings.ToLower(finding.Title + "\n" + finding.Evidence)
	rules := []func(ReviewFinding, guardFile, []guardFile, string, string) ([]RepoGuardCitation, string){
		guardRuleBrowserOnlyRuntime,
		guardRuleReturnedClosureCloses,
		guardRuleNamedReturnError,
		guardRuleGuardBeforeDeref,
		guardRuleProducerNoneGuard,
		guardRuleCallerFilteredDeref,
	}
	for _, rule := range rules {
		citations, reason := rule(finding, flagged, gfiles, symbol, claim)
		if len(citations) == 0 {
			continue
		}
		if !verifyGuardCitations(gfiles, citations) {
			continue
		}
		result.Status = repoGuardStatusRefuted
		result.Citations = citations
		result.Reason = reason
		return result
	}
	result.Reason = fmt.Sprintf("retrieved %d caller(s), %d callee(s), %d test file(s) from staged files; no cited context contradicts the claim", result.Callers, result.Callees, result.Tests)
	return result
}

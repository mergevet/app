package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// LLM PoC fallback for logic bugs the deterministic template probes cannot
// reach. The model only writes a script plus a harm oracle locked before
// execution; the identical script is rerun on head, reconstructed base,
// and a fresh confirmation sandbox, and only that differential decides.
// A stub-assisted proof never makes a finding strict on its own.

const (
	llmPocFlagEnv    = "MERGEVET_LLM_POC"
	llmPocURLEnv     = "MERGEVET_LLM_POC_URL"
	llmPocScriptPath = "__veriforge_llm_poc__"
	// One initial generation plus up to three classified repairs.
	maxLlmPocAttempts = 4
	maxLlmPocSessions = 256
	llmPocSessionTTL  = 15 * time.Minute
	// One generation call may run the primary model (45s cap in the AI
	// service) plus one bounded fallback-model retry (45s cap) on
	// provider timeout/400/429/5xx, so the platform budget covers both.
	llmPocGenerateLimit = 100 * time.Second
)

type pocSessionContextKey struct{}

func withPocSession(ctx context.Context, sessionID string) context.Context {
	if strings.TrimSpace(sessionID) == "" {
		return ctx
	}
	return context.WithValue(ctx, pocSessionContextKey{}, sessionID)
}

func pocSessionID(ctx context.Context) string {
	if v, ok := ctx.Value(pocSessionContextKey{}).(string); ok {
		return v
	}
	return ""
}

func llmPocEnabledFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(mergevetGetenv(llmPocFlagEnv))) {
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

func llmPocURLFromEnv() string {
	if raw := strings.TrimSpace(mergevetGetenv(llmPocURLEnv)); raw != "" {
		return raw
	}
	analyze := strings.TrimSpace(mergevetGetenv("VERIFORGE_AI_ANALYZE_URL"))
	if analyze == "" {
		analyze = "http://ai:8090/v1/analyze"
	}
	if strings.HasSuffix(analyze, "/v1/analyze") {
		return strings.TrimSuffix(analyze, "/v1/analyze") + "/v1/poc"
	}
	return strings.TrimRight(analyze, "/") + "/poc"
}

type llmPocSession struct {
	mu               sync.Mutex
	script           string
	lastScript       string
	language         string
	oracle           string
	oracleHash       string
	attempts         int
	totalTokens      int
	generator        string
	stubAssisted     bool
	intentDocumented bool
	intentLocked     bool
	intentCitation   string
	headDone         bool
	repairClasses    []string
	createdAt        time.Time
}

// recordRepairClass notes one repair-retry class (parse_invalid_json,
// import_failed, validation, oracle_changed, driver_crash, ...) so the
// final proof reason names why attempts were spent, not just how many.
func (sess *llmPocSession) recordRepairClass(class string) {
	if class == "" || len(sess.repairClasses) >= 8 {
		return
	}
	sess.repairClasses = append(sess.repairClasses, class)
}

func (sess *llmPocSession) repairClassSuffix() string {
	if len(sess.repairClasses) == 0 {
		return ""
	}
	return " repair_classes=" + strings.Join(sess.repairClasses, ",")
}

type llmPocGenerateRequest struct {
	Title          string `json:"title"`
	Evidence       string `json:"evidence"`
	File           string `json:"file"`
	Line           int    `json:"line"`
	TargetExcerpt  string `json:"target_excerpt"`
	Context        string `json:"context"`
	NearestTest    string `json:"nearest_test"`
	Feedback       string `json:"feedback"`
	Attempt        int    `json:"attempt"`
	DriverTemplate string `json:"driver_template,omitempty"`
}

type llmPocGenerateResponse struct {
	Oracle           string   `json:"oracle"`
	IntentDocumented bool     `json:"intent_documented"`
	IntentCitation   string   `json:"intent_citation"`
	Language         string   `json:"language"`
	Script           string   `json:"script"`
	Trigger          string   `json:"trigger"`
	Imports          []string `json:"imports"`
	Attempt          int      `json:"attempt"`
	// Generator is "primary" or "fallback" (role only, safe for proof
	// reasons). Model is internal metadata and must never be copied
	// into a public reason or comment.
	Generator      string `json:"generator"`
	Model          string `json:"model"`
	FallbackReason string `json:"fallback_reason"`
	Usage          *struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

func (s *pocProverService) llmSession(id string) *llmPocSession {
	s.pocSessionsMu.Lock()
	defer s.pocSessionsMu.Unlock()
	if s.pocSessions == nil {
		s.pocSessions = map[string]*llmPocSession{}
	}
	now := time.Now()
	for key, sess := range s.pocSessions {
		if now.Sub(sess.createdAt) > llmPocSessionTTL {
			delete(s.pocSessions, key)
		}
	}
	if sess, ok := s.pocSessions[id]; ok {
		return sess
	}
	if len(s.pocSessions) >= maxLlmPocSessions {
		// Evict the oldest session; a missing session only loses the
		// identical-script differential and fails closed to advisory.
		oldestKey := ""
		var oldest time.Time
		for key, sess := range s.pocSessions {
			if oldestKey == "" || sess.createdAt.Before(oldest) {
				oldestKey, oldest = key, sess.createdAt
			}
		}
		delete(s.pocSessions, oldestKey)
	}
	sess := &llmPocSession{createdAt: now}
	s.pocSessions[id] = sess
	return sess
}

var (
	llmPocFlagRe = regexp.MustCompile(`--[a-z][a-z0-9-]*`)
	// Quoted .go paths handed to a write/open/join call in the driver.
	llmPocGoDriverWriteRe = regexp.MustCompile(`(?i)(?:write_text|writefile(?:sync)?|open|path|filepath\.join|os\.path\.join)\s*\([^\n)]*['"]([^'"\n]*\.go)['"]`)
	// `go run driver.go` shapes inside subprocess argument lists or shells.
	llmPocGoRunDriverRe = regexp.MustCompile(`(?i)go[\"']?\s*,?\s*[\"']?run[\"']?\s*,?\s*[\"']([^'"\s,]*\.go)['"]|\bgo\s+run\s+([^\s'";]*\.go)`)
	// Shell redirection writing a .go file: `> driver.go`.
	llmPocGoRedirectWriteRe = regexp.MustCompile(`>\s*['"]?([^\s'"]*\.go)`)
	// A .go path assigned to a variable (name = "driver.go"); rejected
	// only when that variable is later used as a write destination.
	llmPocGoAssignPathRe = regexp.MustCompile(`(?m)^\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*=\s*['"]([^'"\n]*\.go)['"]`)
	llmPocIntentPhrases  = []string{"intentional", "by design", "trade-off", "tradeoff", "adr-"}
	llmPocToolchainFlags = map[string]bool{
		"--edition": true, "--crate-type": true, "--out-dir": true, "--test": true,
		"--nocapture": true, "--release": true, "--offline": true, "--locked": true,
		"--manifest-path": true, "--package": true, "--bin": true, "--lib": true,
		"--target": true, "--verbose": true, "--quiet": true, "--color": true,
		"--version": true, "--help": true, "--cfg": true, "--extern": true,
		"--emit": true, "--cap-lints": true, "--allow": true, "--deny": true,
		"--frozen": true, "--workspace": true, "--all-targets": true,
	}
)

// documentedIntentCitation returns a file:line citation when staged
// comments/docs explicitly mark the claimed behavior as a documented
// trade-off for this target/function. Narrow by design: phrase plus a
// mention of the target file or the function at the finding line.
func documentedIntentCitation(finding AuditFinding, files []ReviewContentItem) string {
	base := filepath.Base(finding.File)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	fnName := ""
	if content, ok := auditFileContent(files, finding.File); ok {
		lines := strings.Split(content, "\n")
		for i := min(max(finding.Line, 1), len(lines)) - 1; i >= 0; i-- {
			if name, found := auditFunctionNameAtLine(lines[i]); found {
				fnName = name
				break
			}
		}
	}
	for _, f := range files {
		for i, line := range strings.Split(f.Content, "\n") {
			lower := strings.ToLower(line)
			// Negated intent ("not intentional", "unintentional") is the
			// opposite of a documented trade-off; never exempt on it.
			negated := false
			for _, neg := range []string{
				"unintentional", "not intentional", "not by design",
				"never intentional", "no longer intentional", "isn't intentional",
				"is not a trade-off", "not a tradeoff", "not a trade-off",
			} {
				if strings.Contains(lower, neg) {
					negated = true
					break
				}
			}
			if negated {
				continue
			}
			phrase := false
			for _, p := range llmPocIntentPhrases {
				if strings.Contains(lower, p) {
					phrase = true
					break
				}
			}
			if !phrase {
				continue
			}
			// Scope to the claimed function when known, so a documented
			// module does not exempt every finding inside it.
			mentioned := false
			if fnName != "" {
				mentioned = strings.Contains(line, fnName)
			} else {
				mentioned = strings.Contains(line, base) || (stem != "" && strings.Contains(line, stem))
			}
			if mentioned {
				return fmt.Sprintf("%s:%d", f.Path, i+1)
			}
		}
	}
	return ""
}

// validateLlmPocScript enforces reachable-input and no-stub-the-target
// rules deterministically. It returns (stubAssisted, error).
func validateLlmPocScript(script string, finding AuditFinding, files []ReviewContentItem) (bool, error) {
	base := filepath.Base(finding.File)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if !strings.Contains(script, "POC_RESULT:PROVEN") || !strings.Contains(script, "POC_RESULT:NOT_PROVEN") {
		return false, fmt.Errorf("script must contain both PROVEN and NOT_PROVEN verdict branches")
	}
	if !strings.Contains(script, finding.File) && !strings.Contains(script, base) &&
		(stem == "" || !strings.Contains(script, stem)) {
		return false, fmt.Errorf("script does not reference the target file %s", finding.File)
	}
	staged := finding.Title + "\n" + finding.Evidence
	for _, f := range files {
		staged += "\n" + f.Content
	}
	for _, flag := range llmPocFlagRe.FindAllString(script, -1) {
		if llmPocToolchainFlags[flag] {
			continue
		}
		if !strings.Contains(staged, flag) {
			return false, fmt.Errorf("script invents flag %s that does not exist in the staged files", flag)
		}
	}
	lower := strings.ToLower(script)
	// Never stub/mock the call path under test, including package-qualified
	// targets and imported mock aliases.
	if stem != "" {
		targetMockRe := regexp.MustCompile(`(?i)(mock\.patch|patch|monkeypatch\.setattr|jest\.mock|sys\.modules\[)\s*\(?[^\n)]*` + regexp.QuoteMeta(strings.ToLower(stem)))
		if targetMockRe.MatchString(script) {
			return false, fmt.Errorf("script stubs or mocks the target under test")
		}
	}
	if strings.Contains(lower, "jest.mock(") {
		return false, fmt.Errorf("script stubs or mocks the target under test")
	}
	// Never fabricate a repo-internal sibling module that dependency staging
	// already placed in the bundle: the staged file is real code, so a fake
	// module is rejected instead of silently downgrading the proof.
	for _, f := range files {
		if f.Path == finding.File || !strings.HasSuffix(strings.ToLower(f.Path), ".py") || isTestPath(f.Path) {
			continue
		}
		sibling := strings.TrimSuffix(filepath.Base(f.Path), ".py")
		if sibling == "" || sibling == "__init__" || sibling == stem {
			continue
		}
		if llmPocFabricatesModule(script, sibling) {
			return false, fmt.Errorf("script fabricates staged repo module %s with a fake stub; import the real staged file instead", sibling)
		}
	}
	// Never decide the verdict by reading source as text, including via a
	// variable holding the target path. Drivers observe runtime behavior
	// through imports/subprocess capture instead of file reads.
	for _, pattern := range []string{
		"read_text", "readfilesync", "readfile(", ".read()", "read_bytes",
		"join(open(", "list(open(", "for line in open(",
	} {
		if strings.Contains(lower, pattern) {
			return false, fmt.Errorf("script reads files as text instead of observing runtime behavior; use imports or subprocess capture")
		}
	}
	if openRe := regexp.MustCompile(`(?i)\bopen\s*\(`); openRe.MatchString(script) {
		writeOpenRe := regexp.MustCompile(`(?im)\bopen\s*\(.*['"][wa]['"]\s*\)`)
		if len(openRe.FindAllString(script, -1)) > len(writeOpenRe.FindAllString(script, -1)) {
			return false, fmt.Errorf("script opens files for reading instead of observing runtime behavior; use imports or subprocess capture")
		}
	}
	// Go driver package clash: a non-test .go driver written next to the
	// target collides with the target package (duplicate func main /
	// mixed packages), deterministically when the target is package
	// main. The only clash-free driver shape is a _test.go file in the
	// target package run with go test, so reject every other .go driver
	// write or `go run <driver>.go` and let the repair loop fix it.
	if strings.HasSuffix(strings.ToLower(finding.File), ".go") {
		stagedGo := map[string]bool{base: true}
		for _, f := range files {
			if strings.HasSuffix(strings.ToLower(f.Path), ".go") {
				stagedGo[filepath.Base(f.Path)] = true
			}
		}
		for _, m := range llmPocGoAssignPathRe.FindAllStringSubmatch(script, -1) {
			driverBase := filepath.Base(strings.Trim(m[2], "'\""))
			if strings.HasSuffix(driverBase, "_test.go") || stagedGo[driverBase] {
				continue
			}
			useRe := regexp.MustCompile(`(?i)(?:write_text|writefile(?:sync)?|open|path)\s*\(\s*` + regexp.QuoteMeta(m[1]) + `\b`)
			if !useRe.MatchString(script) {
				continue
			}
			return false, fmt.Errorf("script writes a non-test Go driver %s that clashes with the target package; write veriforge_poc_driver_test.go in the target directory with the target package clause (package main included) and run go test -v -run ^TestVeriforgePocDriver$ on that directory instead", driverBase)
		}
		for _, re := range []*regexp.Regexp{llmPocGoDriverWriteRe, llmPocGoRunDriverRe, llmPocGoRedirectWriteRe} {
			for _, m := range re.FindAllStringSubmatch(script, -1) {
				driverPath := ""
				for _, group := range m[1:] {
					if group != "" {
						driverPath = strings.Trim(group, "'\"")
						break
					}
				}
				driverBase := filepath.Base(driverPath)
				if strings.HasSuffix(driverBase, "_test.go") || driverBase == base {
					continue
				}
				return false, fmt.Errorf("script writes or runs a non-test Go driver %s that clashes with the target package; write veriforge_poc_driver_test.go in the target directory with the target package clause (package main included) and run go test -v -run ^TestVeriforgePocDriver$ on that directory instead", driverBase)
			}
		}
	}
	stubAssisted := strings.Contains(script, "STUB_ASSISTED") ||
		strings.Contains(lower, "sys.modules[") || strings.Contains(lower, "types.moduletype") ||
		strings.Contains(lower, "unittest.mock") || strings.Contains(lower, "from unittest import") ||
		strings.Contains(lower, "mock.patch") || strings.Contains(lower, "magicmock")
	return stubAssisted, nil
}

func llmPocFabricatesModule(script, module string) bool {
	re := regexp.MustCompile(`(?i)(sys\.modules\[|types\.moduletype|mock\.patch|monkeypatch\.setattr|\bpatch\s*\()[^\n)]*\b` + regexp.QuoteMeta(strings.ToLower(module)) + `\b`)
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if re.MatchString(strings.ToLower(trimmed)) {
			return true
		}
	}
	return false
}

func llmPocTargetExcerpt(finding AuditFinding, files []ReviewContentItem) string {
	content, ok := auditFileContent(files, finding.File)
	if !ok {
		return ""
	}
	lines := strings.Split(content, "\n")
	line := finding.Line
	if line < 1 {
		line = 1
	}
	start := line - 121
	if start < 0 {
		start = 0
	}
	end := line + 120
	if end > len(lines) {
		end = len(lines)
	}
	if start > end {
		start = end
	}
	return truncateUTF8Runes(strings.Join(lines[start:end], "\n"), 12000, "\n...[truncated]")
}

func isTestPath(path string) bool {
	lower := strings.ToLower(path)
	base := filepath.Base(lower)
	return strings.Contains(lower, "/test") || strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "_test.go") || strings.HasSuffix(base, "_test.py") ||
		strings.Contains(base, ".test.") || strings.Contains(base, "_spec.")
}

func llmPocNearestTest(finding AuditFinding, files []ReviewContentItem) string {
	base := filepath.Base(finding.File)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	dir := filepath.Dir(finding.File)
	bestScore := -1
	best := ""
	for _, f := range files {
		if f.Path == finding.File || !isTestPath(f.Path) {
			continue
		}
		score := 0
		if stem != "" && strings.Contains(filepath.Base(f.Path), stem) {
			score += 4
		}
		if filepath.Dir(f.Path) == dir {
			score += 2
		}
		if strings.Contains(f.Content, stem) {
			score += 1
		}
		if score > bestScore {
			bestScore, best = score, f.Path+"\n"+f.Content
		}
	}
	if bestScore < 0 {
		return ""
	}
	return truncateUTF8Runes(best, 8000, "\n...[truncated]")
}

func llmPocContext(finding AuditFinding, files []ReviewContentItem) string {
	base := filepath.Base(finding.File)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	type scored struct {
		score int
		item  ReviewContentItem
	}
	var items []scored
	for _, f := range files {
		if f.Path == finding.File {
			continue
		}
		score := 0
		if stem != "" && strings.Contains(f.Content, stem) {
			score += 3
		}
		if isTestPath(f.Path) {
			score += 2
		}
		if filepath.Dir(f.Path) == filepath.Dir(finding.File) {
			score += 1
		}
		if strings.HasSuffix(strings.ToLower(f.Path), ".md") && stem != "" && strings.Contains(f.Content, stem) {
			score += 1
		}
		// Trim: unrelated staged files only inflate the generation
		// prompt (three 8k excerpts of unrelated code dominated the
		// term_search prompt). Keep callers/tests/docs that mention
		// the target, plus same-directory neighbours.
		if score == 0 {
			continue
		}
		items = append(items, scored{score, f})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].score > items[j].score })
	var b strings.Builder
	for _, it := range items {
		if b.Len() >= 12000 {
			break
		}
		b.WriteString("=== " + it.item.Path + " ===\n")
		b.WriteString(truncateUTF8Runes(it.item.Content, 4000, "\n...[truncated]"))
		b.WriteString("\n")
	}
	_ = base
	return truncateUTF8Runes(b.String(), 12000, "\n...[truncated]")
}

func (s *pocProverService) generateLlmPoc(ctx context.Context, finding AuditFinding, files []ReviewContentItem, feedback string, attempt int) (llmPocGenerateResponse, error) {
	reqBody, err := json.Marshal(llmPocGenerateRequest{
		Title:          redactSecretsInText(finding.Title),
		Evidence:       redactSecretsInText(truncateUTF8Runes(finding.Evidence, 4000, "...")),
		File:           finding.File,
		Line:           finding.Line,
		TargetExcerpt:  maskMultilineCredentials(llmPocTargetExcerpt(finding, files)),
		Context:        maskMultilineCredentials(llmPocContext(finding, files)),
		NearestTest:    maskMultilineCredentials(llmPocNearestTest(finding, files)),
		Feedback:       redactSecretsInText(truncateUTF8Runes(feedback, 4000, "...")),
		Attempt:        attempt,
		DriverTemplate: pocDriverTemplateLanguage(finding.File),
	})
	if err != nil {
		return llmPocGenerateResponse{}, err
	}
	genCtx, cancel := context.WithTimeout(ctx, llmPocGenerateLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(genCtx, http.MethodPost, s.llmPocURL, bytes.NewReader(reqBody))
	if err != nil {
		return llmPocGenerateResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := s.llmClient
	if client == nil {
		client = &http.Client{Timeout: llmPocGenerateLimit + 5*time.Second}
	}
	genStarted := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return llmPocGenerateResponse{}, fmt.Errorf("llm poc generation transport: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if err != nil {
		return llmPocGenerateResponse{}, err
	}
	if resp.StatusCode == http.StatusServiceUnavailable && time.Since(genStarted) < 20*time.Second {
		// Provider-side generation failures are intermittent; one retry
		// inside the same attempt budget, then fail closed.
		select {
		case <-genCtx.Done():
		case <-time.After(2 * time.Second):
		}
		req2, reqErr := http.NewRequestWithContext(genCtx, http.MethodPost, s.llmPocURL, bytes.NewReader(reqBody))
		if reqErr != nil {
			return llmPocGenerateResponse{}, fmt.Errorf("llm poc generation retry request: %w", reqErr)
		}
		req2.Header.Set("Content-Type", "application/json")
		resp2, err2 := client.Do(req2)
		if err2 != nil {
			return llmPocGenerateResponse{}, fmt.Errorf("llm poc generation retry transport: %w", err2)
		}
		body, err = io.ReadAll(io.LimitReader(resp2.Body, 1<<20))
		resp2.Body.Close()
		if err != nil {
			return llmPocGenerateResponse{}, fmt.Errorf("llm poc generation retry body: %w", err)
		}
		resp = resp2
	}
	if resp.StatusCode != http.StatusOK {
		return llmPocGenerateResponse{}, fmt.Errorf("llm poc generation returned HTTP %d%s", resp.StatusCode, llmPocErrorClassSuffix(body))
	}
	var out llmPocGenerateResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return llmPocGenerateResponse{}, fmt.Errorf("decode llm poc generation: %w", err)
	}
	if strings.TrimSpace(out.Oracle) == "" ||
		(strings.TrimSpace(out.Script) == "" && strings.TrimSpace(out.Trigger) == "") {
		return llmPocGenerateResponse{}, fmt.Errorf("llm poc generation returned empty script or oracle")
	}
	if out.Language != "node" {
		out.Language = "python"
	}
	return out, nil
}

var llmPocParseClassRe = regexp.MustCompile(`parse_class=([a-z_]+)|parse_([a-z_]+)`)

// llmPocErrorClassSuffix extracts a whitelisted error/parse class from
// the AI service error body so the proof reason can name the failure
// class (invalid_poc_output:parse_invalid_json) instead of a bare
// HTTP status. The body itself is never copied into the reason.
func llmPocErrorClassSuffix(body []byte) string {
	var payload struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	code := payload.Error
	if code != "invalid_poc_output" && code != "poc_model_error" && code != "poc_model_unavailable" {
		code = ""
	}
	class := ""
	if m := llmPocParseClassRe.FindStringSubmatch(payload.Message); m != nil {
		class = firstNonEmpty(m[1], m[2])
	}
	switch {
	case code != "" && class != "":
		return " (" + code + ":parse_" + class + ")"
	case code != "":
		return " (" + code + ")"
	case class != "":
		return " (parse_" + class + ")"
	default:
		return ""
	}
}

// llmPocParseClassOf returns the parse class named in a generation
// error, or "" when the error is not a parse-invalid generation.
func llmPocParseClassOf(err error) string {
	if err == nil {
		return ""
	}
	m := llmPocParseClassRe.FindStringSubmatch(err.Error())
	if m == nil {
		return ""
	}
	return "parse_" + firstNonEmpty(m[1], m[2])
}

// llmPocWrapperHarness is the deterministic canary wrapper. The LLM script
// never sees the canary; it only prints POC_RESULT, and the wrapper maps
// that to the verified per-run verdict line.
func llmPocWrapperHarness(canary, driverLanguage string, stubAssisted bool) string {
	half := len(canary) / 2
	cfgJSON, _ := json.Marshal(map[string]any{
		"c_a": canary[:half], "c_b": canary[half:],
		"driver": driverLanguage, "stub": stubAssisted,
	})
	return fmt.Sprintf(`import json, pathlib, subprocess, sys
cfg = json.loads(%q)
expected = cfg["c_a"] + cfg["c_b"]
script = pathlib.Path("__veriforge_llm_poc__.py" if cfg["driver"] == "python" else "__veriforge_llm_poc__.mjs")
cmd = [sys.executable, str(script)] if cfg["driver"] == "python" else ["node", str(script)]
try:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
    out, err = proc.stdout or "", proc.stderr or ""
except subprocess.TimeoutExpired as exc:
    out = (exc.stdout or b"").decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
    err = "driver timeout"
    print(out[-4000:])
    print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_driver_timeout")
    sys.exit(20)
print(out[-8000:])
if err:
    print(err[-4000:], file=sys.stderr)
if proc.returncode != 0:
    import re as _re
    _crash = out[-2000:] + " " + err[-2000:]
    _missing = _re.search(r"No module named ['\"]([A-Za-z_][A-Za-z0-9_.]*)['\"]", _crash)
    _go_missing = _re.search(r"no required module provides package ([A-Za-z0-9_.~/-]+)", _crash)
    _rust_missing = _re.search(r"unresolved import .?([A-Za-z0-9_:]+)", _crash)
    if _missing:
        print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_import_failed:missing_module:" + _missing.group(1))
        sys.exit(20)
    if _go_missing:
        print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_import_failed:missing_module:" + _go_missing.group(1))
        sys.exit(20)
    if _rust_missing:
        print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_import_failed:missing_module:" + _rust_missing.group(1))
        sys.exit(20)
    if "attempted relative import" in _crash:
        print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_import_failed:relative_import_without_package")
        sys.exit(20)
    if _re.search(r"found packages [A-Za-z0-9_]+( \([^)]+\))? and [A-Za-z0-9_]+|package [A-Za-z0-9_-]+ is not a main package|package main is not|expected ['\"]?package['\"]?|is not in package main|main package must", _crash):
        _crash_class = "missing_package_main"
    elif _re.search(r"\b(ModuleNotFoundError|ImportError)\b|error\[E0432\]|error\[E0433\]", _crash):
        _crash_class = "import_error"
    elif _re.search(r"\b(SyntaxError|IndentationError|TabError)\b|error\[E0425\]|error: expected|syntax error: unexpected|expected operand|expected declaration|expected statement", _crash):
        _crash_class = "syntax_error"
    elif _re.search(r"\bAssertionError\b|assertion failed|panicked at .*assert", _crash):
        _crash_class = "assertion_failure"
    else:
        _crash_class = "driver_harness_error"
    print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_driver_crash:" + _crash_class)
    sys.exit(20)
verdict = None
detail = ""
for line in out.splitlines():
    line = line.strip()
    if line.startswith("POC_RESULT:"):
        parts = line.split(":", 2)
        if len(parts) == 3:
            verdict, detail = parts[1], parts[2][:180]
if cfg["stub"] or "STUB_ASSISTED" in out:
    print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:stub_assisted_requires_unstubbed_confirm")
    sys.exit(20)
# A staged import/compile failure (SyntaxError in the staged target,
# import_failed, missing staged module) means the real code never ran:
# it is inconclusive and repair-eligible, never NOT_PROVEN evidence
# against the finding, whatever verdict line the script printed.
combined = (detail + " " + out[-2000:] + " " + err[-2000:]).lower()
import_failure = any(marker in combined for marker in (
    "import_failed", "import_failure", "module_import_error",
    "syntaxerror", "syntax_error", "indentationerror",
    "no module named", "modulenotfounderror", "attempted relative import",
))
if import_failure and verdict != "PROVEN":
    print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_import_failed:" + detail.replace(" ", "_")[:120])
    sys.exit(20)
if verdict == "PROVEN":
    print("VERIFORGE_POC_VERDICT:PROVEN:" + expected)
    sys.exit(0)
if verdict == "NOT_PROVEN":
    print("VERIFORGE_POC_VERDICT:UNPROVEN:llm_poc_not_proven:" + detail.replace(" ", "_"))
    sys.exit(10)
if verdict == "INCONCLUSIVE":
    print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_inconclusive:" + detail.replace(" ", "_"))
    sys.exit(20)
print("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_no_verdict")
sys.exit(20)
`, string(cfgJSON))
}

// llmSessionHasScript reports whether this proof session already pinned an
// LLM script on the head run. Base/confirm must then run that identical
// script even when the template probe is decisive on those files, so the
// differential never mixes proof modes.
func (s *pocProverService) llmSessionHasScript(ctx context.Context) bool {
	id := pocSessionID(ctx)
	if id == "" {
		return false
	}
	s.pocSessionsMu.Lock()
	sess, ok := s.pocSessions[id]
	s.pocSessionsMu.Unlock()
	if !ok {
		return false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.script != ""
}

var (
	llmPocDriverCrashClassRe = regexp.MustCompile(`llm_poc_driver_crash:([a-z_]+)`)
	llmPocImportFailureRe    = regexp.MustCompile(`llm_poc_import_failed:([^\r\n]+)`)
)

func llmPocImportFailureDetail(stdout string) string {
	m := llmPocImportFailureRe.FindAllStringSubmatch(stdout, -1)
	if len(m) == 0 {
		return ""
	}
	return strings.TrimSpace(redactSecretsInText(truncateUTF8Runes(m[len(m)-1][1], 120, "...")))
}

// llmPocDriverCrashClass splits the wrapper's classified driver crash into a
// repair class (driver_crash:<class>) and the bare class name.
func llmPocDriverCrashClass(stdout string) (string, string) {
	m := llmPocDriverCrashClassRe.FindAllStringSubmatch(stdout, -1)
	if len(m) == 0 {
		return "driver_crash", ""
	}
	class := m[len(m)-1][1]
	return "driver_crash:" + class, class
}

// llmPocRepairFeedback turns a classified failure into bounded repair
// instructions: the script may change, the oracle and intent may not.
func llmPocRepairFeedback(repairClass, crashDetail, oracle, stdout, stderr string) string {
	base := repairClass
	sub := ""
	if strings.HasPrefix(repairClass, "driver_crash:") {
		base = "driver_crash"
		sub = strings.TrimPrefix(repairClass, "driver_crash:")
	}
	head := "Script failed to execute the staged code (" + repairClass
	if crashDetail != "" && crashDetail != sub {
		head += ": " + crashDetail
	}
	head += "). "
	guide := ""
	switch {
	case sub == "missing_package_main":
		guide = "Go driver compile failure: the generated Go driver/test file must declare package main (or the exact package of the staged target) and compile with go test; fix the package clause and imports."
	case sub == "syntax_error":
		guide = "Syntax error in the driver script or a generated source file: fix the file and line named in the compiler or traceback output."
	case sub == "import_error" || base == "import_failed":
		guide = "Import failure: import only staged files or modules installed in the sandbox; if the staged target genuinely cannot be imported, print POC_RESULT:INCONCLUSIVE:import_failed:<why>, never NOT_PROVEN."
	case sub == "assertion_failure":
		guide = "The driver raised AssertionError before printing a POC_RESULT verdict: fix the setup so assertions run after the staged code produces its result and the script prints POC_RESULT:PROVEN/NOT_PROVEN/INCONCLUSIVE."
	case sub == "driver_harness_error":
		guide = "The driver script crashed (see traceback tails): fix the crash so the script reaches a POC_RESULT verdict."
	case base == "driver_timeout":
		guide = "The driver exceeded the sandbox timeout: reduce input size or work so it finishes in time."
	case base == "no_verdict":
		guide = "The script exited without printing POC_RESULT: call the staged code and print POC_RESULT:PROVEN:<detail> only when the oracle holds, otherwise POC_RESULT:NOT_PROVEN:<detail> or POC_RESULT:INCONCLUSIVE:<detail>."
	default:
		guide = "Fix the driver script so it runs the staged code and prints a POC_RESULT verdict."
	}
	return head + guide + " Change the script; keep the oracle verbatim: " + oracle +
		" and keep intent_documented=false. Never print NOT_PROVEN when the staged code failed to import or compile. Stdout tail:\n" +
		truncateUTF8Runes(redactSecretsInText(stdout), 1200, "...") + "\nStderr tail:\n" +
		truncateUTF8Runes(redactSecretsInText(stderr), 1200, "...")
}

func (s *pocProverService) runLlmPocOnce(ctx context.Context, finding AuditFinding, bundleFiles []ReviewContentItem, templateOutcome pocRunOutcome) (pocRunOutcome, bool) {
	if !llmPocEnabledFromEnv() || s.llmPocURL == "" {
		return templateOutcome, false
	}
	sessionID := pocSessionID(ctx)
	if sessionID == "" {
		id, err := generatePocID()
		if err != nil {
			return templateOutcome, false
		}
		sessionID = id
	}
	sess := s.llmSession(sessionID)
	// One session = one finding differential; serialize head/base/confirm
	// so session state is never read or mutated concurrently.
	sess.mu.Lock()
	defer sess.mu.Unlock()
	isHeadRun := !sess.headDone

	if citation := documentedIntentCitation(finding, bundleFiles); citation != "" && isHeadRun {
		sess.headDone = true
		out := templateOutcome
		out.summary.Verdict = PocVerdictUnproven
		out.summary.VerdictReason = "documented_intent: staged docs/comments mark this behavior as an intentional trade-off (" + citation + ")"
		out.summary.ExecutionMode = "llm_poc_intent_check"
		out.probeCompleted = false
		return out, true
	}

	feedback := ""
	for {
		if sess.script == "" {
			if sess.attempts >= maxLlmPocAttempts {
				sess.headDone = true
				out := templateOutcome
				out.summary.VerdictReason = templateOutcome.summary.VerdictReason +
					fmt.Sprintf("; llm_poc exhausted %d attempts (oracle_sha256=%s tokens=%d generator=%s%s)", sess.attempts, sess.oracleHash, sess.totalTokens, firstNonEmpty(sess.generator, "primary"), sess.repairClassSuffix())
				return out, true
			}
			sess.attempts++
			gen, err := s.generateLlmPoc(ctx, finding, bundleFiles, feedback, sess.attempts)
			if err != nil {
				// Parse-invalid generation output is repair-eligible:
				// spend another bounded attempt with the parse class as
				// feedback instead of failing closed on attempt one.
				if class := llmPocParseClassOf(err); class != "" && isHeadRun && sess.attempts < maxLlmPocAttempts {
					sess.recordRepairClass(class)
					feedback = "Previous generation output was invalid (" + class + "). Return ONLY the JSON object with " + llmPocResponseFieldHint(finding.File) + "; no fences, no prose."
					continue
				}
				if class := llmPocParseClassOf(err); class != "" {
					sess.recordRepairClass(class)
				}
				// Other generation failures fail closed to the template outcome.
				sess.headDone = true
				out := templateOutcome
				out.summary.VerdictReason = templateOutcome.summary.VerdictReason +
					"; llm_poc generation unavailable (" + redactSecretsInText(truncateUTF8Runes(err.Error(), 160, "...")) + ")" + sess.repairClassSuffix()
				return out, true
			}
			if gen.Usage != nil {
				sess.totalTokens += gen.Usage.TotalTokens
			}
			sess.generator = gen.Generator
			if sess.generator != "fallback" {
				sess.generator = "primary"
			}
			if sess.oracle != "" && gen.Oracle != sess.oracle {
				sess.recordRepairClass("oracle_changed")
				feedback = "Oracle changed across repair attempts; keep the locked oracle exactly: " + sess.oracle
				continue
			}
			sess.oracle = gen.Oracle
			sess.oracleHash = sha256Hex(gen.Oracle)[:16]
			if !gen.IntentDocumented {
				sess.intentLocked = true
			}
			if sess.intentLocked && gen.IntentDocumented {
				// Intent is locked to the first generation: a repair must not
				// switch the verdict to documented_intent.
				sess.recordRepairClass("intent_changed")
				feedback = feedback + "\nintent_documented changed across repair attempts; keep intent_documented=false, keep the locked oracle exactly: " + sess.oracle + " and repair the script only."
				continue
			}
			if sess.lastScript != "" && gen.Script == sess.lastScript {
				sess.recordRepairClass("identical_repair")
				feedback = feedback + "\nThe repaired script is byte-identical to the failed one. Return a changed script that fixes the reported failure class; keep the locked oracle exactly: " + sess.oracle + " and intent_documented=false."
				continue
			}
			if gen.IntentDocumented {
				sess.headDone = true
				out := templateOutcome
				out.summary.Verdict = PocVerdictUnproven
				out.summary.VerdictReason = "documented_intent: generator cited staged trade-off (" +
					firstNonEmpty(gen.IntentCitation, "no citation") + "); oracle_sha256=" + sess.oracleHash
				out.summary.ExecutionMode = "llm_poc_intent_check"
				out.probeCompleted = true
				return out, true
			}
			script := gen.Script
			if lang := pocDriverTemplateLanguage(finding.File); lang != "" {
				assembled, terr := buildFixedPocDriverScript(lang, finding, bundleFiles, gen.Trigger, gen.Imports)
				if terr != nil {
					sess.recordRepairClass("validation")
					feedback = "Fixed driver template rejected the trigger: " + terr.Error()
					continue
				}
				script = assembled
			} else if strings.TrimSpace(script) == "" {
				sess.recordRepairClass("validation")
				feedback = "Response must include a non-empty script."
				continue
			}
			stubAssisted, verr := validateLlmPocScript(script, finding, bundleFiles)
			if verr != nil {
				sess.recordRepairClass("validation")
				feedback = "Validation rejected the script: " + verr.Error()
				continue
			}
			sess.script = script
			sess.language = gen.Language
			sess.stubAssisted = stubAssisted
		}

		canary, err := generatePocCanary()
		if err != nil {
			return templateOutcome, false
		}
		scriptPath := llmPocScriptPath + ".py"
		if sess.language == "node" {
			scriptPath = llmPocScriptPath + ".mjs"
		}
		wrapper := llmPocWrapperHarness(canary, sess.language, sess.stubAssisted)
		sandboxFiles, stageErr := stageSandboxFiles(pocPythonEntrypoint, wrapper, finding, bundleFiles,
			[]codingFileInput{{Path: scriptPath, Content: sess.script}})
		if stageErr != nil {
			sess.headDone = true
			return templateOutcome, false
		}
		sbxResp, _, sbxErr := s.executeInE2BSandbox(ctx, "python", pocPythonEntrypoint, sandboxFiles)
		if sbxErr != nil {
			sess.headDone = true
			out := templateOutcome
			out.summary.VerdictReason = templateOutcome.summary.VerdictReason + "; llm_poc sandbox unavailable"
			return out, true
		}
		verdict, reason, markerMatched := evaluatePocSandboxOutcome(sbxResp, canary)
		probeCompleted := pocVerdictLineRe.MatchString(sbxResp.Stdout)
		redactedStdout := truncateUTF8Runes(redactSecretsInText(sbxResp.Stdout), maxPocOutputChars, "\n...[truncated]")
		redactedStderr := truncateUTF8Runes(redactSecretsInText(sbxResp.Stderr), maxPocOutputChars, "\n...[truncated]")
		exitVal := -1
		if sbxResp.ExitCode != nil {
			exitVal = *sbxResp.ExitCode
		}
		evHash := sha256Hex(fmt.Sprintf("veriforge:llm-poc-evidence:v1:%s\x00%d\x00%s\x00%s", verdict, exitVal, redactedStdout, redactedStderr))
		reason = reason + fmt.Sprintf("; llm_poc oracle_sha256=%s attempts=%d tokens=%d generator=%s", sess.oracleHash, sess.attempts, sess.totalTokens, firstNonEmpty(sess.generator, "primary"))
		out := pocRunOutcome{probeCompleted: probeCompleted, summary: pocPatchRunSummary{
			Verdict:       verdict,
			VerdictReason: reason,
			MarkerMatched: markerMatched,
			EvidenceHash:  evHash,
			Language:      sess.language,
			ExecutionMode: "llm_poc_differential",
			ExitCode:      sbxResp.ExitCode,
			TimedOut:      sbxResp.TimedOut,
			DurationMs:    sbxResp.DurationMs,
		}}

		// Repair only on the head run and only for script-shaped failures
		// (no verdict / driver crash / staged import failure), never to
		// chase a NOT_PROVEN. A staged SyntaxError/import_failed is
		// inconclusive: the real code never ran, so the script gets a
		// bounded repair attempt with the failure as feedback.
		repairClass := ""
		crashDetail := ""
		if verdict == PocVerdictInconclusive {
			switch {
			case strings.Contains(sbxResp.Stdout, "llm_poc_import_failed"):
				repairClass = "import_failed"
				crashDetail = llmPocImportFailureDetail(sbxResp.Stdout)
			case strings.Contains(sbxResp.Stdout, "llm_poc_no_verdict"):
				repairClass = "no_verdict"
			case strings.Contains(sbxResp.Stdout, "llm_poc_driver_timeout"):
				repairClass = "driver_timeout"
			case strings.Contains(sbxResp.Stdout, "llm_poc_driver_crash"):
				repairClass, crashDetail = llmPocDriverCrashClass(sbxResp.Stdout)
			}
		}
		if isHeadRun && repairClass != "" && sess.attempts < maxLlmPocAttempts {
			sess.recordRepairClass(repairClass)
			sess.lastScript = sess.script
			if pocDriverTemplateLanguage(finding.File) != "" {
				feedback = "The fixed driver trigger failed to execute the staged code (" + repairClass + "). " +
					"Fix only the trigger (statements only, no package/import/func declarations); report the verdict through the supplied helper, never a raw POC_RESULT line, and keep the same oracle. Stdout tail:\n" +
					truncateUTF8Runes(sbxResp.Stdout, 1500, "...") + "\nStderr tail:\n" +
					truncateUTF8Runes(sbxResp.Stderr, 1500, "...")
			} else {
				feedback = llmPocRepairFeedback(repairClass, crashDetail, sess.oracle, sbxResp.Stdout, sbxResp.Stderr) + "\n" + "Script failed to execute the staged code (" + repairClass + "). " +
					"If the staged target cannot be imported or compiled, print POC_RESULT:INCONCLUSIVE:import_failed:<why>, never NOT_PROVEN. " +
					"Fix the import/setup path and keep the same oracle. Stdout tail:\n" +
					truncateUTF8Runes(sbxResp.Stdout, 1500, "...") + "\nStderr tail:\n" +
					truncateUTF8Runes(sbxResp.Stderr, 1500, "...")
			}
			sess.script = ""
			continue
		}
		if repairClass != "" {
			sess.recordRepairClass(repairClass)
		}
		out.summary.VerdictReason += sess.repairClassSuffix()
		sess.headDone = true
		return out, true
	}
}

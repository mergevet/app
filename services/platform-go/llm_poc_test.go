package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func llmPocTestFinding() AuditFinding {
	return AuditFinding{
		File: "pkg/term_search.py", Line: 3,
		Title: "Empty index no longer rejected", Evidence: "resolve() accepts empty",
	}
}

func llmPocTestFiles() []ReviewContentItem {
	return []ReviewContentItem{
		{Path: "pkg/term_search.py", Content: "def resolve(index):\n    return index[0]\n"},
		{Path: "pkg/test_term_search.py", Content: "from term_search import resolve\n\ndef test_resolve():\n    assert resolve([1]) == 1\n"},
		{Path: "pkg/caller.py", Content: "from term_search import resolve\n\ndef main():\n    return resolve([])\n"},
	}
}

func TestValidateLlmPocScriptRejectsInventedFlagAndTargetStub(t *testing.T) {
	finding := llmPocTestFinding()
	files := llmPocTestFiles()
	good := "import term_search\nprint('POC_RESULT:PROVEN:boom')\nprint('POC_RESULT:NOT_PROVEN:ok')\n"
	if _, err := validateLlmPocScript(good, finding, files); err != nil {
		t.Fatalf("good script rejected: %v", err)
	}
	invented := good + "# run with --force-empty-index\n"
	if _, err := validateLlmPocScript(invented, finding, files); err == nil ||
		!strings.Contains(err.Error(), "invents flag") {
		t.Fatalf("invented flag must be rejected, got %v", err)
	}
	stubbed := "import sys, types\nsys.modules['term_search'] = types.ModuleType('term_search')\n" + good
	if _, err := validateLlmPocScript(stubbed, finding, files); err == nil ||
		!strings.Contains(err.Error(), "stubs or mocks the target") {
		t.Fatalf("target stub must be rejected, got %v", err)
	}
	sourceRead := "data = open('pkg/term_search.py').read()\n" + good
	if _, err := validateLlmPocScript(sourceRead, finding, files); err == nil {
		t.Fatal("source-text verdict must be rejected")
	}
}

func TestValidateLlmPocScriptMarksStubAssisted(t *testing.T) {
	finding := llmPocTestFinding()
	script := "import sys, types\nsys.modules['requests'] = types.ModuleType('requests')\n" +
		"import term_search\nprint('STUB_ASSISTED')\n" +
		"print('POC_RESULT:PROVEN:boom')\nprint('POC_RESULT:NOT_PROVEN:ok')\n"
	stubAssisted, err := validateLlmPocScript(script, finding, llmPocTestFiles())
	if err != nil {
		t.Fatalf("non-target stub should validate as stub-assisted: %v", err)
	}
	if !stubAssisted {
		t.Fatal("expected stubAssisted=true so proof cannot alone make strict")
	}
}

func TestDocumentedIntentCitation(t *testing.T) {
	finding := llmPocTestFinding()
	files := append(llmPocTestFiles(), ReviewContentItem{
		Path:    "docs/adr-0007.md",
		Content: "# ADR-0007\nEmpty index in term_search resolve is intentional by design.\n",
	})
	if got := documentedIntentCitation(finding, files); got != "docs/adr-0007.md:2" {
		t.Fatalf("citation = %q, want docs/adr-0007.md:2", got)
	}
	if got := documentedIntentCitation(finding, llmPocTestFiles()); got != "" {
		t.Fatalf("no intent docs must give empty citation, got %q", got)
	}
}

func TestLlmPocWrapperNeverEmbedsFullCanaryInScript(t *testing.T) {
	canary := "VF_POC_CANARY_0123456789abcdef"
	wrapper := llmPocWrapperHarness(canary, "python", false)
	if strings.Contains(wrapper, canary) {
		t.Fatal("wrapper must split the canary")
	}
	if !strings.Contains(wrapper, "POC_RESULT:") || !strings.Contains(wrapper, "stub_assisted") {
		t.Fatal("wrapper must map POC_RESULT and enforce stub-assisted downgrade")
	}
}

func TestLlmPocNearestTestAndContext(t *testing.T) {
	finding := llmPocTestFinding()
	files := llmPocTestFiles()
	if got := llmPocNearestTest(finding, files); !strings.Contains(got, "test_term_search.py") {
		t.Fatalf("nearest test = %q", got)
	}
	if got := llmPocContext(finding, files); !strings.Contains(got, "caller.py") {
		t.Fatalf("context missing caller: %q", got)
	}
}

func TestPythonHarnessStagesImportClosureAndNamesMissingModule(t *testing.T) {
	script := generatePythonPocHarness(llmPocTestFinding(), "VF_POC_CANARY_0123456789abcdef")
	if !strings.Contains(script, "sys.path.insert") {
		t.Fatal("python harness must stage repo root and target dir on sys.path")
	}
	if !strings.Contains(script, "module_import_error:{exc.name") {
		t.Fatal("python harness must name the missing module")
	}
	if !strings.Contains(script, "    if _pkg_mod:\n        try:\n            mod = importlib.import_module(_pkg_mod)") {
		t.Fatal("module import must be separated from path resolution so a target ValueError is not retried bare")
	}
}

func TestDocumentedIntentNegationDoesNotExempt(t *testing.T) {
	finding := llmPocTestFinding()
	files := append(llmPocTestFiles(), ReviewContentItem{
		Path:    "docs/notes.md",
		Content: "term_search accepting an empty index is not intentional and unintentional.\n",
	})
	if got := documentedIntentCitation(finding, files); got != "" {
		t.Fatalf("negated intent must not exempt, got citation %q", got)
	}
}

func TestValidateLlmPocScriptRejectsVariableSourceRead(t *testing.T) {
	finding := llmPocTestFinding()
	script := "p = 'pkg/term_search.py'\ndata = open(p).read()\n" +
		"print('POC_RESULT:PROVEN:x')\nprint('POC_RESULT:NOT_PROVEN:y')\n"
	if _, err := validateLlmPocScript(script, finding, llmPocTestFiles()); err == nil {
		t.Fatal("variable-indirection source read must be rejected")
	}
}

func TestValidateLlmPocScriptAllowsWriteModeTempFiles(t *testing.T) {
	finding := llmPocTestFinding()
	script := "import os, term_search\nopen(os.path.join('/tmp', 'x.txt'), 'w').write('hi')\n" +
		"print('POC_RESULT:PROVEN:x')\nprint('POC_RESULT:NOT_PROVEN:y')\n"
	if _, err := validateLlmPocScript(script, finding, llmPocTestFiles()); err != nil {
		t.Fatalf("write-mode temp file must validate: %v", err)
	}
}

func TestValidateLlmPocScriptRejectsGoDriverPackageClash(t *testing.T) {
	finding := AuditFinding{
		File: "cmd/app/main.go", Line: 5,
		Title: "Add returns a+b+1", Evidence: "return a + b + 1",
	}
	files := []ReviewContentItem{
		{Path: "cmd/app/main.go", Content: "package main\n\nfunc Add(a, b int) int { return a + b + 1 }\nfunc main() {}\n"},
		{Path: "go.mod", Content: "module example.com/app\n\ngo 1.23\n"},
	}
	verdicts := "# target cmd/app/main.go\nprint('POC_RESULT:PROVEN:boom')\nprint('POC_RESULT:NOT_PROVEN:ok')\n"
	clashing := []string{
		// Non-test driver written into the target (package main) directory.
		"open('cmd/app/driver.go', 'w').write('package main\\nfunc main() {}')\n" + verdicts,
		"import pathlib\npathlib.Path('cmd/app/poc_driver.go').write_text('package poc')\n" + verdicts,
		"import subprocess\nsubprocess.run(['go', 'run', 'cmd/app/driver.go'])\n" + verdicts,
		"import subprocess\nsubprocess.run('cat > cmd/app/driver.go', shell=True)\n" + verdicts,
		"name = 'cmd/app/driver.go'\nopen(name, 'w').write('package main')\n" + verdicts,
	}
	for _, script := range clashing {
		if _, err := validateLlmPocScript(script, finding, files); err == nil ||
			!strings.Contains(err.Error(), "clashes with the target package") {
			t.Fatalf("clashing Go driver must be rejected, script=%q err=%v", script, err)
		}
	}
	// A .go input filename inside the generated test is not a driver
	// destination and must not be rejected.
	inputName := "name = 'input.go'\nprint(name)\n" + verdicts
	if _, err := validateLlmPocScript(inputName, finding, files); err != nil {
		t.Fatalf(".go input filename must validate: %v", err)
	}
	allowed := "open('cmd/app/veriforge_poc_driver_test.go', 'w').write('package main')\n" +
		"import subprocess\nsubprocess.run(['go', 'test', '-v', '-run', '^TestVeriforgePocDriver$', './cmd/app'])\n" + verdicts
	if _, err := validateLlmPocScript(allowed, finding, files); err != nil {
		t.Fatalf("_test.go driver in target package must validate: %v", err)
	}
}

func TestGenerateLlmPocRecordsFallbackGenerator(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"oracle":"harm","language":"python","script":"print(1)","attempt":1,"generator":"fallback","model":"internal-name","fallback_reason":"primary_http_503","usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`))
	}))
	defer server.Close()
	svc := &pocProverService{llmPocURL: server.URL}
	gen, err := svc.generateLlmPoc(context.Background(), llmPocTestFinding(), llmPocTestFiles(), "", 1)
	if err != nil {
		t.Fatalf("generateLlmPoc: %v", err)
	}
	if gen.Generator != "fallback" || gen.FallbackReason != "primary_http_503" {
		t.Fatalf("generator metadata lost: %+v", gen)
	}
	if gen.Usage == nil || gen.Usage.TotalTokens != 15 {
		t.Fatalf("usage lost: %+v", gen.Usage)
	}
}

func TestLlmPocWrapperImportFailureIsInconclusiveNeverNotProven(t *testing.T) {
	wrapper := llmPocWrapperHarness("VF_POC_CANARY_0123456789abcdef", "python", false)
	for _, marker := range []string{"llm_poc_import_failed", "import_failed", "syntaxerror"} {
		if !strings.Contains(wrapper, marker) {
			t.Fatalf("wrapper missing import-failure handling %q", marker)
		}
	}
}

func TestLlmPocContextTrimsUnrelatedFiles(t *testing.T) {
	finding := llmPocTestFinding()
	files := append(llmPocTestFiles(),
		ReviewContentItem{Path: "other/unrelated.py", Content: strings.Repeat("x = 1\n", 2000)},
		ReviewContentItem{Path: "docs/notes.md", Content: "unrelated notes\n"},
	)
	ctx := llmPocContext(finding, files)
	if strings.Contains(ctx, "unrelated.py") || strings.Contains(ctx, "unrelated notes") {
		t.Fatalf("context kept unrelated files: %q", ctx)
	}
	if !strings.Contains(ctx, "caller.py") {
		t.Fatalf("context dropped the caller: %q", ctx)
	}
	if len(ctx) > 12000 {
		t.Fatalf("context exceeds trimmed cap: %d chars", len(ctx))
	}
}

func TestLlmPocErrorClassSuffixNamesParseClass(t *testing.T) {
	body := []byte(`{"error":"invalid_poc_output","message":"model PoC output was not valid JSON (parse_class=invalid_json)"}`)
	if got := llmPocErrorClassSuffix(body); got != " (invalid_poc_output:parse_invalid_json)" {
		t.Fatalf("suffix = %q", got)
	}
	if got := llmPocParseClassOf(errString("llm poc generation returned HTTP 503 (invalid_poc_output:parse_invalid_json)")); got != "parse_invalid_json" {
		t.Fatalf("parse class = %q", got)
	}
	if got := llmPocErrorClassSuffix([]byte(`{"error":"whatever","message":"secret body"}`)); got != "" {
		t.Fatalf("unknown error must not echo body, got %q", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestValidateLlmPocScriptAcceptsRealStagedPackageImportWithoutStub(t *testing.T) {
	finding := llmPocTestFinding()
	files := append(llmPocTestFiles(),
		ReviewContentItem{Path: "pkg/ontology_fetch.py", Content: "def fetch_terms():\n    return ['term']\n"},
	)
	script := strings.Join([]string{
		"import importlib, os, sys",
		"# target file: pkg/term_search.py",
		"sys.path.insert(0, os.path.dirname(os.getcwd()))",
		"mod = importlib.import_module(os.path.basename(os.getcwd()) + '.pkg.term_search')",
		"result = mod.resolve([])",
		"if result is None:",
		"    print('POC_RESULT:PROVEN:empty index accepted')",
		"else:",
		"    print('POC_RESULT:NOT_PROVEN:rejected')",
	}, "\n")
	stubAssisted, err := validateLlmPocScript(script, finding, files)
	if err != nil {
		t.Fatalf("real staged sibling package import must validate, got %v", err)
	}
	if stubAssisted {
		t.Fatal("importing real staged sibling modules is not stub-assisted")
	}
}

func TestLlmPocWrapperNamesMissingModuleOnDriverCrash(t *testing.T) {
	wrapper := llmPocWrapperHarness("VF_POC_CANARY_0123456789abcdef", "python", false)
	for _, marker := range []string{"missing_module:", "No module named", "llm_poc_import_failed", "attempted relative import"} {
		if !strings.Contains(wrapper, marker) {
			t.Fatalf("wrapper must name missing modules on import crash, missing %q", marker)
		}
	}
}

func TestPythonHarnessLoadsTargetAsRepoPackage(t *testing.T) {
	script := generatePythonPocHarness(llmPocTestFinding(), "VF_POC_CANARY_0123456789abcdef")
	for _, marker := range []string{"importlib.import_module(_pkg_mod)", "cwd.parent", "relative_import_without_package", "module_import_error:{exc.name"} {
		if !strings.Contains(script, marker) {
			t.Fatalf("python harness must load package-relative targets and name the failing module, missing %q", marker)
		}
	}
}

func TestValidateLlmPocScriptRejectsStubbingStagedRepoSibling(t *testing.T) {
	finding := llmPocTestFinding()
	files := append(llmPocTestFiles(),
		ReviewContentItem{Path: "pkg/ontology_fetch.py", Content: "def fetch_terms():\n    return []\n"},
	)
	good := "import term_search\nprint('POC_RESULT:PROVEN:boom')\nprint('POC_RESULT:NOT_PROVEN:ok')\n"
	stubbed := "import sys, types\nsys.modules['ontology_fetch'] = types.ModuleType('ontology_fetch')\n" + good
	if _, err := validateLlmPocScript(stubbed, finding, files); err == nil ||
		!strings.Contains(err.Error(), "fabricates staged repo module ontology_fetch") {
		t.Fatalf("stubbing a staged real repo sibling must be rejected, got %v", err)
	}
	// Without the staged sibling the same stub is only stub-assisted, so the
	// proof is downgraded rather than accepted as strict.
	stubAssisted, err := validateLlmPocScript(stubbed, finding, llmPocTestFiles())
	if err != nil {
		t.Fatalf("unstaged sibling stub should validate as stub-assisted: %v", err)
	}
	if !stubAssisted {
		t.Fatal("unstaged sibling stub must mark the proof stub-assisted")
	}
}

func TestLlmPocFabricatesModuleMatchesWholeModuleName(t *testing.T) {
	script := "import sys, types\nsys.modules['fastapi_helper'] = types.ModuleType('fastapi_helper')\n"
	if llmPocFabricatesModule(script, "api") {
		t.Fatal("module api must not match a stub for fastapi_helper")
	}
	if !llmPocFabricatesModule(script, "fastapi_helper") {
		t.Fatal("exact module name stub must be detected")
	}
}

func TestLlmPocWrapperClassifiesDriverCrashes(t *testing.T) {
	wrapper := llmPocWrapperHarness("0123456789abcdef", "python", false)
	for _, marker := range []string{
		"llm_poc_driver_crash:",
		"missing_package_main",
		"assertion_failure",
		"syntax_error",
		"driver_harness_error",
		"import_error",
		"no required module provides package",
		"unresolved import",
	} {
		if !strings.Contains(wrapper, marker) {
			t.Fatalf("wrapper missing crash classification marker %q", marker)
		}
	}
}

func TestLlmPocDriverCrashClassAndRepairFeedback(t *testing.T) {
	class, detail := llmPocDriverCrashClass("noise\nVERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_driver_crash:syntax_error\n")
	if class != "driver_crash:syntax_error" || detail != "syntax_error" {
		t.Fatalf("class=%q detail=%q, want driver_crash:syntax_error", class, detail)
	}
	fb := llmPocRepairFeedback(class, detail, "ORACLE-XYZ", "stdout text", "stderr text")
	for _, want := range []string{"driver_crash:syntax_error", "ORACLE-XYZ", "keep intent_documented=false", "stdout text", "stderr text"} {
		if !strings.Contains(fb, want) {
			t.Fatalf("repair feedback missing %q: %s", want, fb)
		}
	}
	class, detail = llmPocDriverCrashClass("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_driver_crash:missing_package_main\n")
	fb = llmPocRepairFeedback(class, detail, "ORACLE-XYZ", "", "")
	if !strings.Contains(fb, "package main") {
		t.Fatalf("missing_package_main feedback does not name the Go package clause: %s", fb)
	}
	class, _ = llmPocDriverCrashClass("VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_driver_crash\n")
	if class != "driver_crash" {
		t.Fatalf("unclassified crash class=%q, want driver_crash", class)
	}
}

// fakeRepairSandbox answers sandbox runs for the repair loop tests. Template
// runs (no LLM wrapper) end inconclusive; LLM wrapper runs report the
// classified crash for the broken script, PROVEN on head files for the fixed
// script, and UNPROVEN when the vulnerable line is absent (base).
func fakeRepairSandbox(t *testing.T, brokenMarker string) (string, *int) {
	t.Helper()
	canarySplitRe := regexp.MustCompile(`(?s)\\?"c_a\\?"\s*:\s*\\?"([^"\\]+)\\?"[^}]*?\\?"c_b\\?"\s*:\s*\\?"([^"\\]+)\\?"`)
	zero, twenty, twenty1 := 0, 20, 21
	calls := 0
	sockPath := startMockSandboxUnixServer(t, func(w http.ResponseWriter, r *http.Request) {
		var runReq codingRunRequest
		if err := json.NewDecoder(r.Body).Decode(&runReq); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		calls++
		var wrapper, script string
		head := false
		for _, f := range runReq.Files {
			if f.Path == runReq.Entrypoint {
				wrapper = f.Content
			}
			if f.Path == llmPocScriptPath+".py" {
				script = f.Content
			}
			if f.Path == "app.py" && strings.Contains(f.Content, "return os.system(path)") {
				head = true
			}
		}
		if script == "" {
			writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
				ExitCode: &zero, Stdout: "VERIFORGE_POC_VERDICT:INCONCLUSIVE:template_no_probe\n", DurationMs: 5,
			})
			return
		}
		canary := ""
		if m := canarySplitRe.FindStringSubmatch(wrapper); m != nil {
			canary = m[1] + m[2]
		}
		if strings.Contains(script, brokenMarker) {
			writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
				ExitCode: &twenty, Stderr: "Traceback: SyntaxError: invalid syntax", DurationMs: 7,
				Stdout: "VERIFORGE_POC_VERDICT:INCONCLUSIVE:llm_poc_driver_crash:syntax_error\n",
			})
			return
		}
		if head {
			writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
				ExitCode: &zero, Stdout: "VERIFORGE_POC_VERDICT:PROVEN:" + canary + "\n", DurationMs: 7,
			})
			return
		}
		writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
			ExitCode: &twenty1, Stdout: "VERIFORGE_POC_VERDICT:UNPROVEN:guard_present\n", DurationMs: 7,
		})
	})
	return sockPath, &calls
}

func fakeRepairAI(t *testing.T, oracle string, scripts []string, feedbacks *[]string, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	call := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req llmPocGenerateRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		*feedbacks = append(*feedbacks, req.Feedback)
		idx := call
		call++
		mu.Unlock()
		if idx >= len(scripts) {
			idx = len(scripts) - 1
		}
		writeJSON(w, http.StatusOK, llmPocGenerateResponse{
			Oracle: oracle, Language: "python", Script: scripts[idx], Generator: "primary", Attempt: req.Attempt,
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAuditProofGateRepairedDriverCrashStaysStrict(t *testing.T) {
	const oracle = "run(path) executes path via os.system on head files but not on reconstructed base files"
	const broken = "import app\nprint('POC_RESULT:NOT_PROVEN:guarded')\nprint('POC_RESULT:PROVEN:os.system invoked')\nraise SyntaxError('broken driver POC_BROKEN_MARKER')\n"
	const fixed = "import app\nresult = app.run('id')\nprint('POC_RESULT:PROVEN:os.system invoked')\nprint('POC_RESULT:NOT_PROVEN:guarded')\nPOC_FIXED_MARKER\n"
	var feedbacks []string
	var mu sync.Mutex
	ai := fakeRepairAI(t, oracle, []string{broken, fixed}, &feedbacks, &mu)
	sockPath, _ := fakeRepairSandbox(t, "POC_BROKEN_MARKER")
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", sockPath)
	t.Setenv("MERGEVET_LLM_POC_URL", ai.URL)

	prover := newPocProverService(nil)
	runner := &sandboxAuditProofRunner{prover: prover}
	gate := newTestAuditProofGate(runner, 30*time.Second, 20*time.Second, 1)

	job := gateTestJob()
	out := gate.apply(context.Background(), job, []ReviewFinding{gateTestFinding("high")})
	if len(out) != 1 || out[0].ProofGate == nil {
		t.Fatalf("expected one gated finding with proof gate, got %+v", out)
	}
	meta := out[0].ProofGate
	if meta.Status != PocVerdictProven || meta.Action != auditProofActionKept || !meta.Confirmed {
		t.Fatalf("repaired driver crash did not stay strict: status=%s action=%s confirmed=%v reason=%s",
			meta.Status, meta.Action, meta.Confirmed, meta.Reason)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(feedbacks) != 2 {
		t.Fatalf("expected 2 generation calls (initial + 1 repair), got %d", len(feedbacks))
	}
	if !strings.Contains(feedbacks[1], "driver_crash:syntax_error") {
		t.Fatalf("repair feedback did not name the classified crash: %s", feedbacks[1])
	}
	if !strings.Contains(feedbacks[1], "keep the oracle verbatim: "+oracle) {
		t.Fatalf("repair feedback did not lock the oracle: %s", feedbacks[1])
	}
}

func TestLlmPocIdenticalRepairIsRejectedWithoutRerun(t *testing.T) {
	const oracle = "run(path) executes path via os.system on head files but not on reconstructed base files"
	const broken = "import app\nprint('POC_RESULT:NOT_PROVEN:guarded')\nprint('POC_RESULT:PROVEN:os.system invoked')\nraise SyntaxError('broken driver POC_BROKEN_MARKER')\n"
	const fixed = "import app\nresult = app.run('id')\nprint('POC_RESULT:PROVEN:os.system invoked')\nprint('POC_RESULT:NOT_PROVEN:guarded')\nPOC_FIXED_MARKER\n"
	var feedbacks []string
	var mu sync.Mutex
	ai := fakeRepairAI(t, oracle, []string{broken, broken, fixed}, &feedbacks, &mu)
	sockPath, calls := fakeRepairSandbox(t, "POC_BROKEN_MARKER")
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", sockPath)
	t.Setenv("MERGEVET_LLM_POC_URL", ai.URL)

	prover := newPocProverService(nil)
	sid := "identical-repair-test"
	ctx := withPocSession(context.Background(), sid)
	finding := gateTestFindingAudit()
	out, err := prover.runPocOnce(ctx, finding, []ReviewContentItem(gateTestJob().Contents), "python")
	if err != nil {
		t.Fatalf("runPocOnce: %v", err)
	}
	if out.summary.Verdict != PocVerdictProven {
		t.Fatalf("verdict=%s reason=%s, want proven after changed repair (sandbox calls=%d)", out.summary.Verdict, out.summary.VerdictReason, *calls)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(feedbacks) != 3 {
		t.Fatalf("expected 3 generation calls, got %d", len(feedbacks))
	}
	if !strings.Contains(feedbacks[2], "byte-identical") {
		t.Fatalf("identical repair was not fed back as rejected: %s", feedbacks[2])
	}
	// template run + broken run + fixed run: the identical script must not be rerun.
	sess := prover.llmSession(sid)
	sess.mu.Lock()
	classes := append([]string(nil), sess.repairClasses...)
	sess.mu.Unlock()
	foundIdentical := false
	for _, c := range classes {
		if c == "identical_repair" {
			foundIdentical = true
		}
	}
	if !foundIdentical {
		t.Fatalf("identical_repair class not recorded: %v", classes)
	}
	if *calls != 3 {
		t.Fatalf("identical repair was rerun in the sandbox: %d sandbox calls", *calls)
	}
}

func TestLlmPocRepairCannotFlipIntentDocumented(t *testing.T) {
	const oracle = "run(path) executes path via os.system on head files but not on reconstructed base files"
	const broken = "import app\nprint('POC_RESULT:NOT_PROVEN:guarded')\nprint('POC_RESULT:PROVEN:os.system invoked')\nraise SyntaxError('broken driver POC_BROKEN_MARKER')\n"
	const fixed = "import app\nresult = app.run('id')\nprint('POC_RESULT:PROVEN:os.system invoked')\nprint('POC_RESULT:NOT_PROVEN:guarded')\nPOC_FIXED_MARKER\n"
	call := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req llmPocGenerateRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		call++
		resp := llmPocGenerateResponse{Oracle: oracle, Language: "python", Generator: "primary", Attempt: req.Attempt}
		switch call {
		case 1:
			resp.Script = broken
		case 2:
			resp.Script = strings.Replace(broken, "broken driver", "changed driver", 1)
			resp.IntentDocumented = true
			resp.IntentCitation = "docs/README.md calls this an intentional trade-off"
		default:
			resp.Script = fixed
		}
		writeJSON(w, http.StatusOK, resp)
	}))
	defer srv.Close()
	sockPath, _ := fakeRepairSandbox(t, "POC_BROKEN_MARKER")
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", sockPath)
	t.Setenv("MERGEVET_LLM_POC_URL", srv.URL)

	prover := newPocProverService(nil)
	sid := "intent-lock-test"
	out, err := prover.runPocOnce(withPocSession(context.Background(), sid), gateTestFindingAudit(), []ReviewContentItem(gateTestJob().Contents), "python")
	if err != nil {
		t.Fatalf("runPocOnce: %v", err)
	}
	if out.summary.Verdict != PocVerdictProven {
		t.Fatalf("verdict=%s reason=%s, want proven after intent flip was rejected", out.summary.Verdict, out.summary.VerdictReason)
	}
	if call != 3 {
		t.Fatalf("expected 3 generation calls, got %d", call)
	}
	sess := prover.llmSession(sid)
	sess.mu.Lock()
	classes := append([]string(nil), sess.repairClasses...)
	sess.mu.Unlock()
	found := false
	for _, c := range classes {
		if c == "intent_changed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("intent_changed class not recorded: %v", classes)
	}
}

func gateTestFindingAudit() AuditFinding {
	f := gateTestFinding("high")
	return AuditFinding{Severity: f.Severity, File: f.File, Line: f.Line, Title: f.Title, Evidence: f.Evidence}
}

func writeDriverTestTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
}

func runFixedDriverScript(t *testing.T, script string, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	writeDriverTestTree(t, root, files)
	if err := os.WriteFile(filepath.Join(root, "veriforge_llm_poc.py"), []byte(script), 0o644); err != nil {
		t.Fatalf("write script: %v", err)
	}
	cmd := exec.Command("python3", "veriforge_llm_poc.py")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("driver script failed: %v\n%s", err, string(out))
	}
	return string(out)
}

func requireDriverToolchain(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("toolchain %s not installed", name)
		}
	}
}

func fixedDriverBundle(files map[string]string) []ReviewContentItem {
	items := make([]ReviewContentItem, 0, len(files))
	for rel, content := range files {
		items = append(items, ReviewContentItem{Path: rel, Content: content})
	}
	return items
}

func TestFixedDriverTemplateGoPackageMainProves(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":  "module example.com/app\n\ngo 1.22\n",
		"svc/app/main.go": "package main\n\nimport \"fmt\"\n\nfunc Resolve(v int) int {\n\tif v < 0 {\n\t\treturn -v\n\t}\n\treturn v\n}\n\nfunc main() {\n\tfmt.Println(Resolve(1))\n}\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "negative input"}
	trigger := "if Resolve(-3) != -3 {\n\tvfPocVerdict(\"PROVEN\", \"negative input returned positive\")\n} else {\n\tvfPocVerdict(\"NOT_PROVEN\", \"input preserved\")\n}"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	if !strings.Contains(script, `PACKAGE = "main"`) || !strings.Contains(script, "veriforge_poc_driver_test.go") {
		t.Fatalf("Go driver script must carry package main and the fixed test driver name")
	}
	if _, err := validateLlmPocScript(script, finding, fixedDriverBundle(files)); err != nil {
		t.Fatalf("fixed Go driver script rejected by validator: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:PROVEN:") {
		t.Fatalf("Go driver must prove the trigger, got:\n%s", out)
	}
	if strings.Contains(out, "POC_RESULT:NOT_PROVEN:") {
		t.Fatalf("Go driver must not also emit NOT_PROVEN, got:\n%s", out)
	}
}

func TestFixedDriverTemplateGoStrictTrapNotProven(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":  "module example.com/app\n\ngo 1.22\n",
		"svc/app/main.go": "package main\n\nfunc Resolve(v int) int {\n\treturn v\n}\n\nfunc main() {}\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "guard"}
	trigger := "vfPocVerdict(\"NOT_PROVEN\", \"caller guards the input\")\n_ = Resolve(1)"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:NOT_PROVEN:") {
		t.Fatalf("trap trigger must be NOT_PROVEN, got:\n%s", out)
	}
	if strings.Contains(out, "POC_RESULT:PROVEN:") {
		t.Fatalf("trap trigger must not be PROVEN, got:\n%s", out)
	}
}

func TestFixedDriverTemplateGoMissingModuleNamedInconclusive(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":  "module example.com/app\n\ngo 1.22\n",
		"svc/app/main.go": "package main\n\nimport \"github.com/acme/missinglib\"\n\nfunc Resolve(v int) int {\n\treturn missinglib.Value(v)\n}\n\nfunc main() {}\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "missing dep"}
	trigger := "_ = Resolve(1)\nvfPocVerdict(\"NOT_PROVEN\", \"unreachable\")"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:INCONCLUSIVE:import_failed:missing_module:github.com/acme/missinglib") {
		t.Fatalf("missing Go module must be named inconclusive, got:\n%s", out)
	}
	if strings.Contains(out, "POC_RESULT:NOT_PROVEN:") {
		t.Fatalf("missing Go module must never downgrade to NOT_PROVEN, got:\n%s", out)
	}
}

func TestFixedDriverTemplateGoMissingAPINotProven(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":  "module example.com/app\n\ngo 1.22\n",
		"svc/app/main.go": "package main\n\nfunc Resolve(v int) int {\n\treturn v\n}\n\nfunc main() {}\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "missing api"}
	trigger := "if ResolveMissing(1) == 0 {\n\tvfPocVerdict(\"PROVEN\", \"unreachable\")\n}\nvfPocVerdict(\"NOT_PROVEN\", \"api absent\")\n_ = Resolve(1)"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:NOT_PROVEN:compile_missing_api:undefined:ResolveMissing") {
		t.Fatalf("missing Go API must classify as NOT_PROVEN compile_missing_api, got:\n%s", out)
	}
}

func TestFixedDriverTemplateGoPrunesUnusedModelImport(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":  "module example.com/app\n\ngo 1.22\n",
		"svc/app/main.go": "package main\n\nfunc Resolve(v int) int {\n\treturn v\n}\n\nfunc main() {}\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "extra import"}
	trigger := "vfPocVerdict(\"PROVEN\", \"reachable\")\n_ = Resolve(1)"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, []string{"strings"})
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:PROVEN:") {
		t.Fatalf("unused model import must be pruned deterministically, got:\n%s", out)
	}
}

func TestFixedDriverTemplateRustProvesAndTrapNotProven(t *testing.T) {
	requireDriverToolchain(t, "python3", "rustc")
	files := map[string]string{
		"crate/Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crate/src/lib.rs": "pub fn clamp_low(v: i32, lo: i32) -> i32 {\n    if v < lo {\n        v\n    } else {\n        lo\n    }\n}\n",
	}
	finding := AuditFinding{File: "crate/src/lib.rs", Title: "below low returns below low"}
	proveTrigger := "if clamp_low(1, 5) == 1 {\n    vf_poc_verdict(\"PROVEN\", \"value below low is returned unchanged\")\n} else {\n    vf_poc_verdict(\"NOT_PROVEN\", \"clamped\")\n}"
	script, err := buildFixedPocDriverScript("rust", finding, fixedDriverBundle(files), proveTrigger, nil)
	if err != nil {
		t.Fatalf("build Rust driver script: %v", err)
	}
	if !strings.Contains(script, "veriforge_poc_driver.rs") || !strings.Contains(script, "fn vf_poc_verdict") {
		t.Fatalf("Rust driver script must carry the fixed harness")
	}
	if _, err := validateLlmPocScript(script, finding, fixedDriverBundle(files)); err != nil {
		t.Fatalf("fixed Rust driver script rejected by validator: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:PROVEN:") {
		t.Fatalf("Rust driver must prove the trigger, got:\n%s", out)
	}
	trapTrigger := "if clamp_low(7, 5) == 7 {\n    vf_poc_verdict(\"PROVEN\", \"value above low is returned unchanged\")\n} else {\n    vf_poc_verdict(\"NOT_PROVEN\", \"value above low is clamped\")\n}"
	trapScript, err := buildFixedPocDriverScript("rust", finding, fixedDriverBundle(files), trapTrigger, nil)
	if err != nil {
		t.Fatalf("build Rust trap script: %v", err)
	}
	trapOut := runFixedDriverScript(t, trapScript, files)
	if !strings.Contains(trapOut, "POC_RESULT:NOT_PROVEN:") || strings.Contains(trapOut, "POC_RESULT:PROVEN:") {
		t.Fatalf("Rust trap trigger must be strictly NOT_PROVEN, got:\n%s", trapOut)
	}
}

func TestFixedDriverTemplateRustMissingCrateNamedInconclusive(t *testing.T) {
	requireDriverToolchain(t, "python3", "rustc")
	files := map[string]string{
		"crate/Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crate/src/lib.rs": "use missingdep::Thing;\n\npub fn parse() -> Thing {\n    todo!()\n}\n",
	}
	finding := AuditFinding{File: "crate/src/lib.rs", Title: "missing crate"}
	trigger := "let _ = parse();\nvf_poc_verdict(\"NOT_PROVEN\", \"unreachable\")"
	script, err := buildFixedPocDriverScript("rust", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Rust driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:INCONCLUSIVE:import_failed:missing_module:missingdep") {
		t.Fatalf("missing Rust crate must be named inconclusive, got:\n%s", out)
	}
	if strings.Contains(out, "POC_RESULT:NOT_PROVEN:") {
		t.Fatalf("missing Rust crate must never downgrade to NOT_PROVEN, got:\n%s", out)
	}
}

func TestFixedDriverTemplateRustMainRsUsesFixedHarnessShape(t *testing.T) {
	requireDriverToolchain(t, "python3", "rustc")
	files := map[string]string{
		"crate/Cargo.toml":  "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crate/src/main.rs": "fn main() {\n    println!(\"{}\", 1 + 1);\n}\n",
	}
	finding := AuditFinding{File: "crate/src/main.rs", Title: "main target"}
	trigger := "vf_poc_verdict(\"NOT_PROVEN\", \"no reachable harm\");"
	script, err := buildFixedPocDriverScript("rust", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Rust driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:NOT_PROVEN:no reachable harm") {
		t.Fatalf("Rust main.rs target must compile through the module harness fallback, got:\n%s", out)
	}
}

func TestFixedDriverTemplateRejectsEmptyAndInvalidInputs(t *testing.T) {
	finding := AuditFinding{File: "svc/app/main.go"}
	files := fixedDriverBundle(map[string]string{
		"svc/app/main.go": "package main\n\nfunc main() {}\n",
	})
	if _, err := buildFixedPocDriverScript("go", finding, files, "   ", nil); err == nil {
		t.Fatalf("empty trigger must be rejected")
	}
	broken := fixedDriverBundle(map[string]string{
		"svc/app/main.go": "// no package clause here\n",
	})
	if _, err := buildFixedPocDriverScript("go", finding, broken, "vfPocVerdict(\"NOT_PROVEN\", \"x\")", nil); err == nil {
		t.Fatalf("Go target without a package clause must be rejected")
	}
	if _, err := buildFixedPocDriverScript("go", finding, files, "x := 1\x00", nil); err == nil {
		t.Fatalf("trigger with NUL byte must be rejected")
	}
	many := make([]string, 0, pocDriverTemplateMaxImports+1)
	for i := 0; i <= pocDriverTemplateMaxImports; i++ {
		many = append(many, fmt.Sprintf("pkg%d", i))
	}
	if _, err := buildFixedPocDriverScript("go", finding, files, "vfPocVerdict(\"NOT_PROVEN\", \"x\")", many); err == nil {
		t.Fatalf("more imports than the generator contract allows must be rejected")
	}
	fits := make([]string, 0, pocDriverTemplateMaxImports)
	for i := 0; i < pocDriverTemplateMaxImports; i++ {
		fits = append(fits, fmt.Sprintf("pkg%d", i))
	}
	script, err := buildFixedPocDriverScript("go", finding, files, "vfPocVerdict(\"NOT_PROVEN\", \"x\")", fits)
	if err != nil {
		t.Fatalf("imports within the generator contract must be kept: %v", err)
	}
	if !strings.Contains(script, "pkg15") {
		t.Fatalf("Go driver script must keep every accepted import, missing pkg15")
	}
}

func TestFixedDriverTemplateGoHonorsBuildConstraintsInModuleMode(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":              "module example.com/app\n\ngo 1.22\n",
		"svc/app/main.go":             "package main\n\nfunc main() {}\n",
		"svc/app/platform_linux.go":   "//go:build linux\n\npackage main\n\nfunc Pick() int { return 1 }\n",
		"svc/app/platform_windows.go": "//go:build windows\n\npackage main\n\nfunc Pick() int { return 2 }\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "platform file"}
	trigger := "if Pick() == 1 {\n\tvfPocVerdict(\"PROVEN\", \"linux variant picked\")\n} else {\n\tvfPocVerdict(\"NOT_PROVEN\", \"other variant\")\n}"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:PROVEN:linux variant picked") {
		t.Fatalf("module-mode package build must apply build constraints, got:\n%s", out)
	}
}

func TestFixedDriverTemplateGoKeepsTestFileTarget(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":        "module example.com/app\n\ngo 1.22\n",
		"svc/app/calc_test.go":  "package main\n\nimport \"testing\"\n\nfunc helperVal() int { return 7 }\n\nfunc TestExisting(t *testing.T) {\n\tif helperVal() != 7 {\n\t\tt.Fatal(\"broken\")\n\t}\n}\n",
		"svc/app/other_test.go": "package main\n\nimport \"testing\"\n\nfunc TestOther(t *testing.T) {\n\tt.Fatal(\"must not run\")\n}\n",
	}
	finding := AuditFinding{File: "svc/app/calc_test.go", Title: "test target"}
	trigger := "if helperVal() == 7 {\n\tvfPocVerdict(\"PROVEN\", \"test helper reached\")\n} else {\n\tvfPocVerdict(\"NOT_PROVEN\", \"unexpected\")\n}"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:PROVEN:test helper reached") {
		t.Fatalf("test-file target and its package test setup must stay compilable, got:\n%s", out)
	}
	if strings.Contains(out, "must not run") {
		t.Fatalf("other package tests must never run, got:\n%s", out)
	}
}

func TestFixedDriverTemplateGoTargetSideUndefinedIsInconclusive(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":  "module example.com/app\n\ngo 1.22\n",
		"svc/app/main.go": "package main\n\nfunc Resolve(v int) int {\n\treturn missingHelper(v)\n}\n\nfunc main() {}\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "unstaged sibling"}
	trigger := "if Resolve(1) == 1 {\n\tvfPocVerdict(\"PROVEN\", \"unreachable\")\n}\nvfPocVerdict(\"NOT_PROVEN\", \"unreachable\")\n_ = Resolve(1)"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:INCONCLUSIVE:compile_failed:undefined:missingHelper") {
		t.Fatalf("undefined symbols in the staged target are a staging gap, got:\n%s", out)
	}
	if strings.Contains(out, "POC_RESULT:NOT_PROVEN:") {
		t.Fatalf("target-side compile error must never be NOT_PROVEN, got:\n%s", out)
	}
}

func TestFixedDriverTemplateGoNoModuleHonorsBuildConstraints(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/main.go":             "package main\n\nfunc main() {}\n",
		"svc/app/platform_linux.go":   "//go:build linux\n\npackage main\n\nfunc Pick() int { return 1 }\n",
		"svc/app/platform_windows.go": "//go:build windows\n\npackage main\n\nfunc Pick() int { return 2 }\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "platform file without go.mod"}
	trigger := "if Pick() == 1 {\n\tvfPocVerdict(\"PROVEN\", \"linux variant picked\")\n} else {\n\tvfPocVerdict(\"NOT_PROVEN\", \"other variant\")\n}"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:PROVEN:linux variant picked") {
		t.Fatalf("GOPATH-mode package build must apply build constraints, got:\n%s", out)
	}
}

func TestFixedDriverTemplateGoSiblingTestHelperIsInconclusive(t *testing.T) {
	requireDriverToolchain(t, "python3", "go")
	files := map[string]string{
		"svc/app/go.mod":          "module example.com/app\n\ngo 1.22\n",
		"svc/app/main.go":         "package main\n\nfunc Resolve(v int) int {\n\treturn v\n}\n\nfunc main() {}\n",
		"svc/app/helpers_test.go": "package main\n\nfunc helperVal() int {\n\treturn 7\n}\n",
	}
	finding := AuditFinding{File: "svc/app/main.go", Title: "helper from sibling test"}
	trigger := "if helperVal() == 7 {\n\tvfPocVerdict(\"PROVEN\", \"unreachable\")\n}\nvfPocVerdict(\"NOT_PROVEN\", \"unreachable\")\n_ = Resolve(1)"
	script, err := buildFixedPocDriverScript("go", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Go driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:INCONCLUSIVE:compile_failed:undefined_test_helper:helperVal") {
		t.Fatalf("helper declared in a moved sibling test file is a build-setup gap, got:\n%s", out)
	}
	if strings.Contains(out, "POC_RESULT:NOT_PROVEN:") {
		t.Fatalf("moved sibling test helper must never become NOT_PROVEN, got:\n%s", out)
	}
}

func TestFixedDriverTemplateRustRootIncludeSharesScope(t *testing.T) {
	requireDriverToolchain(t, "python3", "rustc")
	files := map[string]string{
		"crate/Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crate/src/lib.rs": "fn helper() -> i32 {\n    7\n}\n\npub fn run() -> i32 {\n    helper()\n}\n",
	}
	finding := AuditFinding{File: "crate/src/lib.rs", Title: "root include"}
	trigger := "if crate::helper() == 7 {\n    vf_poc_verdict(\"PROVEN\", \"root include reaches the private helper\")\n} else {\n    vf_poc_verdict(\"NOT_PROVEN\", \"unexpected\")\n}"
	script, err := buildFixedPocDriverScript("rust", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Rust driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:PROVEN:root include reaches the private helper") {
		t.Fatalf("root include shape must define vf_poc_verdict and reach private items, got:\n%s", out)
	}
}

func TestPocRustTargetEditionFollowsCargoTables(t *testing.T) {
	target := "crate/src/lib.rs"
	direct := []ReviewContentItem{{Path: "crate/Cargo.toml", Content: "[package]\nname = \"demo\"\nedition = \"2018\"\n\n[dependencies]\nfoo = { edition = \"2021\" }\n"}}
	if got := pocRustTargetEdition(target, direct); got != "2018" {
		t.Fatalf("direct package edition = %q, want 2018", got)
	}
	none := []ReviewContentItem{{Path: "crate/Cargo.toml", Content: "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n"}}
	if got := pocRustTargetEdition(target, none); got != "2015" {
		t.Fatalf("omitted edition = %q, want Cargo default 2015", got)
	}
	inherited := []ReviewContentItem{
		{Path: "crate/Cargo.toml", Content: "[package]\nname = \"demo\"\nedition.workspace = true\n"},
		{Path: "Cargo.toml", Content: "[workspace]\nmembers = [\"crate\"]\n\n[workspace.package]\nedition = \"2021\"\n"},
	}
	if got := pocRustTargetEdition(target, inherited); got != "2021" {
		t.Fatalf("workspace-inherited edition = %q, want 2021", got)
	}
	singleQuoted := []ReviewContentItem{{Path: "crate/Cargo.toml", Content: "[package] # crate metadata\nname = \"demo\"\nedition = '2018'\n"}}
	if got := pocRustTargetEdition(target, singleQuoted); got != "2018" {
		t.Fatalf("single-quoted edition with header comment = %q, want 2018", got)
	}
	rootPackage := []ReviewContentItem{{Path: "Cargo.toml", Content: "[package] # root package\nname = \"demo\"\nedition.workspace = true # inherit\n\n[workspace]\nmembers = []\n\n[workspace.package]\nedition = '2021' # shared\n"}}
	if got := pocRustTargetEdition("src/lib.rs", rootPackage); got != "2021" {
		t.Fatalf("workspace root package inheriting its own [workspace.package] = %q, want 2021", got)
	}
}

func TestFixedDriverTemplateRustPrivateMainWithInnerAttributeIsInconclusive(t *testing.T) {
	requireDriverToolchain(t, "python3", "rustc")
	files := map[string]string{
		"crate/Cargo.toml":  "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crate/src/main.rs": "#![allow(dead_code)]\n\nfn helper() -> i32 {\n    1\n}\n\nfn main() {\n    println!(\"{}\", helper());\n}\n",
	}
	finding := AuditFinding{File: "crate/src/main.rs", Title: "private helper"}
	trigger := "let _ = helper();\nvf_poc_verdict(\"NOT_PROVEN\", \"unreachable\")"
	script, err := buildFixedPocDriverScript("rust", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Rust driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:INCONCLUSIVE:compile_failed:") {
		t.Fatalf("private item unreachable in the glob fallback shape must be inconclusive, got:\n%s", out)
	}
	if strings.Contains(out, "POC_RESULT:NOT_PROVEN:") || strings.Contains(out, "POC_RESULT:PROVEN:") {
		t.Fatalf("visibility limit must not become a strict verdict, got:\n%s", out)
	}
}

func TestFixedDriverTemplateRustPublicMainWithInnerAttributeProves(t *testing.T) {
	requireDriverToolchain(t, "python3", "rustc")
	files := map[string]string{
		"crate/Cargo.toml":  "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crate/src/main.rs": "#![allow(dead_code)]\n\npub fn helper() -> i32 {\n    1\n}\n\nfn main() {\n    println!(\"{}\", helper());\n}\n",
	}
	finding := AuditFinding{File: "crate/src/main.rs", Title: "public helper"}
	trigger := "if helper() == 2 {\n    vf_poc_verdict(\"PROVEN\", \"wrong\")\n} else {\n    vf_poc_verdict(\"NOT_PROVEN\", \"helper correct\")\n}"
	script, err := buildFixedPocDriverScript("rust", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Rust driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:NOT_PROVEN:helper correct") {
		t.Fatalf("main.rs with inner attribute and public helper must run, got:\n%s", out)
	}
}

func TestFixedDriverTemplateRustMissingAPINotProvenOnlyInSharedScope(t *testing.T) {
	requireDriverToolchain(t, "python3", "rustc")
	files := map[string]string{
		"crate/Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crate/src/lib.rs": "pub fn known(v: i32) -> i32 {\n    v\n}\n",
	}
	finding := AuditFinding{File: "crate/src/lib.rs", Title: "missing api"}
	trigger := "let _ = unknown_api(1);\nvf_poc_verdict(\"NOT_PROVEN\", \"unreachable\")"
	script, err := buildFixedPocDriverScript("rust", finding, fixedDriverBundle(files), trigger, nil)
	if err != nil {
		t.Fatalf("build Rust driver script: %v", err)
	}
	out := runFixedDriverScript(t, script, files)
	if !strings.Contains(out, "POC_RESULT:NOT_PROVEN:compile_missing_api") {
		t.Fatalf("missing API named by the trigger in the shared scope must be NOT_PROVEN, got:\n%s", out)
	}
}

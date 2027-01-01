package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

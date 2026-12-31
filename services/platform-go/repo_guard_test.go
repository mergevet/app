package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func guardTestFinding(file string, line int, title, evidence string) ReviewFinding {
	return ReviewFinding{Severity: "medium", File: file, Line: line, Title: title, Evidence: evidence, Scope: findingScopeChanged}
}

func TestRepoGuardBrowserOnlyRuntime(t *testing.T) {
	files := []ReviewContentItem{{Path: "musica.js", Content: "(() => {\n  const AC = window.AudioContext;\n  const button = document.getElementById('music');\n  localStorage.getItem('x');\n})();\n"}}
	finding := guardTestFinding("musica.js", 2, "Unguarded window access throws in non-browser environments", "const AC = window.AudioContext;")
	result := evaluateRepoGuard(finding, files)
	if result.Status != repoGuardStatusRefuted || len(result.Citations) < 2 {
		t.Fatalf("expected refuted with citations, got %+v", result)
	}
	if result.Runtime != "browser" {
		t.Fatalf("runtime = %q, want browser", result.Runtime)
	}
}

func TestRepoGuardBrowserClaimNotRefutedForServerFile(t *testing.T) {
	files := []ReviewContentItem{{Path: "server.js", Content: "const http = require('http');\nconst w = window.location;\nhttp.createServer().listen(80);\n"}}
	finding := guardTestFinding("server.js", 2, "Unguarded window access throws in non-browser environments", "window.location")
	if result := evaluateRepoGuard(finding, files); result.Status == repoGuardStatusRefuted {
		t.Fatalf("server file must not be refuted as browser-only: %+v", result)
	}
}

func TestRepoGuardReturnedClosureCloses(t *testing.T) {
	content := "package app\n\nfunc lock(f *os.File) func() {\n\tif held {\n\t\treturn func() { f.Close() }\n\t}\n\treturn func() { f.Close() }\n}\n"
	files := []ReviewContentItem{{Path: "attach.go", Content: content}}
	finding := guardTestFinding("attach.go", 4, "File descriptor leaked when lock acquisition fails", "return func() { f.Close() }")
	result := evaluateRepoGuard(finding, files)
	if result.Status != repoGuardStatusRefuted {
		t.Fatalf("expected refuted, got %+v", result)
	}
}

func TestRepoGuardRealLeakNotRefuted(t *testing.T) {
	content := "package app\n\nfunc open() {\n\tf, _ := os.Open(\"x\")\n\t_ = f\n}\n"
	files := []ReviewContentItem{{Path: "open.go", Content: content}}
	finding := guardTestFinding("open.go", 4, "File descriptor leaked: file never closed", "f, _ := os.Open(\"x\")")
	if result := evaluateRepoGuard(finding, files); result.Status == repoGuardStatusRefuted {
		t.Fatalf("real leak must not be refuted: %+v", result)
	}
}

func TestRepoGuardNamedReturnError(t *testing.T) {
	content := "package main\n\nfunc connected() (others []string, err error) {\n\tknown, err := store.Targets()\n\tfor _, tg := range known {\n\t\tothers = append(others, tg)\n\t}\n\treturn\n}\n"
	files := []ReviewContentItem{{Path: "connected.go", Content: content}}
	finding := guardTestFinding("connected.go", 4, "Error from store.Targets() is silently discarded", "known, err := store.Targets()")
	result := evaluateRepoGuard(finding, files)
	if result.Status != repoGuardStatusRefuted || len(result.Citations) != 3 {
		t.Fatalf("expected refuted with 3 citations, got %+v", result)
	}
}

func TestRepoGuardDiscardedErrorNotRefutedWithoutNamedReturn(t *testing.T) {
	content := "package main\n\nfunc connected() []string {\n\tknown, _ := store.Targets()\n\treturn known\n}\n"
	files := []ReviewContentItem{{Path: "connected.go", Content: content}}
	finding := guardTestFinding("connected.go", 4, "Error from store.Targets() is silently discarded", "known, _ := store.Targets()")
	if result := evaluateRepoGuard(finding, files); result.Status == repoGuardStatusRefuted {
		t.Fatalf("genuinely discarded error must not be refuted: %+v", result)
	}
}

func TestRepoGuardGuardBeforeDeref(t *testing.T) {
	content := "def show(cand):\n    if cand is None:\n        return None\n    return cand.model_id\n"
	files := []ReviewContentItem{{Path: "metrics.py", Content: content}}
	finding := guardTestFinding("metrics.py", 4, "show dereferences possibly-None candidate", "return cand.model_id")
	if result := evaluateRepoGuard(finding, files); result.Status != repoGuardStatusRefuted {
		t.Fatalf("expected refuted, got %+v", result)
	}
}

func TestRepoGuardProducerNoneGuard(t *testing.T) {
	content := strings.Join([]string{
		"def classify_output(out, lab, cand, meta):",
		"    if lab is None or cand is None:",
		"        return None, 'no_label_or_candidate'",
		"    return 'main', None",
		"",
		"def _counted_candidates(labels, cands, meta):",
		"    out = []",
		"    for lab in labels:",
		"        cand = cands.get(lab['candidate_id'])",
		"        table, _ = classify_output(probe, lab, cand, meta)",
		"        if table is not None:",
		"            out.append((table, cand))",
		"    return out",
		"",
		"def candidate_counts(counted):",
		"    for table, cand in counted:",
		"        groups[(table, cand.model_id)].append(cand)",
		"",
	}, "\n")
	files := []ReviewContentItem{{Path: "metrics.py", Content: content}}
	finding := guardTestFinding("metrics.py", 17, "candidate_counts dereferences cand.model_id on possibly-None candidate", "groups[(table, cand.model_id)].append(cand)")
	result := evaluateRepoGuard(finding, files)
	if result.Status != repoGuardStatusRefuted {
		t.Fatalf("expected refuted, got %+v", result)
	}
}

func TestRepoGuardCallerFilteredDeref(t *testing.T) {
	content := strings.Join([]string{
		"const selQty = id => { const i = Store.get('items', id); return i.qty; };",
		"async function selOne(ids, verb) {",
		"  const n = ids.reduce((t, id) => t + selQty(id), 0);",
		"  return n;",
		"}",
		"async function selMove() {",
		"  const ids = [...(IB.sel || [])].filter(id => Store.get('items', id));",
		"  const one = await selOne(ids, 'Move');",
		"  const qs = ids.map(id => selQty(id));",
		"  return qs;",
		"}",
		"async function selDelete() {",
		"  const ids = [...(IB.sel || [])].filter(id => Store.get('items', id));",
		"  const one = await selOne(ids, 'Delete');",
		"  return ids.map(id => selQty(id));",
		"}",
		"",
	}, "\n")
	files := []ReviewContentItem{{Path: "cardpop.js", Content: content}}
	finding := guardTestFinding("cardpop.js", 1, "selQty dereferences item without null check", "const i = Store.get('items', id); return i.qty;")
	result := evaluateRepoGuard(finding, files)
	if result.Status != repoGuardStatusRefuted {
		t.Fatalf("expected refuted, got %+v", result)
	}
	if result.Callers < 3 {
		t.Fatalf("callers = %d, want >= 3", result.Callers)
	}
}

func TestRepoGuardUnfilteredCallerNotRefuted(t *testing.T) {
	content := strings.Join([]string{
		"const selQty = id => { const i = Store.get('items', id); return i.qty; };",
		"function show(id) { return selQty(id); }",
		"",
	}, "\n")
	files := []ReviewContentItem{{Path: "cardpop.js", Content: content}}
	finding := guardTestFinding("cardpop.js", 1, "selQty dereferences item without null check", "return i.qty;")
	if result := evaluateRepoGuard(finding, files); result.Status == repoGuardStatusRefuted {
		t.Fatalf("unfiltered caller must not be refuted: %+v", result)
	}
}

func TestRepoGuardTrueLogicBugNotRefuted(t *testing.T) {
	content := strings.Join([]string{
		"def term_index(xml_text):",
		"    _require_vocabulary_document(_rdfxml_root(xml_text), 'gcdfo')",
		"    return _parse_salmon_rdfxml(xml_text)",
		"",
	}, "\n")
	files := []ReviewContentItem{{Path: "term_search.py", Content: content}}
	finding := guardTestFinding("term_search.py", 3, "Empty gcdfo index no longer rejected", "return _parse_salmon_rdfxml(xml_text)")
	if result := evaluateRepoGuard(finding, files); result.Status == repoGuardStatusRefuted {
		t.Fatalf("true logic bug must not be refuted: %+v", result)
	}
}

func TestRepoGuardCitationVerificationRejectsHallucinated(t *testing.T) {
	files := guardFiles([]ReviewContentItem{{Path: "a.js", Content: "const x = 1;\n"}})
	if verifyGuardCitations(files, []RepoGuardCitation{{File: "a.js", Line: 1, Symbol: "window"}}) {
		t.Fatal("citation whose symbol is absent from the line must not verify")
	}
	if verifyGuardCitations(files, []RepoGuardCitation{{File: "a.js", Line: 99, Symbol: "x"}}) {
		t.Fatal("citation past end of file must not verify")
	}
	if !verifyGuardCitations(files, []RepoGuardCitation{{File: "a.js", Line: 1, Symbol: "const x"}}) {
		t.Fatal("valid citation must verify")
	}
}

type staticFakeRunner struct {
	diagnostics []StaticDiagnostic
	err         error
}

func (r staticFakeRunner) RunStatic(_ context.Context, _ ReviewFinding, _, _ []ReviewContentItem, _ map[int]bool) ([]StaticDiagnostic, error) {
	return r.diagnostics, r.err
}

func TestStaticDifferentialGoSyntaxHeadOnlyStrict(t *testing.T) {
	head := "package main\n\nfunc f() int {\n\treturn 1 +\n}\n"
	files := []ReviewContentItem{{Path: "main.go", Content: head}}
	diff := "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -2,3 +2,3 @@\n \n func f() int {\n-\treturn 1\n+\treturn 1 +\n }\n"
	finding := guardTestFinding("main.go", 4, "Syntax error in return statement", "return 1 +")
	result := evaluateStaticDifferential(context.Background(), nil, finding, files, diff)
	if result.Status != staticStatusStrict {
		t.Fatalf("expected strict, got %+v", result)
	}
}

func TestStaticDifferentialGoUnusedImportStrict(t *testing.T) {
	head := "package main\n\nimport \"fmt\"\n\nfunc f() int {\n\treturn 1\n}\n"
	files := []ReviewContentItem{{Path: "main.go", Content: head}}
	diff := "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1,3 +1,5 @@\n package main\n \n+import \"fmt\"\n+\n func f() int {\n"
	finding := guardTestFinding("main.go", 3, "Unused import fmt breaks the build", "import \"fmt\"")
	result := evaluateStaticDifferential(context.Background(), nil, finding, files, diff)
	if result.Status != staticStatusStrict {
		t.Fatalf("expected strict, got %+v", result)
	}
}

func TestStaticDifferentialSecretOnAddedLineStrictAndRedacted(t *testing.T) {
	secret := "ghp_" + strings.Repeat("A", 30)
	head := "package main\n\nvar token = \"" + secret + "\"\n"
	files := []ReviewContentItem{{Path: "main.go", Content: head}}
	diff := "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1,2 +1,3 @@\n package main\n \n+var token = \"" + secret + "\"\n"
	finding := guardTestFinding("main.go", 3, "Committed GitHub token", "var token = ...")
	result := evaluateStaticDifferential(context.Background(), nil, finding, files, diff)
	if result.Status != staticStatusStrict {
		t.Fatalf("expected strict, got %+v", result)
	}
	if strings.Contains(result.Diagnostics[0].Message, secret) || strings.Contains(result.Reason, secret) {
		t.Fatal("secret value must never appear in diagnostics")
	}
}

func TestStaticDifferentialNoDiagnosticStaysAdvisory(t *testing.T) {
	head := "package main\n\nfunc f() int {\n\treturn 2\n}\n"
	files := []ReviewContentItem{{Path: "main.go", Content: head}}
	diff := "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -2,3 +2,3 @@\n \n func f() int {\n-\treturn 1\n+\treturn 2\n }\n"
	finding := guardTestFinding("main.go", 4, "Off-by-one in f", "return 2")
	result := evaluateStaticDifferential(context.Background(), nil, finding, files, diff)
	if result.Status != staticStatusAdvisory {
		t.Fatalf("expected advisory, got %+v", result)
	}
}

func TestStaticDifferentialPythonUndefinedViaSandboxRunner(t *testing.T) {
	head := "def f():\n    return missing_name + 1\n"
	files := []ReviewContentItem{{Path: "mod.py", Content: head}}
	diff := "diff --git a/mod.py b/mod.py\n--- a/mod.py\n+++ b/mod.py\n@@ -1,2 +1,2 @@\n def f():\n-    return 1\n+    return missing_name + 1\n"
	finding := guardTestFinding("mod.py", 2, "Undefined name missing_name", "return missing_name + 1")
	runner := staticFakeRunner{diagnostics: []StaticDiagnostic{{Tool: "python_undefined", File: "mod.py", Line: 2, Message: "undefined name: missing_name"}}}
	result := evaluateStaticDifferential(context.Background(), runner, finding, files, diff)
	if result.Status != staticStatusStrict {
		t.Fatalf("expected strict, got %+v", result)
	}
}

func TestStaticDifferentialDiagnosticFarFromFindingNotStrict(t *testing.T) {
	head := "def f():\n    return missing_name + 1\n\n\n\n\n\n\n\ndef g():\n    return 2\n"
	files := []ReviewContentItem{{Path: "mod.py", Content: head}}
	diff := "diff --git a/mod.py b/mod.py\n--- a/mod.py\n+++ b/mod.py\n@@ -1,2 +1,2 @@\n def f():\n-    return 1\n+    return missing_name + 1\n"
	finding := guardTestFinding("mod.py", 11, "Logic bug in g", "return 2")
	runner := staticFakeRunner{diagnostics: []StaticDiagnostic{{Tool: "python_undefined", File: "mod.py", Line: 2, Message: "undefined name: missing_name"}}}
	result := evaluateStaticDifferential(context.Background(), runner, finding, files, diff)
	if result.Status == staticStatusStrict {
		t.Fatalf("diagnostic far from finding must not make it strict: %+v", result)
	}
}

func TestGateGuardRefutationDowngradesBeforePoC(t *testing.T) {
	runner := &stubProofRunner{}
	gate := &auditProofGate{runner: runner, confirmer: &freshSandboxAuditProofConfirmer{runner: runner}, timeout: time.Minute, runTimeout: time.Second, concurrency: 1, repoGuard: true, staticDiff: true}
	files := []ReviewContentItem{{Path: "musica.js", Content: "(() => {\n  const AC = window.AudioContext;\n  const b = document.getElementById('m');\n  localStorage.getItem('x');\n})();\n"}}
	finding := guardTestFinding("musica.js", 2, "Unguarded window access throws in non-browser environments", "window.AudioContext")
	out, meta := gate.evaluate(context.Background(), finding, files, "", 0)
	if out.Scope != findingScopeHardening || meta.Action != auditProofActionDowngraded {
		t.Fatalf("expected downgrade to hardening, got scope=%q meta=%+v", out.Scope, meta)
	}
	if meta.RepoGuard == nil || meta.RepoGuard.Status != repoGuardStatusRefuted {
		t.Fatalf("repo guard metadata missing: %+v", meta.RepoGuard)
	}
	if runner.callCount() != 0 {
		t.Fatalf("PoC must not run after guard refutation, calls=%d", runner.callCount())
	}
}

func TestGateStaticStrictKeepsWithoutPoC(t *testing.T) {
	runner := &stubProofRunner{fn: func(_ context.Context, _ int, _ AuditFinding, _ []ReviewContentItem, _ string) (auditProofRunOutcome, error) {
		return auditProofRunOutcome{Verdict: PocVerdictInconclusive, ProbeCompleted: true}, nil
	}}
	gate := &auditProofGate{runner: runner, confirmer: &freshSandboxAuditProofConfirmer{runner: runner}, timeout: time.Minute, runTimeout: time.Second, concurrency: 1, repoGuard: true, staticDiff: true}
	head := "package main\n\nfunc f() int {\n\treturn 1 +\n}\n"
	files := []ReviewContentItem{{Path: "main.go", Content: head}}
	diff := "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -2,3 +2,3 @@\n \n func f() int {\n-\treturn 1\n+\treturn 1 +\n }\n"
	finding := guardTestFinding("main.go", 4, "Syntax error in return statement", "return 1 +")
	out, meta := gate.evaluate(context.Background(), finding, files, diff, 0)
	if out.Scope != findingScopeChanged || meta.Action != auditProofActionKept || meta.Status != "static_proven" {
		t.Fatalf("expected static strict keep, got scope=%q meta=%+v", out.Scope, meta)
	}
	if runner.callCount() != 0 {
		t.Fatalf("PoC must not run after static strict, calls=%d", runner.callCount())
	}
	if meta.Confirmed {
		t.Fatal("static strict must not claim re-exploit confirmation (outcome bank feed stays PoC-only)")
	}
}

func TestStaticDifferentialClaimMismatchNotStrict(t *testing.T) {
	head := "import os\ndef run(path):\n    return os.system(path)\n"
	files := []ReviewContentItem{{Path: "mod.py", Content: head}}
	diff := "diff --git a/mod.py b/mod.py\n--- a/mod.py\n+++ b/mod.py\n@@ -1,2 +1,3 @@\n import os\n def run(path):\n+    return os.system(path)\n"
	finding := guardTestFinding("mod.py", 3, "Command injection in run", "return os.system(path)")
	runner := staticFakeRunner{diagnostics: []StaticDiagnostic{{Tool: "python_undefined", File: "mod.py", Line: 3, Message: "undefined name: os"}}}
	result := evaluateStaticDifferential(context.Background(), runner, finding, files, diff)
	if result.Status == staticStatusStrict {
		t.Fatalf("undefined-name diagnostic must not prove a command-injection claim: %+v", result)
	}
}

func TestRepoGuardLineBeyondFileDoesNotPanic(t *testing.T) {
	files := []ReviewContentItem{{Path: "metrics.py", Content: "def show(cand):\n    return cand.model_id\n"}}
	finding := guardTestFinding("metrics.py", 99, "show dereferences possibly-None candidate", "return cand.model_id")
	if result := evaluateRepoGuard(finding, files); result.Status == repoGuardStatusRefuted {
		t.Fatalf("out-of-range line must not refute: %+v", result)
	}
}

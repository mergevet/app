package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubProofRunner struct {
	mu      sync.Mutex
	calls   int
	inputs  [][]ReviewContentItem
	fn      func(ctx context.Context, call int, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error)
	delay   time.Duration
	onStart func(call int)
}

func (r *stubProofRunner) RunProof(ctx context.Context, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error) {
	r.mu.Lock()
	r.calls++
	call := r.calls
	inputCopy := append([]ReviewContentItem(nil), files...)
	r.inputs = append(r.inputs, inputCopy)
	fn := r.fn
	delay := r.delay
	onStart := r.onStart
	r.mu.Unlock()
	if onStart != nil {
		onStart(call)
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return auditProofRunOutcome{}, ctx.Err()
		}
	}
	if fn != nil {
		return fn(ctx, call, finding, files, language)
	}
	return auditProofRunOutcome{Verdict: PocVerdictProven, ProbeCompleted: true, Language: "python", EvidenceHash: "abc123", DurationMS: 5}, nil
}

func (r *stubProofRunner) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *stubProofRunner) runInputs() [][]ReviewContentItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]ReviewContentItem(nil), r.inputs...)
}

func newTestAuditProofGate(runner auditProofRunner, timeout, runTimeout time.Duration, concurrency int) *auditProofGate {
	return &auditProofGate{
		runner:      runner,
		confirmer:   &freshSandboxAuditProofConfirmer{runner: runner},
		timeout:     timeout,
		runTimeout:  runTimeout,
		concurrency: concurrency,
	}
}

// gateTestDiff is the unified diff that introduced the vulnerable line in
// gateTestJob's head content; reverse-applying it yields base content
// without the os.system call.
const gateTestDiff = "diff --git a/app.py b/app.py\n" +
	"--- a/app.py\n" +
	"+++ b/app.py\n" +
	"@@ -1,3 +1,4 @@\n" +
	" import os\n" +
	" def run(path):\n" +
	"     token = os.environ.get('TOKEN')\n" +
	"+    return os.system(path)\n"

func gateTestJob() ReviewJob {
	return ReviewJob{
		JobID: "job-1",
		Contents: []ReviewContentItem{{
			Path: "app.py",
			Content: "import os\n" +
				"def run(path):\n" +
				"    token = os.environ.get('TOKEN')\n" +
				"    return os.system(path)\n",
		}},
		DiffContext: gateTestDiff,
	}
}

// provenOnlyWhenVulnerable is a stub runner verdict function that proves the
// finding only when the staged app.py still contains the vulnerable line, so
// head runs prove and reconstructed-base runs do not.
func provenOnlyWhenVulnerable(_ context.Context, _ int, _ AuditFinding, files []ReviewContentItem, _ string) (auditProofRunOutcome, error) {
	for _, f := range files {
		if f.Path == "app.py" && strings.Contains(f.Content, "return os.system(path)") {
			return auditProofRunOutcome{Verdict: PocVerdictProven, ProbeCompleted: true, Language: "python", EvidenceHash: "abc123", DurationMS: 5}, nil
		}
	}
	return auditProofRunOutcome{Verdict: PocVerdictUnproven, Reason: "not_reproduced_on_base", ProbeCompleted: true, Language: "python", EvidenceHash: "def456", DurationMS: 5}, nil
}

func gateTestFinding(severity string) ReviewFinding {
	return ReviewFinding{
		Severity: severity,
		File:     "app.py",
		Line:     4,
		Title:    "Command injection in run endpoint /api/run with token auth",
		Evidence: "return os.system(path)",
	}
}

func TestAuditProofGateDefaultOnAndExplicitOffIsNoop(t *testing.T) {
	t.Setenv("MERGEVET_AUDIT_PROOF_GATE", "")
	gate := newAuditProofGateFromEnv()
	if gate == nil {
		t.Fatal("flag unset/empty must enable the gate by default")
	}
	if gate.timeout != 120*time.Second || gate.runTimeout != 30*time.Second || gate.concurrency != 4 {
		t.Fatalf("default timeouts/concurrency = %s/%s/%d; want 120s/30s/4", gate.timeout, gate.runTimeout, gate.concurrency)
	}
	runner := &stubProofRunner{}
	gate = &auditProofGate{runner: runner}
	// Explicitly disabled: nil gate apply is a byte-for-byte no-op.
	findings := []ReviewFinding{gateTestFinding("medium")}
	var nilGate *auditProofGate
	got := nilGate.apply(context.Background(), gateTestJob(), findings)
	if len(got) != 1 || got[0].ProofGate != nil || got[0].Scope != "" {
		t.Fatalf("nil gate must not mutate findings: %#v", got)
	}
	if runner.callCount() != 0 {
		t.Fatalf("runner calls = %d; want 0 when disabled", runner.callCount())
	}

	for _, raw := range []string{"0", "false", "off", "no", " OFF ", "False"} {
		t.Setenv("MERGEVET_AUDIT_PROOF_GATE", raw)
		if newAuditProofGateFromEnv() != nil {
			t.Fatalf("MERGEVET_AUDIT_PROOF_GATE=%q must disable the gate", raw)
		}
	}
	for _, raw := range []string{"1", "true", "yes", "on", ""} {
		t.Setenv("MERGEVET_AUDIT_PROOF_GATE", raw)
		if newAuditProofGateFromEnv() == nil {
			t.Fatalf("MERGEVET_AUDIT_PROOF_GATE=%q must enable the gate", raw)
		}
	}
}

func TestAuditProofGateLowAndIneligibleUntouched(t *testing.T) {
	runner := &stubProofRunner{}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	low := gateTestFinding("low")
	info := gateTestFinding("info")
	alreadyHardening := gateTestFinding("medium")
	alreadyHardening.Scope = findingScopeHardening
	auditScoped := gateTestFinding("high")
	auditScoped.Scope = findingScopeAudit
	findings := []ReviewFinding{low, info, alreadyHardening, auditScoped}
	got := gate.apply(context.Background(), gateTestJob(), findings)
	if runner.callCount() != 0 {
		t.Fatalf("runner calls = %d; want 0 for ineligible findings", runner.callCount())
	}
	for i, f := range got {
		if f.ProofGate != nil {
			t.Fatalf("finding %d must have no proof_gate: %#v", i, f.ProofGate)
		}
	}
	if got[0].Scope != "" || got[1].Scope != "" || got[2].Scope != findingScopeHardening || got[3].Scope != findingScopeAudit {
		t.Fatalf("ineligible scopes changed: %#v", got)
	}
}

func TestAuditProofGateProvenRequiresDifferentialAndConfirmation(t *testing.T) {
	runner := &stubProofRunner{fn: provenOnlyWhenVulnerable}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("medium")})
	if len(got) != 1 {
		t.Fatalf("findings len = %d", len(got))
	}
	f := got[0]
	if runner.callCount() != 3 {
		t.Fatalf("runner calls = %d; want 3 (head + base differential + fresh re-exploit confirmation)", runner.callCount())
	}
	if f.Scope != "" {
		t.Fatalf("proven finding scope = %q; want unchanged PR scope", f.Scope)
	}
	pg := f.ProofGate
	if pg == nil {
		t.Fatal("proven finding missing proof_gate")
	}
	if pg.Status != PocVerdictProven || pg.Verdict != PocVerdictProven || pg.Action != auditProofActionKept || !pg.Confirmed {
		t.Fatalf("proof_gate = %#v; want proven/confirmed/kept", pg)
	}
	if pg.Confirmation == nil || pg.Confirmation.Method != auditProofConfirmMethodFreshSandbox || pg.Confirmation.Status != PocVerdictProven {
		t.Fatalf("confirmation = %#v; want fresh_sandbox_reexploit proven", pg.Confirmation)
	}
	if pg.Differential == nil || pg.Differential.Status != auditProofDifferentialPassed ||
		pg.Differential.HeadVerdict != PocVerdictProven || pg.Differential.BaseVerdict != PocVerdictUnproven {
		t.Fatalf("differential = %#v; want passed head=proven base=unproven", pg.Differential)
	}
	if len(pg.ExplorationGraph) != 3 {
		t.Fatalf("exploration graph steps = %d; want 3", len(pg.ExplorationGraph))
	}
	if pg.ExplorationGraph[0].Kind != "proven" || pg.ExplorationGraph[0].Action != "sandbox_poc_primary" {
		t.Fatalf("primary step = %#v", pg.ExplorationGraph[0])
	}
	if pg.ExplorationGraph[1].Kind != "failed" || pg.ExplorationGraph[1].Action != "sandbox_poc_base" || pg.ExplorationGraph[1].Status != PocVerdictUnproven {
		t.Fatalf("base step = %#v; want failed/unproven sandbox_poc_base", pg.ExplorationGraph[1])
	}
	if pg.ExplorationGraph[2].Kind != "proven" || pg.ExplorationGraph[2].Action != "sandbox_poc_confirm" {
		t.Fatalf("confirm step = %#v", pg.ExplorationGraph[2])
	}
	// The base run staged reconstructed base content without the added line.
	baseInputs := runner.runInputs()[1]
	baseSeen := false
	for _, item := range baseInputs {
		if item.Path == "app.py" {
			baseSeen = true
			if strings.Contains(item.Content, "os.system") {
				t.Fatalf("base content still contains the added line: %q", item.Content)
			}
		}
	}
	if !baseSeen {
		t.Fatalf("base run inputs missing app.py: %#v", baseInputs)
	}
	for _, step := range pg.ExplorationGraph {
		if !strings.HasPrefix(step.EvidenceRef, "sandbox://proof/poc-") {
			t.Fatalf("step evidence_ref = %q; want sandbox://proof/...", step.EvidenceRef)
		}
	}
	ids := map[string]bool{}
	for _, n := range pg.AssetGraph.Nodes {
		ids[n.ID] = true
		if n.EvidenceRef == "" {
			t.Fatalf("asset node %q missing evidence_ref", n.ID)
		}
	}
	for _, want := range []string{"file:app.py", "function:run", "endpoint:/api/run", "auth_flow:token"} {
		if !ids[want] {
			t.Fatalf("asset graph missing node %q; nodes = %#v", want, ids)
		}
	}
	if pg.SuggestedPatch == nil || pg.SuggestedPatch.AutoMerge || pg.SuggestedPatch.Status != "not_generated" {
		t.Fatalf("suggested_patch = %#v; want not_generated, never auto-merge", pg.SuggestedPatch)
	}

	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	for _, key := range []string{`"proof_gate"`, `"asset_graph"`, `"exploration_graph"`, `"differential"`, `"confirmation"`, `"suggested_patch"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("finding JSON missing %s: %s", key, raw)
		}
	}
}

func TestAuditProofGateUnprovenDowngradesToHardening(t *testing.T) {
	runner := &stubProofRunner{fn: func(context.Context, int, AuditFinding, []ReviewContentItem, string) (auditProofRunOutcome, error) {
		return auditProofRunOutcome{Verdict: PocVerdictUnproven, Reason: "blocked_by_guard", ProbeCompleted: true, Language: "python", EvidenceHash: "deadbeef", DurationMS: 3}, nil
	}}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("high")})
	f := got[0]
	if f.Scope != findingScopeHardening {
		t.Fatalf("scope = %q; want %q", f.Scope, findingScopeHardening)
	}
	if runner.callCount() != 1 {
		t.Fatalf("runner calls = %d; want 1 (unproven needs no confirmation)", runner.callCount())
	}
	pg := f.ProofGate
	if pg == nil || pg.Status != PocVerdictUnproven || pg.Verdict != PocVerdictUnproven || pg.Action != auditProofActionDowngraded || pg.Confirmed {
		t.Fatalf("proof_gate = %#v; want unproven/downgraded", pg)
	}
	if len(pg.ExplorationGraph) != 1 || pg.ExplorationGraph[0].Kind != "failed" {
		t.Fatalf("exploration graph = %#v; want failed step", pg.ExplorationGraph)
	}
}

func TestAuditProofGateInconclusiveAndErrorDowngradeToAdvisory(t *testing.T) {
	cases := []struct {
		name       string
		outcome    auditProofRunOutcome
		err        error
		wantStatus string
	}{
		{
			name:       "inconclusive",
			outcome:    auditProofRunOutcome{Verdict: PocVerdictInconclusive, Reason: "module_import_error", ProbeCompleted: true, Language: "python"},
			wantStatus: PocVerdictInconclusive,
		},
		{
			name:       "sandbox_error",
			err:        errors.New("sandbox broker returned 503"),
			wantStatus: auditProofStatusError,
		},
		{
			name:       "probe_not_completed",
			outcome:    auditProofRunOutcome{Verdict: PocVerdictProven, ProbeCompleted: false},
			wantStatus: PocVerdictInconclusive,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &stubProofRunner{fn: func(context.Context, int, AuditFinding, []ReviewContentItem, string) (auditProofRunOutcome, error) {
				return tc.outcome, tc.err
			}}
			gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
			got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("medium")})
			f := got[0]
			if f.Scope != findingScopeHardening {
				t.Fatalf("inconclusive/error must downgrade to hardening, got scope %q", f.Scope)
			}
			pg := f.ProofGate
			if pg == nil {
				t.Fatal("missing proof_gate on downgraded finding")
			}
			if pg.Status != tc.wantStatus || pg.Action != auditProofActionDowngraded || pg.Verdict != PocVerdictInconclusive || pg.Confirmed {
				t.Fatalf("proof_gate = %#v; want status=%s downgraded inconclusive", pg, tc.wantStatus)
			}
			if len(pg.ExplorationGraph) != 1 || pg.ExplorationGraph[0].Kind != "tried" {
				t.Fatalf("exploration graph = %#v; want tried step", pg.ExplorationGraph)
			}
		})
	}
}

func TestAuditProofGateRunTimeoutDowngradesToAdvisory(t *testing.T) {
	runner := &stubProofRunner{fn: func(ctx context.Context, _ int, _ AuditFinding, _ []ReviewContentItem, _ string) (auditProofRunOutcome, error) {
		<-ctx.Done()
		return auditProofRunOutcome{}, ctx.Err()
	}}
	gate := newTestAuditProofGate(runner, 500*time.Millisecond, 30*time.Millisecond, 2)
	started := time.Now()
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("medium")})
	if elapsed := time.Since(started); elapsed > 400*time.Millisecond {
		t.Fatalf("run timeout took %s; want bounded by per-run timeout", elapsed)
	}
	f := got[0]
	if f.Scope != findingScopeHardening {
		t.Fatalf("timeout must downgrade to hardening, got scope %q", f.Scope)
	}
	if f.ProofGate == nil || f.ProofGate.Status != auditProofStatusTimeout || f.ProofGate.Action != auditProofActionDowngraded {
		t.Fatalf("proof_gate = %#v; want timeout downgraded", f.ProofGate)
	}
}

func TestAuditProofGateHardDeadlineDowngradesWithoutWaiting(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	runner := &stubProofRunner{fn: func(context.Context, int, AuditFinding, []ReviewContentItem, string) (auditProofRunOutcome, error) {
		<-release
		return auditProofRunOutcome{Verdict: PocVerdictUnproven, ProbeCompleted: true}, nil
	}}
	gate := newTestAuditProofGate(runner, 50*time.Millisecond, 5*time.Second, 2)
	started := time.Now()
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("medium"), gateTestFinding("high")})
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("hard gate timeout took %s; must return near the 50ms deadline", elapsed)
	}
	for i, f := range got {
		if f.Scope != findingScopeHardening {
			t.Fatalf("finding %d must downgrade to hardening on hard deadline, got scope %q", i, f.Scope)
		}
		if f.ProofGate == nil || f.ProofGate.Status != auditProofStatusTimeout || f.ProofGate.Action != auditProofActionDowngraded {
			t.Fatalf("finding %d proof_gate = %#v; want timeout downgraded", i, f.ProofGate)
		}
	}
}

func TestAuditProofGateConfirmationUnprovenDowngrades(t *testing.T) {
	headCalls := 0
	runner := &stubProofRunner{fn: func(ctx context.Context, call int, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error) {
		out, err := provenOnlyWhenVulnerable(ctx, call, finding, files, language)
		if out.Verdict == PocVerdictProven {
			headCalls++
			if headCalls > 1 {
				// Fresh re-exploit confirmation does not reproduce.
				return auditProofRunOutcome{Verdict: PocVerdictUnproven, Reason: "not_reproduced", ProbeCompleted: true}, nil
			}
		}
		return out, err
	}}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("high")})
	f := got[0]
	if f.Scope != findingScopeHardening {
		t.Fatalf("scope = %q; want hardening when re-exploit confirmation is unproven", f.Scope)
	}
	if f.ProofGate == nil || f.ProofGate.Status != PocVerdictUnproven || f.ProofGate.Action != auditProofActionDowngraded || f.ProofGate.Confirmed {
		t.Fatalf("proof_gate = %#v; want unproven downgraded, unconfirmed", f.ProofGate)
	}
	if len(f.ProofGate.ExplorationGraph) != 3 || f.ProofGate.ExplorationGraph[2].Kind != "failed" {
		t.Fatalf("exploration graph = %#v; want failed confirm step last", f.ProofGate.ExplorationGraph)
	}
}

func TestAuditProofGateConfirmationErrorDowngrades(t *testing.T) {
	headCalls := 0
	runner := &stubProofRunner{fn: func(ctx context.Context, call int, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error) {
		out, err := provenOnlyWhenVulnerable(ctx, call, finding, files, language)
		if out.Verdict == PocVerdictProven {
			headCalls++
			if headCalls > 1 {
				return auditProofRunOutcome{}, errors.New("confirmation sandbox crash")
			}
		}
		return out, err
	}}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("high")})
	f := got[0]
	if f.Scope != findingScopeHardening {
		t.Fatalf("scope = %q; want hardening on confirmation error", f.Scope)
	}
	if f.ProofGate == nil || f.ProofGate.Status != auditProofStatusError || f.ProofGate.Action != auditProofActionDowngraded || f.ProofGate.Confirmed {
		t.Fatalf("proof_gate = %#v; want error downgraded unconfirmed", f.ProofGate)
	}
	if f.ProofGate.Confirmation == nil || f.ProofGate.Confirmation.Status != auditProofStatusError {
		t.Fatalf("confirmation = %#v; want error status recorded", f.ProofGate.Confirmation)
	}
}

func TestAuditProofGateParallelSandboxRuns(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	runner := &stubProofRunner{
		onStart: func(call int) {
			n := inFlight.Add(1)
			for {
				cur := maxInFlight.Load()
				if n <= cur || maxInFlight.CompareAndSwap(cur, n) {
					break
				}
			}
		},
		fn: func(ctx context.Context, call int, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error) {
			select {
			case <-time.After(25 * time.Millisecond):
			case <-ctx.Done():
				inFlight.Add(-1)
				return auditProofRunOutcome{}, ctx.Err()
			}
			inFlight.Add(-1)
			return provenOnlyWhenVulnerable(ctx, call, finding, files, language)
		},
	}
	gate := newTestAuditProofGate(runner, 2*time.Second, time.Second, 3)
	findings := []ReviewFinding{gateTestFinding("medium"), gateTestFinding("medium"), gateTestFinding("medium")}
	started := time.Now()
	got := gate.apply(context.Background(), gateTestJob(), findings)
	elapsed := time.Since(started)
	if maxInFlight.Load() < 2 {
		t.Fatalf("max in-flight sandbox runs = %d; want parallel execution (>=2)", maxInFlight.Load())
	}
	// 3 findings x (head + base + confirm) x 25ms = 225ms sequential;
	// parallel should be well under that.
	if elapsed > 180*time.Millisecond {
		t.Fatalf("parallel gate took %s; expected concurrent execution", elapsed)
	}
	for i, f := range got {
		if f.ProofGate == nil || f.ProofGate.Status != PocVerdictProven {
			t.Fatalf("finding %d not proven: %#v", i, f.ProofGate)
		}
	}
}

func TestAuditProofGateSuggestedPatchRetest(t *testing.T) {
	const patchedContent = "import os\ndef run(path):\n    return 'safe'\n"
	runner := &stubProofRunner{fn: func(ctx context.Context, call int, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error) {
		for _, f := range files {
			if f.Path == "app.py" && strings.Contains(f.Content, "'safe'") {
				return auditProofRunOutcome{Verdict: PocVerdictUnproven, Reason: "patched_copy_blocks_exploit", ProbeCompleted: true}, nil
			}
		}
		return provenOnlyWhenVulnerable(ctx, call, finding, files, language)
	}}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	gate.patchSuggester = stubPatchSuggester{files: []ReviewContentItem{{Path: "app.py", Content: patchedContent}}}
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("high")})
	pg := got[0].ProofGate
	if pg == nil || pg.Status != PocVerdictProven || !pg.Confirmed {
		t.Fatalf("proof_gate = %#v; want proven", pg)
	}
	if pg.SuggestedPatch == nil || pg.SuggestedPatch.Status != "retested_passed" || pg.SuggestedPatch.AutoMerge {
		t.Fatalf("suggested_patch = %#v; want retested_passed and never auto-merge", pg.SuggestedPatch)
	}
	if pg.SuggestedPatch.Retest == nil || pg.SuggestedPatch.Retest.Status != auditProofStatusPassed || pg.SuggestedPatch.Retest.AfterVerdict != PocVerdictUnproven {
		t.Fatalf("retest = %#v; want passed with after=unproven", pg.SuggestedPatch.Retest)
	}
	// head + base differential + confirmation + patch retest = 4 runs
	if runner.callCount() != 4 {
		t.Fatalf("runner calls = %d; want 4", runner.callCount())
	}
	last := pg.ExplorationGraph[len(pg.ExplorationGraph)-1]
	if last.Action != "patch_retest" || last.Kind != "proven" || last.Status != auditProofStatusPassed {
		t.Fatalf("patch retest exploration step = %#v", last)
	}
	// patched content was applied to the sandbox input on the retest run
	inputs := runner.runInputs()
	patchedSeen := false
	for _, item := range inputs[3] {
		if item.Path == "app.py" && item.Content == patchedContent {
			patchedSeen = true
		}
	}
	if !patchedSeen {
		t.Fatalf("patch retest did not apply patched file content: %#v", inputs[3])
	}
}

type stubPatchSuggester struct {
	files []ReviewContentItem
}

func (s stubPatchSuggester) SuggestPatch(context.Context, ReviewFinding, []ReviewContentItem) (auditPatchCandidate, bool, error) {
	return auditPatchCandidate{Summary: "guard input", Source: "test", Files: s.files}, true, nil
}

func TestAuditProofGateSuggestedPatchStillVulnerableFailsRetest(t *testing.T) {
	runner := &stubProofRunner{fn: func(ctx context.Context, call int, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error) {
		for _, f := range files {
			if f.Path == "app.py" && strings.Contains(f.Content, "still vulnerable") {
				return auditProofRunOutcome{Verdict: PocVerdictProven, ProbeCompleted: true}, nil
			}
		}
		return provenOnlyWhenVulnerable(ctx, call, finding, files, language)
	}}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	gate.patchSuggester = stubPatchSuggester{files: []ReviewContentItem{{Path: "app.py", Content: "still vulnerable"}}}
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("high")})
	sp := got[0].ProofGate.SuggestedPatch
	if sp == nil || sp.Status != "retested_failed" || sp.Retest == nil || sp.Retest.Status != auditProofStatusFailed {
		t.Fatalf("suggested_patch = %#v; want retested_failed", sp)
	}
}

func TestBuildAuditAssetGraphEvidenceAndEdges(t *testing.T) {
	finding := ReviewFinding{
		Severity: "high",
		File:     "app.py",
		Line:     4,
		Title:    "Broken authorization on POST /api/items",
		Evidence: "return os.system(path)",
	}
	files := []ReviewContentItem{{Path: "app.py", Content: "import os\n@app.post('/api/items')\ndef handle(path):\n    session = os.environ.get('SESSION')\n    return os.system(path)\n"}}
	graph := buildAuditAssetGraph(finding, files)
	byID := map[string]AuditGraphNode{}
	for _, n := range graph.Nodes {
		byID[n.ID] = n
		if n.Kind == "" || n.Label == "" || n.EvidenceRef == "" {
			t.Fatalf("asset node missing required fields: %#v", n)
		}
	}
	for _, want := range []string{"file:app.py", "function:handle", "endpoint:POST /api/items", "auth_flow:authorization", "auth_flow:session"} {
		if _, ok := byID[want]; !ok {
			t.Fatalf("missing asset node %q; got %#v", want, byID)
		}
	}
	for _, e := range graph.Edges {
		if _, ok := byID[e.From]; !ok {
			t.Fatalf("edge from unknown node: %#v", e)
		}
		if _, ok := byID[e.To]; !ok {
			t.Fatalf("edge to unknown node: %#v", e)
		}
	}
}

func TestAuditProofGateEndToEndWithFakeSandbox(t *testing.T) {
	var sandboxRuns atomic.Int32
	canarySplitRe := regexp.MustCompile(`(?s)\\?"c_a\\?"\s*:\s*\\?"([^"\\]+)\\?"[^}]*?\\?"c_b\\?"\s*:\s*\\?"([^"\\]+)\\?"`)
	sockPath := startMockSandboxUnixServer(t, func(w http.ResponseWriter, r *http.Request) {
		sandboxRuns.Add(1)
		var runReq codingRunRequest
		if err := json.NewDecoder(r.Body).Decode(&runReq); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		var canary, target string
		for _, f := range runReq.Files {
			if f.Path == runReq.Entrypoint {
				if sm := canarySplitRe.FindStringSubmatch(f.Content); sm != nil {
					canary = sm[1] + sm[2]
				}
			}
			if f.Path == "app.py" {
				target = f.Content
			}
		}
		zero, ten := 0, 10
		if strings.Contains(target, "UNPROVEN_CASE") || !strings.Contains(target, "os.system") {
			writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
				ExitCode: &ten, Stdout: "VERIFORGE_POC_VERDICT:UNPROVEN:blocked_by_guard\n", DurationMs: 7,
			})
			return
		}
		writeJSON(w, http.StatusOK, sandboxBrokerRunResponse{
			ExitCode: &zero, Stdout: "VERIFORGE_POC_VERDICT:PROVEN:" + canary + "\n", DurationMs: 7,
		})
	})
	t.Setenv("MERGEVET_AUDIT_PROOF_GATE", "1")
	t.Setenv("MERGEVET_AUDIT_PROOF_GATE_TIMEOUT", "5s")
	t.Setenv("MERGEVET_AUDIT_PROOF_GATE_RUN_TIMEOUT", "3s")
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", sockPath)
	t.Setenv("VERIFORGE_BUGBANK_ENABLED", "false")

	runWorker := func(t *testing.T, content, title string) ReviewResult {
		t.Helper()
		ai := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var job ReviewJob
			_ = json.NewDecoder(r.Body).Decode(&job)
			writeJSON(w, http.StatusOK, aiAnalysisResponse{
				JobID:       job.JobID,
				Status:      string(StateCompleted),
				ModelStatus: "reviewed",
				Model:       "test-model",
				Findings: []aiFinding{{
					Severity:  "medium",
					File:      "app.py",
					Line:      2,
					Title:     title,
					Evidence:  "return os.system(path)",
					Validated: true,
				}},
			})
		}))
		defer ai.Close()
		o := NewOrchestrator(RetryPolicy{MaxAttempts: 3})
		job := ReviewJob{
			JobID: "job-1", Repository: "org/repo", CommitSHA: "abcdef1", Mode: "review",
			Contents:    []ReviewContentItem{{Path: "app.py", Content: content}},
			DiffContext: "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,3 @@\n import os\n def run(path):\n+    return os.system(path)\n",
		}
		if _, _, err := o.Submit(job, ""); err != nil {
			t.Fatal(err)
		}
		w := newReviewWorkerFromEnvWithTimeout(o, ai.URL+"/v1/analyze", time.Millisecond, 5*time.Second)
		if w.auditGate == nil {
			t.Fatal("flag ON must wire auditGate on the review worker")
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go w.run(ctx)
		result := waitForStatus(t, o, "job-1", StateCompleted)
		if len(result.Findings) != 1 {
			t.Fatalf("findings = %#v; want 1", result.Findings)
		}
		return result
	}

	provenContent := "import os\ndef run(path):\n    return os.system(path)\n"
	proven := runWorker(t, provenContent, "Command injection in run")
	pf := proven.Findings[0]
	if pf.ProofGate == nil || pf.ProofGate.Status != PocVerdictProven || !pf.ProofGate.Confirmed || pf.Scope != "" {
		t.Fatalf("proven finding = %#v / %#v", pf, pf.ProofGate)
	}
	// Static differential runs first in the sandbox, then the PoC
	// differential: static + head + base + confirm.
	if sandboxRuns.Load() != 4 {
		t.Fatalf("sandbox runs for proven finding = %d; want 4 (static differential + head + base differential + confirm)", sandboxRuns.Load())
	}
	if pf.ProofGate.RepoGuard == nil || pf.ProofGate.StaticDiff == nil {
		t.Fatalf("proven finding must carry repo_guard and static_differential metadata: %#v", pf.ProofGate)
	}
	if pf.ProofGate.Differential == nil || pf.ProofGate.Differential.Status != auditProofDifferentialPassed {
		t.Fatalf("proven finding differential = %#v; want passed", pf.ProofGate.Differential)
	}

	unprovenContent := "import os\ndef run(path):\n    # UNPROVEN_CASE\n    return os.system(path)\n"
	unproven := runWorker(t, unprovenContent, "Command injection in run")
	uf := unproven.Findings[0]
	if uf.ProofGate == nil || uf.ProofGate.Status != PocVerdictUnproven || uf.ProofGate.Action != auditProofActionDowngraded {
		t.Fatalf("unproven finding proof_gate = %#v", uf.ProofGate)
	}
	if uf.Scope != findingScopeHardening {
		t.Fatalf("unproven finding scope = %q; want %q (downgraded to hardening)", uf.Scope, findingScopeHardening)
	}
	if sandboxRuns.Load() != 5 {
		t.Fatalf("sandbox runs after unproven finding = %d; want 5 total (head PoC only for the unproven finding; its static differential is inconclusive without a sandbox run because base reconstruction fails)", sandboxRuns.Load())
	}
}

func TestAuditProofGateWorkerE2EFlagOffNoSandbox(t *testing.T) {
	var sandboxRuns atomic.Int32
	sockPath := startMockSandboxUnixServer(t, func(w http.ResponseWriter, r *http.Request) {
		sandboxRuns.Add(1)
		http.Error(w, "must not be called", http.StatusInternalServerError)
	})
	t.Setenv("MERGEVET_AUDIT_PROOF_GATE", "off")
	t.Setenv("VERIFORGE_CODING_SANDBOX_SOCKET", sockPath)
	t.Setenv("VERIFORGE_BUGBANK_ENABLED", "false")

	ai := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var job ReviewJob
		_ = json.NewDecoder(r.Body).Decode(&job)
		writeJSON(w, http.StatusOK, aiAnalysisResponse{
			JobID:       job.JobID,
			Status:      string(StateCompleted),
			ModelStatus: "reviewed",
			Model:       "test-model",
			Findings: []aiFinding{{
				Severity: "medium", File: "app.py", Line: 3,
				Title: "Command injection in run", Evidence: "return os.system(path)", Validated: true,
			}},
		})
	}))
	defer ai.Close()
	o := NewOrchestrator(RetryPolicy{MaxAttempts: 3})
	job := ReviewJob{
		JobID: "job-1", Repository: "org/repo", CommitSHA: "abcdef1", Mode: "review",
		Contents: []ReviewContentItem{{Path: "app.py", Content: "import os\ndef run(path):\n    return os.system(path)\n"}},
	}
	if _, _, err := o.Submit(job, ""); err != nil {
		t.Fatal(err)
	}
	w := newReviewWorkerFromEnvWithTimeout(o, ai.URL+"/v1/analyze", time.Millisecond, 5*time.Second)
	if w.auditGate != nil {
		t.Fatal("flag OFF must leave auditGate nil")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.run(ctx)
	result := waitForStatus(t, o, "job-1", StateCompleted)
	if len(result.Findings) != 1 || result.Findings[0].ProofGate != nil || result.Findings[0].Scope != "" {
		t.Fatalf("flag OFF changed findings: %#v", result.Findings)
	}
	if sandboxRuns.Load() != 0 {
		t.Fatalf("sandbox runs = %d; want 0 when flag OFF", sandboxRuns.Load())
	}
}

func TestAuditProofGateBaseAlsoProvenDowngrades(t *testing.T) {
	runner := &stubProofRunner{} // proves on head and base alike
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("high")})
	f := got[0]
	if f.Scope != findingScopeHardening {
		t.Fatalf("scope = %q; want hardening when base also reproduces (pre-existing)", f.Scope)
	}
	if runner.callCount() != 2 {
		t.Fatalf("runner calls = %d; want 2 (head + base, no confirmation)", runner.callCount())
	}
	pg := f.ProofGate
	if pg == nil || pg.Status != PocVerdictUnproven || pg.Action != auditProofActionDowngraded || pg.Confirmed {
		t.Fatalf("proof_gate = %#v; want unproven downgraded", pg)
	}
	if pg.Differential == nil || pg.Differential.Status != auditProofDifferentialFailed || pg.Differential.BaseVerdict != PocVerdictProven {
		t.Fatalf("differential = %#v; want failed base=proven", pg.Differential)
	}
}

func TestAuditProofGateBaseInconclusiveAndErrorDowngrade(t *testing.T) {
	cases := []struct {
		name       string
		baseFn     func() (auditProofRunOutcome, error)
		wantStatus string
	}{
		{"base_inconclusive", func() (auditProofRunOutcome, error) {
			return auditProofRunOutcome{Verdict: PocVerdictInconclusive, Reason: "module_import_error", ProbeCompleted: true}, nil
		}, PocVerdictInconclusive},
		{"base_error", func() (auditProofRunOutcome, error) {
			return auditProofRunOutcome{}, errors.New("sandbox broker returned 503")
		}, auditProofStatusError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &stubProofRunner{fn: func(ctx context.Context, call int, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error) {
				for _, f := range files {
					if f.Path == "app.py" && !strings.Contains(f.Content, "os.system") {
						return tc.baseFn()
					}
				}
				return provenOnlyWhenVulnerable(ctx, call, finding, files, language)
			}}
			gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
			got := gate.apply(context.Background(), gateTestJob(), []ReviewFinding{gateTestFinding("medium")})
			f := got[0]
			if f.Scope != findingScopeHardening {
				t.Fatalf("scope = %q; want hardening", f.Scope)
			}
			if f.ProofGate == nil || f.ProofGate.Status != tc.wantStatus || f.ProofGate.Action != auditProofActionDowngraded {
				t.Fatalf("proof_gate = %#v; want status=%s downgraded", f.ProofGate, tc.wantStatus)
			}
			if f.ProofGate.Differential == nil || f.ProofGate.Differential.Status != auditProofDifferentialInconclusive {
				t.Fatalf("differential = %#v; want inconclusive", f.ProofGate.Differential)
			}
			if runner.callCount() != 2 {
				t.Fatalf("runner calls = %d; want 2 (head + base, no confirmation)", runner.callCount())
			}
		})
	}
}

func TestAuditProofGateMissingDiffDowngradesAfterHeadProven(t *testing.T) {
	runner := &stubProofRunner{fn: provenOnlyWhenVulnerable}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	job := gateTestJob()
	job.DiffContext = ""
	got := gate.apply(context.Background(), job, []ReviewFinding{gateTestFinding("medium")})
	f := got[0]
	if f.Scope != findingScopeHardening {
		t.Fatalf("scope = %q; want hardening when base cannot be reconstructed", f.Scope)
	}
	if runner.callCount() != 1 {
		t.Fatalf("runner calls = %d; want 1 (head only)", runner.callCount())
	}
	if f.ProofGate == nil || f.ProofGate.Status != PocVerdictInconclusive || f.ProofGate.Action != auditProofActionDowngraded {
		t.Fatalf("proof_gate = %#v; want inconclusive downgraded", f.ProofGate)
	}
	if f.ProofGate.Differential == nil || f.ProofGate.Differential.Status != auditProofDifferentialInconclusive {
		t.Fatalf("differential = %#v; want inconclusive", f.ProofGate.Differential)
	}
}

func TestReconstructBaseFiles(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "app.py", Content: "import os\ndef run(path):\n    token = os.environ.get('TOKEN')\n    return os.system(path)\n"},
		{Path: "other.py", Content: "x = 1\n"},
	}
	finding := ReviewFinding{File: "app.py", Line: 4}
	base, err := reconstructBaseFiles(files, finding, gateTestDiff)
	if err != nil {
		t.Fatalf("reconstruct: %v", err)
	}
	if strings.Contains(base[0].Content, "os.system") || !strings.Contains(base[0].Content, "token") {
		t.Fatalf("base content = %q; want added line removed, context kept", base[0].Content)
	}
	if base[1].Content != "x = 1\n" {
		t.Fatalf("other file changed: %q", base[1].Content)
	}
	if strings.Contains(files[0].Content, "os.system") != true {
		t.Fatal("head files mutated by reconstruction")
	}

	// Windowed excerpt: hunk located by unique segment match, not position.
	windowed := []ReviewContentItem{{Path: "app.py", Content: "# excerpt\nimport os\ndef run(path):\n    token = os.environ.get('TOKEN')\n    return os.system(path)\n# end\n"}}
	base, err = reconstructBaseFiles(windowed, finding, gateTestDiff)
	if err != nil {
		t.Fatalf("windowed reconstruct: %v", err)
	}
	if strings.Contains(base[0].Content, "os.system") || !strings.Contains(base[0].Content, "# excerpt") {
		t.Fatalf("windowed base = %q", base[0].Content)
	}

	// Added file: base run omits it.
	addedDiff := "diff --git a/app.py b/app.py\n--- /dev/null\n+++ b/app.py\n@@ -0,0 +1,2 @@\n+import os\n+def run(path):\n"
	base, err = reconstructBaseFiles(files, finding, addedDiff)
	if err != nil {
		t.Fatalf("added-file reconstruct: %v", err)
	}
	if len(base) != 1 || base[0].Path != "other.py" {
		t.Fatalf("added-file base = %#v; want only other.py", base)
	}

	for name, diff := range map[string]string{
		"empty":         "",
		"not_unified":   "=== app.py ===\n@@ +4 @@\n-    return safe(path)\n",
		"wrong_file":    "diff --git a/nope.py b/nope.py\n--- a/nope.py\n+++ b/nope.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
		"hunk_mismatch": "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n import sys\n-    return safe(path)\n+    return os.system(path)\n",
		"truncated":     "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,3 +1,4 @@\n import os\n",
	} {
		if _, err := reconstructBaseFiles(files, finding, diff); err == nil {
			t.Fatalf("%s: reconstruction must fail closed", name)
		}
	}
}

func TestBuildBaseDiffSkipsTruncatedHunksAndQuotesPaths(t *testing.T) {
	truncated := parseUnifiedDiff("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,3 +1,4 @@\n import os\n")
	if got := buildBaseDiff(truncated); got != "" {
		t.Fatalf("truncated hunk must not render as a complete base diff: %q", got)
	}
	quoted := []diffFile{{
		oldPath: "src/a\tb.py",
		newPath: "src/a\tb.py",
		hunks: []openDiffHunk{{
			oldStart: 1, newStart: 1,
			lines: []string{" x = 1", "-y = 2", "+y = 3"},
		}},
	}}
	rendered := buildBaseDiff(quoted)
	reparsed := parseUnifiedDiff(rendered)
	if len(reparsed) != 1 || reparsed[0].newPath != "src/a\tb.py" || reparsed[0].oldPath != "src/a\tb.py" {
		t.Fatalf("quoted path round trip failed: rendered=%q reparsed=%#v", rendered, reparsed)
	}
	// The rendered diff reconstructs the base of the quoted-path file.
	files := []ReviewContentItem{{Path: "src/a\tb.py", Content: "x = 1\ny = 3\n"}}
	base, err := reconstructBaseFiles(files, ReviewFinding{File: "src/a\tb.py", Line: 2}, rendered)
	if err != nil {
		t.Fatalf("reconstruct quoted path: %v", err)
	}
	if base[0].Content != "x = 1\ny = 2\n" {
		t.Fatalf("quoted path base = %q", base[0].Content)
	}
}

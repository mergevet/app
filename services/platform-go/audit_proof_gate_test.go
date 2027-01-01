package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"sort"
	"strconv"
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

func proofDepTestMapFetcher(contents map[string]string) (proofDepFetchFunc, *[]string) {
	var requested []string
	return func(_ context.Context, repoPath string) (string, bool) {
		requested = append(requested, repoPath)
		content, ok := contents[repoPath]
		return content, ok
	}, &requested
}

func TestStageProofDependenciesTermSearchShapedTransitiveClosure(t *testing.T) {
	target := strings.Join([]string{
		"from __future__ import annotations",
		"from .ontology_fetch import fetch_terms",
		"from .ontology_release import release_version",
		"from .term_search_smn import search_smn",
		"from .text_safety import clean_text",
		"",
		"def search(index):",
		"    return index[0]",
		"",
	}, "\n")
	contents := map[string]string{
		"ontology_fetch.py":   "from .atomic_io import atomic_write_json\nAPI_KEY = 'test-value-9f8e7d6c5b4a'\n",
		"ontology_release.py": "def release_version():\n    return 1\n",
		"term_search_smn.py":  "def search_smn(q):\n    return [q]\n",
		"text_safety.py":      "def clean_text(s):\n    return s.strip()\n",
		"atomic_io.py":        "def atomic_write_json(p, v):\n    return None\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	files := []ReviewContentItem{{Path: "term_search.py", Content: target}}

	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"term_search.py"}, fetch, proofDepStageLimits{})

	if len(missing) != 0 {
		t.Fatalf("complete closure must not report missing modules, got %v", missing)
	}
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	for name := range contents {
		if _, ok := byPath[name]; !ok {
			t.Fatalf("missing staged closure module %s", name)
		}
	}
	if _, ok := byPath["atomic_io.py"]; !ok {
		t.Fatal("transitive sibling module atomic_io.py must be staged")
	}
	if _, ok := byPath["term_search.py"]; !ok {
		t.Fatal("target file must stay in the bundle")
	}
	if strings.Contains(byPath["ontology_fetch.py"], "test-value-9f8e7d6c5b4a") {
		t.Fatal("staged dependency content must be credential-masked")
	}
	for _, req := range *requested {
		if strings.HasSuffix(req, "__init__.py") {
			t.Fatalf("closure must prefer sibling modules without fetching __init__.py, requested %s", req)
		}
	}
}

func TestStageProofDependenciesTraversesAlreadyStagedSiblings(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "term_search.py", Content: "from .ontology_fetch import fetch_terms\n"},
		{Path: "ontology_fetch.py", Content: "from .atomic_io import atomic_write_json\n"},
	}
	fetch, requested := proofDepTestMapFetcher(map[string]string{
		"atomic_io.py": "def atomic_write_json(p, v):\n    return None\n",
	})
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"term_search.py"}, fetch, proofDepStageLimits{})
	if len(missing) != 0 {
		t.Fatalf("unexpected missing modules: %v", missing)
	}
	found := false
	for _, f := range out {
		if f.Path == "atomic_io.py" {
			found = true
		}
	}
	if !found {
		t.Fatal("imports of already staged siblings must be followed transitively")
	}
	for _, req := range *requested {
		if req == "ontology_fetch.py" {
			t.Fatal("already staged sibling must not be refetched")
		}
	}
}

func TestStageProofDependenciesNamesMissingModulesAndRespectsBounds(t *testing.T) {
	target := strings.Join([]string{
		"from .present import a",
		"from .absent import b",
		"from .huge import c",
		"from .extra1 import d",
		"from .extra2 import e",
		"",
	}, "\n")
	contents := map[string]string{
		"present.py": "a = 1\n",
		"huge.py":    strings.Repeat("x", 1500),
		"extra1.py":  "d = 1\n",
		"extra2.py":  "e = 1\n",
	}
	fetch, _ := proofDepTestMapFetcher(contents)
	files := []ReviewContentItem{{Path: "term_search.py", Content: target}}
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"term_search.py"}, fetch, proofDepStageLimits{
		MaxFiles:      2,
		MaxFileChars:  1000,
		MaxTotalChars: 100000,
	})
	names := missing["term_search.py"]
	joined := strings.Join(names, ",")
	for _, want := range []string{"absent", "huge"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing modules must name %s, got %v", want, names)
		}
	}
	if !strings.Contains(joined, "extra1") && !strings.Contains(joined, "extra2") {
		t.Fatalf("max files bound must report unstaged modules by name, got %v", names)
	}
	staged := 0
	for _, f := range out {
		if f.Path != "term_search.py" {
			staged++
		}
	}
	if staged > 2 {
		t.Fatalf("max files bound exceeded: staged %d dependency files", staged)
	}
}

func TestStageProofDependenciesSkipsUnfetchableJob(t *testing.T) {
	files := []ReviewContentItem{{Path: "term_search.py", Content: "from .ontology_fetch import fetch_terms\n"}}
	finding := ReviewFinding{File: "term_search.py", Title: "t"}
	for _, job := range []ReviewJob{
		{Repository: "external/diff", CommitSHA: "diff-abc123"},
		{Repository: "salmon-data-mobilization/metasalmonpy", CommitSHA: "not-a-commit-sha"},
		{Repository: "", CommitSHA: "04af1de3a508cb037a00712aed3e705b5e9d3211"},
	} {
		out, missing := stageProofDependencies(context.Background(), job, []ReviewFinding{finding}, files)
		if len(out) != len(files) || len(missing) != 0 {
			t.Fatalf("unfetchable job %+v must leave the bundle unchanged, got %d files, missing %v", job, len(out), missing)
		}
	}
}

func TestStageProofDependenciesSkipsUnsupportedTargetLanguages(t *testing.T) {
	files := []ReviewContentItem{{Path: "main.rb", Content: "def run; 1; end\n"}}
	fetch, requested := proofDepTestMapFetcher(map[string]string{})
	findings := []ReviewFinding{{File: "main.rb", Scope: findingScopeChanged, Severity: "high"}}
	targets := proofDepTargetPaths(findings, files)
	_, missing := stageProofDependenciesWithFetcher(context.Background(), files, targets, fetch, proofDepStageLimits{})
	if len(targets) != 0 || len(missing) != 0 || len(*requested) != 0 {
		t.Fatalf("unsupported target language must not trigger fetch, targets %v requested %v", targets, *requested)
	}
}

func TestStageProofDependenciesGoStagesNearestModuleManifests(t *testing.T) {
	files := []ReviewContentItem{{
		Path:    "svc/app/main.go",
		Content: "package main\n\nimport \"example.com/svc/app/internal/x\"\n\nfunc main() { _ = x.Value() }\n",
	}}
	contents := map[string]string{
		"go.mod":                  "module example.com/root\n\ngo 1.22\n",
		"go.sum":                  "root-lock\n",
		"svc/app/go.mod":          "module example.com/svc/app\n\ngo 1.22\n",
		"svc/app/go.sum":          "example.com/dep v1.0.0 h1:abc\n",
		"svc/app/internal/x/x.go": "package x\n\nfunc Value() int { return 1 }\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	findings := []ReviewFinding{{File: "svc/app/main.go", Scope: findingScopeChanged, Severity: "high"}}
	targets := proofDepTargetPaths(findings, files)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, targets, fetch, proofDepStageLimits{})
	if len(missing) != 0 {
		t.Fatalf("complete Go manifest closure must not report missing, got %v", missing)
	}
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	for _, want := range []string{"svc/app/go.mod", "svc/app/go.sum"} {
		if _, ok := byPath[want]; !ok {
			t.Fatalf("Go target must stage nearest %s, staged %v requested %v", want, keysOf(byPath), *requested)
		}
	}
	for _, unwanted := range []string{"go.mod", "go.sum"} {
		if _, ok := byPath[unwanted]; ok {
			t.Fatalf("Go target must not stage ancestor %s when a nearer go.mod exists", unwanted)
		}
	}
}

func TestStageProofDependenciesGoMissingAndOversizeManifestsNamed(t *testing.T) {
	files := []ReviewContentItem{{Path: "svc/app/main.go", Content: "package main\n\nfunc main() {}\n"}}
	contents := map[string]string{
		"svc/app/go.mod": strings.Repeat("m", 200),
		"svc/app/go.sum": strings.Repeat("s", 200),
	}
	fetch, _ := proofDepTestMapFetcher(contents)
	findings := []ReviewFinding{{File: "svc/app/main.go", Scope: findingScopeChanged, Severity: "high"}}
	targets := proofDepTargetPaths(findings, files)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, targets, fetch, proofDepStageLimits{
		MaxFiles:      20,
		MaxFileChars:  100,
		MaxTotalChars: 95000,
	})
	joined := strings.Join(missing["svc/app/main.go"], ",")
	if !strings.Contains(joined, "svc/app/go.mod") {
		t.Fatalf("oversize structural go.mod must be named missing, got %v", missing)
	}
	if strings.Contains(joined, "go.sum") {
		t.Fatalf("oversize lockfile go.sum must be skipped without downgrading, got %v", missing)
	}
	for _, f := range out {
		if strings.HasSuffix(f.Path, "go.mod") || strings.HasSuffix(f.Path, "go.sum") {
			t.Fatalf("oversize manifest %s must not be staged", f.Path)
		}
	}
}

func TestStageProofDependenciesRustStagesManifestsAndLocalModules(t *testing.T) {
	target := "mod helper;\nmod absent;\n\npub fn run() -> i32 {\n    helper::value()\n}\n"
	files := []ReviewContentItem{{Path: "crate/src/lib.rs", Content: target}}
	contents := map[string]string{
		"crate/Cargo.toml":    "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crate/Cargo.lock":    "# lockfile\n",
		"crate/src/helper.rs": "pub fn value() -> i32 { 1 }\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	findings := []ReviewFinding{{File: "crate/src/lib.rs", Scope: findingScopeChanged, Severity: "high"}}
	targets := proofDepTargetPaths(findings, files)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, targets, fetch, proofDepStageLimits{})
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	for _, want := range []string{"crate/Cargo.toml", "crate/Cargo.lock", "crate/src/helper.rs"} {
		if _, ok := byPath[want]; !ok {
			t.Fatalf("Rust target must stage %s, staged %v requested %v", want, keysOf(byPath), *requested)
		}
	}
	joined := strings.Join(missing["crate/src/lib.rs"], ",")
	if !strings.Contains(joined, "absent") {
		t.Fatalf("missing Rust local module must be named, got %v", missing)
	}
	if strings.Contains(joined, "helper") {
		t.Fatalf("staged Rust local module helper must not be reported missing, got %v", missing)
	}
}

func TestStageProofDependenciesNodeStagesManifestsAndRelativeImports(t *testing.T) {
	target := "import { compute } from \"./util\";\nimport { gone } from \"./nope\";\n\nexport const out = compute() + gone;\n"
	files := []ReviewContentItem{{Path: "web/src/app.ts", Content: target}}
	contents := map[string]string{
		"web/package.json":      "{\"name\":\"web\",\"dependencies\":{\"left-pad\":\"1.3.0\"}}\n",
		"web/package-lock.json": "{\"lockfileVersion\":3}\n",
		"web/src/util.ts":       "export function compute(): number { return 1; }\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	findings := []ReviewFinding{{File: "web/src/app.ts", Scope: findingScopeChanged, Severity: "high"}}
	targets := proofDepTargetPaths(findings, files)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, targets, fetch, proofDepStageLimits{})
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	for _, want := range []string{"web/package.json", "web/package-lock.json", "web/src/util.ts"} {
		if _, ok := byPath[want]; !ok {
			t.Fatalf("Node target must stage %s, staged %v requested %v", want, keysOf(byPath), *requested)
		}
	}
	joined := strings.Join(missing["web/src/app.ts"], ",")
	if !strings.Contains(joined, "nope") {
		t.Fatalf("missing Node relative import must be named, got %v", missing)
	}
	if strings.Contains(joined, "util") {
		t.Fatalf("staged Node util must not be reported missing, got %v", missing)
	}
}

func keysOf(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestStageProofDependenciesStopsAtRejectedNearestManifest(t *testing.T) {
	files := []ReviewContentItem{{Path: "svc/app/main.go", Content: "package main\n\nfunc main() {}\n"}}
	contents := map[string]string{
		"svc/app/go.mod": strings.Repeat("m", 200),
		"svc/app/go.sum": "small lock\n",
		"go.mod":         "module example.com/root\n\ngo 1.22\n",
		"go.sum":         "root lock\n",
	}
	fetch, _ := proofDepTestMapFetcher(contents)
	findings := []ReviewFinding{{File: "svc/app/main.go", Scope: findingScopeChanged, Severity: "high"}}
	targets := proofDepTargetPaths(findings, files)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, targets, fetch, proofDepStageLimits{
		MaxFiles:      20,
		MaxFileChars:  100,
		MaxTotalChars: 95000,
	})
	joined := strings.Join(missing["svc/app/main.go"], ",")
	if !strings.Contains(joined, "svc/app/go.mod") {
		t.Fatalf("oversize nearest go.mod must be named missing, got %v", missing)
	}
	for _, f := range out {
		if f.Path == "go.mod" || f.Path == "go.sum" {
			t.Fatalf("ancestor manifest %s must not be staged past a nearer rejected go.mod", f.Path)
		}
	}
	if _, ok := func() (string, bool) {
		for _, f := range out {
			if f.Path == "svc/app/go.sum" {
				return f.Content, true
			}
		}
		return "", false
	}(); !ok {
		t.Fatalf("lockfile beside the rejected nearest go.mod is still stageable")
	}
}

func TestStageProofDependenciesRejectedManifestStopsEveryTarget(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "svc/app/main.go", Content: "package main\n\nfunc main() {}\n"},
		{Path: "svc/app/util.go", Content: "package main\n\nfunc util() {}\n"},
	}
	contents := map[string]string{
		"svc/app/go.mod": strings.Repeat("m", 200),
		"svc/app/go.sum": "small lock\n",
		"go.mod":         "module example.com/root\n\ngo 1.22\n",
		"go.sum":         "root lock\n",
	}
	fetch, _ := proofDepTestMapFetcher(contents)
	findings := []ReviewFinding{
		{File: "svc/app/main.go", Scope: findingScopeChanged, Severity: "high"},
		{File: "svc/app/util.go", Scope: findingScopeChanged, Severity: "high"},
	}
	targets := proofDepTargetPaths(findings, files)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, targets, fetch, proofDepStageLimits{
		MaxFiles:      20,
		MaxFileChars:  100,
		MaxTotalChars: 95000,
	})
	for _, target := range []string{"svc/app/main.go", "svc/app/util.go"} {
		if joined := strings.Join(missing[target], ","); !strings.Contains(joined, "svc/app/go.mod") {
			t.Fatalf("oversize nearest go.mod must be named missing for %s, got %v", target, missing)
		}
	}
	for _, f := range out {
		if f.Path == "go.mod" || f.Path == "go.sum" {
			t.Fatalf("ancestor manifest %s must not be staged past the rejected nearest go.mod", f.Path)
		}
	}
}

func TestStageProofDependenciesRustStagesWorkspaceManifestForInheritedEdition(t *testing.T) {
	files := []ReviewContentItem{{Path: "svc/crate/src/lib.rs", Content: "pub fn run() -> i32 { 1 }\n"}}
	contents := map[string]string{
		"svc/crate/Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
		"Cargo.toml":           "[workspace]\nmembers = [\"svc/crate\"]\n\n[workspace.package]\nedition = \"2021\"\n",
		"Cargo.lock":           "# workspace lock\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	findings := []ReviewFinding{{File: "svc/crate/src/lib.rs", Scope: findingScopeChanged, Severity: "high"}}
	targets := proofDepTargetPaths(findings, files)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, targets, fetch, proofDepStageLimits{})
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	for _, want := range []string{"svc/crate/Cargo.toml", "Cargo.toml", "Cargo.lock"} {
		if _, ok := byPath[want]; !ok {
			t.Fatalf("inherited-edition Rust target must stage %s, staged %v requested %v", want, keysOf(byPath), *requested)
		}
	}
	if len(missing) != 0 {
		t.Fatalf("complete workspace manifest closure must not report missing, got %v", missing)
	}
	edition := pocRustTargetEdition("svc/crate/src/lib.rs", out)
	if edition != "2021" {
		t.Fatalf("inherited edition from staged workspace manifest = %q, want 2021", edition)
	}
}

func TestApplyMissingProofDependencyOutcomeNeverLeavesUnproven(t *testing.T) {
	finding := ReviewFinding{File: "term_search.py", Scope: findingScopeChanged, Title: "t"}
	meta := AuditProofGate{
		Status:  PocVerdictUnproven,
		Verdict: PocVerdictUnproven,
		Reason:  "PoC ran but did not reproduce the claimed harm",
	}
	outFinding, outMeta := applyMissingProofDependencyOutcome(finding, meta, []string{"ontology_fetch", "text_safety"})
	if outMeta.Verdict != PocVerdictInconclusive || outMeta.Status != PocVerdictInconclusive {
		t.Fatalf("missing deps must downgrade unproven to inconclusive, got %+v", outMeta)
	}
	if outMeta.Action != auditProofActionDowngraded || outMeta.Confirmed {
		t.Fatalf("missing deps outcome must be downgraded and unconfirmed, got %+v", outMeta)
	}
	if outFinding.Scope != findingScopeHardening {
		t.Fatalf("missing deps finding must leave the strict channel, got scope %q", outFinding.Scope)
	}
	for _, name := range []string{"ontology_fetch", "text_safety"} {
		if !strings.Contains(outMeta.Reason, name) {
			t.Fatalf("proof reason must name missing module %s, got %q", name, outMeta.Reason)
		}
	}
	if !strings.Contains(outMeta.Reason, "did not reproduce") {
		t.Fatalf("proof reason must keep the underlying detail, got %q", outMeta.Reason)
	}
}

func TestApplyMissingProofDependencyOutcomeKeepsProven(t *testing.T) {
	finding := ReviewFinding{File: "term_search.py", Scope: findingScopeChanged}
	meta := AuditProofGate{Status: PocVerdictProven, Verdict: PocVerdictProven, Reason: "PoC proved the harm"}
	outFinding, outMeta := applyMissingProofDependencyOutcome(finding, meta, []string{"text_safety"})
	if outMeta.Verdict != PocVerdictProven || outFinding.Scope != findingScopeChanged {
		t.Fatalf("an observed proof stays proven even when an unused module could not be staged: %+v", outMeta)
	}
	if strings.Contains(outMeta.Reason, "text_safety") {
		t.Fatalf("proven reason must not claim a staging gap, got %q", outMeta.Reason)
	}
}

func TestApplyMissingProofDependencyOutcomeLeadsInconclusiveReason(t *testing.T) {
	finding := ReviewFinding{File: "term_search.py"}
	long := strings.Repeat("detail ", 60)
	meta := AuditProofGate{Status: PocVerdictInconclusive, Verdict: PocVerdictInconclusive, Reason: long}
	_, outMeta := applyMissingProofDependencyOutcome(finding, meta, []string{"ontology_fetch"})
	if !strings.HasPrefix(outMeta.Reason, "missing repo-internal dependency module(s) not staged: ontology_fetch") {
		t.Fatalf("missing module names must lead the proof reason, got %q", outMeta.Reason)
	}
	if len(outMeta.ExplorationGraph) == 0 || outMeta.ExplorationGraph[len(outMeta.ExplorationGraph)-1].Action != "dependency_staging" {
		t.Fatalf("missing dependency staging must be recorded in the exploration graph, got %+v", outMeta.ExplorationGraph)
	}
}

func TestStageProofDependenciesReplacesWindowedTargetWithFullHead(t *testing.T) {
	windowed := "import os\n" + formatOmissionMarker(2, 40) + "\n"
	full := "import os\nfrom .helper import fetch_terms\n\ndef search(index):\n    return fetch_terms(index)\n"
	contents := map[string]string{
		"term_search.py": full,
		"helper.py":      "def fetch_terms(index):\n    return index\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	files := []ReviewContentItem{{Path: "term_search.py", Content: windowed}}

	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"term_search.py"}, fetch, proofDepStageLimits{})
	if len(missing) != 0 {
		t.Fatalf("windowed target with complete closure must not report missing modules, got %v", missing)
	}
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	if byPath["term_search.py"] != full {
		t.Fatalf("windowed target must be replaced with the full head file, got %q", byPath["term_search.py"])
	}
	if !strings.Contains(byPath["helper.py"], "def fetch_terms") {
		t.Fatalf("dependency import hidden by the window must be staged from the full head, got %q", byPath["helper.py"])
	}
	if len(*requested) == 0 || (*requested)[0] != "term_search.py" {
		t.Fatalf("first fetch must be the full head target, requested %v", *requested)
	}
}

func TestAuditProofGateEndToEndStagesWindowedTargetDependencyClosure(t *testing.T) {
	headFull := "import os\n" +
		"from .helper import fetch_terms\n" +
		"\n" +
		"def search(index):\n" +
		"    token = os.environ.get('TOKEN')\n" +
		"    return os.system(index)\n"
	windowed := "import os\n" + formatOmissionMarker(2, 6) + "\n"
	diff := "diff --git a/term_search.py b/term_search.py\n" +
		"--- a/term_search.py\n" +
		"+++ b/term_search.py\n" +
		"@@ -1,5 +1,6 @@\n" +
		" import os\n" +
		" from .helper import fetch_terms\n" +
		" \n" +
		" def search(index):\n" +
		"     token = os.environ.get('TOKEN')\n" +
		"+    return os.system(index)\n"
	contents := map[string]string{
		"term_search.py": headFull,
		"helper.py":      "def fetch_terms(index):\n    return index\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	runner := &stubProofRunner{fn: func(_ context.Context, _ int, _ AuditFinding, files []ReviewContentItem, _ string) (auditProofRunOutcome, error) {
		var target, helper string
		for _, f := range files {
			switch f.Path {
			case "term_search.py":
				target = f.Content
			case "helper.py":
				helper = f.Content
			}
		}
		if hasOmissionMarkers(target) || helper == "" {
			return auditProofRunOutcome{Verdict: PocVerdictInconclusive, Reason: "module_import_error", ProbeCompleted: true, Language: "python"}, nil
		}
		if strings.Contains(target, "return os.system(index)") && strings.Contains(helper, "def fetch_terms") {
			return auditProofRunOutcome{Verdict: PocVerdictProven, ProbeCompleted: true, Language: "python", EvidenceHash: "abc123", DurationMS: 5}, nil
		}
		return auditProofRunOutcome{Verdict: PocVerdictUnproven, Reason: "not_reproduced_on_base", ProbeCompleted: true, Language: "python", EvidenceHash: "def456", DurationMS: 5}, nil
	}}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	gate.depFetch = fetch
	job := ReviewJob{
		JobID: "job-1", Repository: "org/repo",
		CommitSHA:   "abcdef1234567890abcdef1234567890abcdef12",
		Contents:    []ReviewContentItem{{Path: "term_search.py", Content: windowed}},
		DiffContext: diff,
	}
	finding := ReviewFinding{
		Severity: "medium",
		File:     "term_search.py",
		Line:     6,
		Title:    "Command injection in search",
		Evidence: "return os.system(index)",
	}

	got := gate.apply(context.Background(), job, []ReviewFinding{finding})
	f := got[0]
	pg := f.ProofGate
	if pg == nil || pg.Status != PocVerdictProven || !pg.Confirmed || pg.Action != auditProofActionKept || f.Scope != "" {
		t.Fatalf("staged windowed target finding = %#v / %#v; want proven/confirmed/kept", f, pg)
	}
	if strings.Contains(pg.Reason, "missing repo-internal dependency") {
		t.Fatalf("staged closure must not report missing dependencies: %q", pg.Reason)
	}
	inputs := runner.runInputs()
	if len(inputs) < 2 {
		t.Fatalf("runner calls = %d; want head + base differential + confirm", len(inputs))
	}
	for _, call := range inputs {
		for _, item := range call {
			if item.Path == "term_search.py" && hasOmissionMarkers(item.Content) {
				t.Fatalf("windowed target reached the sandbox without its full head: %q", item.Content)
			}
			if item.Path == "helper.py" && !strings.Contains(item.Content, "def fetch_terms") {
				t.Fatalf("staged helper.py content = %q", item.Content)
			}
		}
	}
	seenHelper := false
	for _, item := range inputs[0] {
		if item.Path == "helper.py" {
			seenHelper = true
		}
	}
	if !seenHelper {
		t.Fatalf("head sandbox call missing staged helper.py: %#v", inputs[0])
	}
	if len(*requested) == 0 || (*requested)[0] != "term_search.py" {
		t.Fatalf("first fetch must be the windowed target full head, requested %v", *requested)
	}
}

func TestAuditProofGateEndToEndUnstagedDependencyStaysInconclusiveNamed(t *testing.T) {
	headFull := "from .helper import fetch_terms\n\ndef search(index):\n    return os.system(index)\n"
	windowed := "from .helper import fetch_terms\n" + formatOmissionMarker(2, 4) + "\n"
	contents := map[string]string{"term_search.py": headFull}
	fetch, _ := proofDepTestMapFetcher(contents)
	runner := &stubProofRunner{fn: func(_ context.Context, _ int, _ AuditFinding, files []ReviewContentItem, _ string) (auditProofRunOutcome, error) {
		for _, f := range files {
			if f.Path == "helper.py" {
				return auditProofRunOutcome{Verdict: PocVerdictProven, ProbeCompleted: true, Language: "python"}, nil
			}
		}
		// Simulate a probe that could not load the repo-internal import and
		// reported it as a plain non-reproduction instead of an import error.
		return auditProofRunOutcome{Verdict: PocVerdictUnproven, Reason: "not_reproduced", ProbeCompleted: true, Language: "python"}, nil
	}}
	gate := newTestAuditProofGate(runner, time.Second, time.Second, 2)
	gate.depFetch = fetch
	job := ReviewJob{
		JobID: "job-1", Repository: "org/repo",
		CommitSHA:   "abcdef1234567890abcdef1234567890abcdef12",
		Contents:    []ReviewContentItem{{Path: "term_search.py", Content: windowed}},
		DiffContext: "diff --git a/term_search.py b/term_search.py\n--- a/term_search.py\n+++ b/term_search.py\n@@ -1,3 +1,4 @@\n from .helper import fetch_terms\n \n def search(index):\n+    return os.system(index)\n",
	}
	finding := ReviewFinding{
		Severity: "medium",
		File:     "term_search.py",
		Line:     4,
		Title:    "Command injection in search",
		Evidence: "return os.system(index)",
	}

	got := gate.apply(context.Background(), job, []ReviewFinding{finding})
	f := got[0]
	pg := f.ProofGate
	if pg == nil || pg.Status != PocVerdictInconclusive || pg.Verdict != PocVerdictInconclusive || pg.Action != auditProofActionDowngraded || pg.Confirmed {
		t.Fatalf("unstaged dependency finding = %#v / %#v; want inconclusive downgraded", f, pg)
	}
	if f.Scope != findingScopeHardening {
		t.Fatalf("unstaged dependency scope = %q; want %q", f.Scope, findingScopeHardening)
	}
	if !strings.Contains(pg.Reason, "helper") {
		t.Fatalf("inconclusive reason must name the missing module helper, got %q", pg.Reason)
	}
	if len(pg.ExplorationGraph) == 0 || pg.ExplorationGraph[len(pg.ExplorationGraph)-1].Action != "dependency_staging" {
		t.Fatalf("missing dependency staging must be recorded in the exploration graph, got %+v", pg.ExplorationGraph)
	}
}

func TestStageProofDependenciesReplacesWindowedStagedSiblingWithFullHead(t *testing.T) {
	windowed := "from .atomic_io import write\n" + formatOmissionMarker(2, 30) + "\n"
	full := "from .atomic_io import write\n\ndef fetch_terms(q):\n    return write(q)\n"
	contents := map[string]string{
		"ontology_fetch.py": full,
		"atomic_io.py":      "def write(q):\n    return q\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	files := []ReviewContentItem{
		{Path: "term_search.py", Content: "from .ontology_fetch import fetch_terms\n"},
		{Path: "ontology_fetch.py", Content: windowed},
	}
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"term_search.py"}, fetch, proofDepStageLimits{})
	if len(missing) != 0 {
		t.Fatalf("windowed staged sibling with complete closure must not report missing modules, got %v", missing)
	}
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	if byPath["ontology_fetch.py"] != full {
		t.Fatalf("windowed staged sibling must be replaced with full head, got %q", byPath["ontology_fetch.py"])
	}
	if _, ok := byPath["atomic_io.py"]; !ok {
		t.Fatal("imports hidden by the windowed sibling must be staged from its full head")
	}
	if len(*requested) == 0 || (*requested)[0] != "ontology_fetch.py" {
		t.Fatalf("windowed staged sibling must be fetched first, requested %v", *requested)
	}
}

func TestStageProofDependenciesNamesWindowedSiblingWhenFullHeadUnavailable(t *testing.T) {
	windowed := "from .atomic_io import write\n" + formatOmissionMarker(2, 30) + "\n"
	fetch, _ := proofDepTestMapFetcher(map[string]string{})
	files := []ReviewContentItem{
		{Path: "term_search.py", Content: "from .ontology_fetch import fetch_terms\n"},
		{Path: "ontology_fetch.py", Content: windowed},
	}
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"term_search.py"}, fetch, proofDepStageLimits{})
	if !strings.Contains(strings.Join(missing["term_search.py"], ","), "ontology_fetch") {
		t.Fatalf("windowed sibling whose full head cannot be fetched must be named missing, got %v", missing)
	}
	for _, f := range out {
		if f.Path == "ontology_fetch.py" && f.Content != windowed {
			t.Fatalf("unstaged windowed sibling must stay unchanged, got %q", f.Content)
		}
	}
}

func TestStageProofDependenciesIncludesStagedAncestorInitModules(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "pkg/__init__.py", Content: "from .bootstrap import boot\n"},
		{Path: "pkg/sub/__init__.py", Content: "from .settings import config\n"},
		{Path: "pkg/sub/target.py", Content: "from .helper import run\n"},
	}
	contents := map[string]string{
		"pkg/bootstrap.py":    "boot = 1\n",
		"pkg/sub/settings.py": "config = 1\n",
		"pkg/sub/helper.py":   "def run():\n    return 1\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"pkg/sub/target.py"}, fetch, proofDepStageLimits{})
	if len(missing) != 0 {
		t.Fatalf("staged ancestor __init__ closure must not report missing modules, got %v", missing)
	}
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	for _, want := range []string{"pkg/bootstrap.py", "pkg/sub/settings.py", "pkg/sub/helper.py"} {
		if _, ok := byPath[want]; !ok {
			t.Fatalf("ancestor __init__ import %s must be staged, got %v", want, byPath)
		}
	}
	for _, req := range *requested {
		if strings.HasSuffix(req, "__init__.py") {
			t.Fatalf("staged ancestor __init__ must not be refetched, requested %s", req)
		}
	}
}

func TestStageProofDependenciesNamesMissingImportFromStagedAncestorInit(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "pkg/__init__.py", Content: "from .absent_boot import boot\n"},
		{Path: "pkg/target.py", Content: "value = 1\n"},
	}
	fetch, _ := proofDepTestMapFetcher(map[string]string{})
	_, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"pkg/target.py"}, fetch, proofDepStageLimits{})
	if !strings.Contains(strings.Join(missing["pkg/target.py"], ","), "absent_boot") {
		t.Fatalf("missing import in a staged parent __init__ must be named, got %v", missing)
	}
}

func TestStageProofDependenciesBudgetCountsTargetAndReplacement(t *testing.T) {
	windowed := "from .helper import run\n" + formatOmissionMarker(2, 40) + "\n"
	full := "from .helper import run\n" + strings.Repeat("# padding\n", 120)
	contents := map[string]string{
		"term_search.py": full,
		"helper.py":      "def run():\n    return 1\n",
	}
	fetch, _ := proofDepTestMapFetcher(contents)
	files := []ReviewContentItem{{Path: "term_search.py", Content: windowed}}
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"term_search.py"}, fetch, proofDepStageLimits{
		MaxFiles:      20,
		MaxFileChars:  95000,
		MaxTotalChars: 500,
	})
	if !strings.Contains(strings.Join(missing["term_search.py"], ","), "term_search.py") {
		t.Fatalf("over-budget target replacement must be reported missing, got %v", missing)
	}
	for _, f := range out {
		if f.Path == "term_search.py" && f.Content != windowed {
			t.Fatalf("over-budget replacement must leave the windowed target unchanged, got %q", f.Content)
		}
		if f.Path == "helper.py" {
			t.Fatalf("over-budget replacement must not stage further deps into the sandbox bundle")
		}
	}
}

func TestApplyMissingProofDependencyOutcomeKeepsIndependentRefutation(t *testing.T) {
	finding := ReviewFinding{File: "term_search.py", Scope: findingScopeChanged}
	cases := []AuditProofGate{
		{
			Status: PocVerdictUnproven, Verdict: PocVerdictUnproven, Reason: "refuted by repo guard",
			Action: auditProofActionDowngraded, RepoGuard: &RepoGuardResult{Status: repoGuardStatusRefuted},
		},
		{
			Status: PocVerdictUnproven, Verdict: PocVerdictUnproven, Reason: "base also vulnerable",
			Action: auditProofActionDowngraded, Differential: &AuditProofDifferential{Status: auditProofDifferentialFailed},
		},
	}
	for _, meta := range cases {
		outFinding, outMeta := applyMissingProofDependencyOutcome(finding, meta, []string{"ontology_fetch"})
		if outMeta.Status != PocVerdictUnproven || outMeta.Verdict != PocVerdictUnproven {
			t.Fatalf("independent refutation must keep its unproven verdict, got %+v", outMeta)
		}
		if outMeta.Reason != meta.Reason || strings.Contains(outMeta.Reason, "ontology_fetch") {
			t.Fatalf("independent refutation reason must stay unchanged, got %q", outMeta.Reason)
		}
		if outFinding.Scope != findingScopeChanged {
			t.Fatalf("independent refutation must stay in its scope, got %q", outFinding.Scope)
		}
	}
}

func TestStageProofDependenciesFetchesExistingAncestorInitModules(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "pkg/target.py", Content: "from .helper import run\n"},
		{Path: "pkg/helper.py", Content: "def run():\n    return 1\n"},
	}
	contents := map[string]string{
		"pkg/__init__.py": "from .setup import ready\n",
		"pkg/setup.py":    "ready = True\n",
	}
	fetch, requested := proofDepTestMapFetcher(contents)
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"pkg/target.py"}, fetch, proofDepStageLimits{})
	if len(missing) != 0 {
		t.Fatalf("existing ancestor __init__ closure must not report missing modules, got %v", missing)
	}
	byPath := make(map[string]string, len(out))
	for _, f := range out {
		byPath[f.Path] = f.Content
	}
	if !strings.Contains(byPath["pkg/__init__.py"], "from .setup import ready") {
		t.Fatalf("unstaged existing pkg/__init__.py must be fetched and staged, got %q", byPath["pkg/__init__.py"])
	}
	if !strings.Contains(byPath["pkg/setup.py"], "ready = True") {
		t.Fatalf("imports of the fetched ancestor __init__ must be staged, got %q", byPath["pkg/setup.py"])
	}
	foundInit := false
	for _, req := range *requested {
		if req == "pkg/__init__.py" {
			foundInit = true
		}
	}
	if !foundInit {
		t.Fatalf("ancestor __init__ fetch must be attempted, requested %v", *requested)
	}
}

func TestStageProofDependenciesAllowsNamespacePackageWithoutInit(t *testing.T) {
	files := []ReviewContentItem{{Path: "pkg/target.py", Content: "value = 1\n"}}
	fetch, requested := proofDepTestMapFetcher(map[string]string{})
	_, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"pkg/target.py"}, fetch, proofDepStageLimits{})
	if len(missing) != 0 {
		t.Fatalf("absent ancestor __init__ is a namespace package and must not be named missing, got %v", missing)
	}
	foundInit := false
	for _, req := range *requested {
		if req == "pkg/__init__.py" {
			foundInit = true
		}
	}
	if !foundInit {
		t.Fatalf("ancestor __init__ lookup must be attempted once, requested %v", *requested)
	}
}

func TestStageProofDependenciesCountsStagedSiblingsInBudget(t *testing.T) {
	target := "from .sib import a\n"
	sib := "from .helper import b\n" + strings.Repeat("#", 40)
	files := []ReviewContentItem{
		{Path: "target.py", Content: target},
		{Path: "sib.py", Content: sib},
	}
	helper := "b = 1\n" + strings.Repeat("#", 60)
	fetch, _ := proofDepTestMapFetcher(map[string]string{"helper.py": helper})
	limit := len(target) + len(sib) + 10
	out, missing := stageProofDependenciesWithFetcher(context.Background(), files, []string{"target.py"}, fetch, proofDepStageLimits{
		MaxFiles:      20,
		MaxFileChars:  95000,
		MaxTotalChars: limit,
	})
	if !strings.Contains(strings.Join(missing["target.py"], ","), "helper") {
		t.Fatalf("fetched dep exceeding bundle budget with staged sibling must be named missing, got %v", missing)
	}
	for _, f := range out {
		if f.Path == "helper.py" {
			t.Fatalf("dep over budget (%d + %d + %d > %d) must not be staged", len(target), len(sib), len(helper), limit)
		}
	}
}

const proofDepCacheTestCommit = "1111111111111111111111111111111111111111"

var proofDepCacheTestExpectedProbes = []string{"requirements.txt", "poetry.lock", "uv.lock", "Pipfile.lock"}

var proofDepCacheTestRepoSeq atomic.Uint64

func proofDepCacheTestRepo(name string) string {
	return "cachetest/" + name + "-" + strconv.FormatUint(proofDepCacheTestRepoSeq.Add(1), 10)
}

const proofDepCacheTestTarget = "import os\n" +
	"from .helper import fetch_terms\n" +
	"from .missing_dep import gone\n" +
	"\n" +
	"def search(index):\n" +
	"    return os.system(index)\n"

const proofDepCacheTestHelper = "def fetch_terms(index):\n    return index\n" +
	"# example: export API_KEY=[REDACTED]\n"

func proofDepCacheTestFixture(repo, commit string) (ReviewJob, []ReviewFinding, []ReviewContentItem) {
	windowed := "import os\n" + formatOmissionMarker(2, 6) + "\n"
	finding := ReviewFinding{
		Severity: "medium",
		File:     "term_search.py",
		Line:     6,
		Title:    "Command injection in search",
		Evidence: "return os.system(index)",
	}
	files := []ReviewContentItem{{Path: "term_search.py", Content: windowed}}
	job := ReviewJob{JobID: "job-cache", Repository: repo, CommitSHA: commit, Contents: files}
	return job, []ReviewFinding{finding}, files
}

type proofDepCacheTestFetcher struct {
	mu        sync.Mutex
	contents  map[string]string
	requested []string
}

func (f *proofDepCacheTestFetcher) fetch(_ context.Context, repoPath string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requested = append(f.requested, repoPath)
	content, ok := f.contents[repoPath]
	return content, ok
}

func (f *proofDepCacheTestFetcher) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requested...)
}

func (f *proofDepCacheTestFetcher) resetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requested = nil
}

func proofDepCacheStagedByPath(files []ReviewContentItem) map[string]string {
	out := make(map[string]string, len(files))
	for _, f := range files {
		out[f.Path] = f.Content
	}
	return out
}

func proofDepCacheTestLimits() proofDepStageLimits {
	return proofDepStageLimits{
		MaxFiles:      proofDepStagingMaxFiles,
		MaxFileChars:  proofDepStagingMaxFileChars,
		MaxTotalChars: proofDepStagingMaxTotalChars,
	}
}

func TestProofDepStageCacheHitServesMaskedStagedContent(t *testing.T) {
	repo := proofDepCacheTestRepo("hit")
	job, findings, files := proofDepCacheTestFixture(repo, proofDepCacheTestCommit)
	fetcher := &proofDepCacheTestFetcher{contents: map[string]string{
		"term_search.py":   proofDepCacheTestTarget,
		"helper.py":        proofDepCacheTestHelper,
		"missing_dep.py":   "def gone():\n    return None\n",
		"requirements.txt": "requests==2.31.0\n",
	}}
	cache := proofDepStageCacheDefault()
	t.Cleanup(func() { cache.invalidateTarget(repo, proofDepCacheTestCommit) })
	hitsBefore := cache.stats().Hits

	staged1, missing1 := stageProofDependenciesUsing(context.Background(), job, findings, files, fetcher.fetch)
	if len(missing1) != 0 {
		t.Fatalf("first staging missing = %v; want none", missing1)
	}
	byPath1 := proofDepCacheStagedByPath(staged1)
	if !strings.Contains(byPath1["helper.py"], "def fetch_terms") {
		t.Fatalf("first staging did not stage helper.py: %#v", byPath1)
	}
	calls1 := fetcher.calls()
	if len(calls1) == 0 || calls1[0] != "term_search.py" {
		t.Fatalf("first fetch must be the windowed target full head, requested %v", calls1)
	}
	if !cache.hasTarget(repo, proofDepCacheTestCommit) {
		t.Fatalf("first staging stored no cache entry; requested %v", calls1)
	}

	fetcher.resetCalls()
	staged2, missing2 := stageProofDependenciesUsing(context.Background(), job, findings, files, fetcher.fetch)
	if len(missing2) != 0 {
		t.Fatalf("cached staging missing = %v; want none", missing2)
	}
	byPath2 := proofDepCacheStagedByPath(staged2)
	if !reflect.DeepEqual(byPath1, byPath2) {
		t.Fatalf("cached staging output differs from first staging:\nfirst=%#v\nsecond=%#v", byPath1, byPath2)
	}
	calls2 := fetcher.calls()
	if !reflect.DeepEqual(calls2, proofDepCacheTestExpectedProbes) {
		t.Fatalf("cached staging fetched %v; want only the lockfile verification probes", calls2)
	}
	if got := cache.stats().Hits; got != hitsBefore+1 {
		t.Fatalf("cache hits = %d; want %d", got, hitsBefore+1)
	}
}

func TestProofDepStageCacheMissWithoutLockfileAndNamedMissingModule(t *testing.T) {
	repo := proofDepCacheTestRepo("nolock")
	job, findings, files := proofDepCacheTestFixture(repo, proofDepCacheTestCommit)
	fetcher := &proofDepCacheTestFetcher{contents: map[string]string{
		"term_search.py": proofDepCacheTestTarget,
		"helper.py":      proofDepCacheTestHelper,
	}}
	cache := proofDepStageCacheDefault()
	t.Cleanup(func() { cache.invalidateTarget(repo, proofDepCacheTestCommit) })
	hitsBefore := cache.stats().Hits

	staged1, missing1 := stageProofDependenciesUsing(context.Background(), job, findings, files, fetcher.fetch)
	names1 := missing1["term_search.py"]
	if len(names1) == 0 || !strings.Contains(strings.Join(names1, ","), "missing_dep") {
		t.Fatalf("first staging missing = %v; want missing_dep named", missing1)
	}
	if _, ok := proofDepCacheStagedByPath(staged1)["missing_dep.py"]; ok {
		t.Fatalf("staging fabricated a missing module")
	}
	calls1 := fetcher.calls()
	if len(calls1) == 0 || calls1[0] != "term_search.py" {
		t.Fatalf("first fetch must be the windowed target full head, requested %v", calls1)
	}
	if cache.hasTarget(repo, proofDepCacheTestCommit) {
		t.Fatalf("staging without a lockfile must not populate the cache")
	}

	fetcher.resetCalls()
	staged2, missing2 := stageProofDependenciesUsing(context.Background(), job, findings, files, fetcher.fetch)
	if !reflect.DeepEqual(missing1, missing2) {
		t.Fatalf("missing modules changed between runs: first=%v second=%v", missing1, missing2)
	}
	if !reflect.DeepEqual(proofDepCacheStagedByPath(staged1), proofDepCacheStagedByPath(staged2)) {
		t.Fatalf("staged output changed between runs without a cache")
	}
	if !reflect.DeepEqual(calls1, fetcher.calls()) {
		t.Fatalf("requests changed between uncached runs: first=%v second=%v", calls1, fetcher.calls())
	}
	if got := cache.stats().Hits; got != hitsBefore {
		t.Fatalf("cache hits = %d; want unchanged %d", got, hitsBefore)
	}
}

func TestProofDepStageCacheInvalidatesOnLockfileChange(t *testing.T) {
	repo := proofDepCacheTestRepo("invalidate")
	job, findings, files := proofDepCacheTestFixture(repo, proofDepCacheTestCommit)
	fetcher := &proofDepCacheTestFetcher{contents: map[string]string{
		"term_search.py":   proofDepCacheTestTarget,
		"helper.py":        proofDepCacheTestHelper,
		"missing_dep.py":   "def gone():\n    return None\n",
		"requirements.txt": "requests==2.31.0\n",
	}}
	cache := proofDepStageCacheDefault()
	t.Cleanup(func() { cache.invalidateTarget(repo, proofDepCacheTestCommit) })
	invalidationsBefore := cache.stats().Invalidations

	staged1, _ := stageProofDependenciesUsing(context.Background(), job, findings, files, fetcher.fetch)
	if !cache.hasTarget(repo, proofDepCacheTestCommit) {
		t.Fatalf("first staging stored no cache entry")
	}

	fetcher.mu.Lock()
	fetcher.contents["requirements.txt"] = "requests==2.32.0\n"
	fetcher.mu.Unlock()
	fetcher.resetCalls()
	staged2, _ := stageProofDependenciesUsing(context.Background(), job, findings, files, fetcher.fetch)
	if got := cache.stats().Invalidations; got != invalidationsBefore+1 {
		t.Fatalf("cache invalidations = %d; want %d after lockfile change", got, invalidationsBefore+1)
	}
	calls2 := fetcher.calls()
	if !containsString(calls2, "term_search.py") || !containsString(calls2, "helper.py") {
		t.Fatalf("lockfile change must force fresh staging fetches, requested %v", calls2)
	}
	if !reflect.DeepEqual(proofDepCacheStagedByPath(staged1), proofDepCacheStagedByPath(staged2)) {
		t.Fatalf("staged output changed after lockfile change")
	}

	fetcher.resetCalls()
	_, _ = stageProofDependenciesUsing(context.Background(), job, findings, files, fetcher.fetch)
	if calls3 := fetcher.calls(); !reflect.DeepEqual(calls3, proofDepCacheTestExpectedProbes) {
		t.Fatalf("staging after lockfile refresh fetched %v; want only the lockfile probes", calls3)
	}
}

func TestProofDepStageCacheTTLExpiryCorruptionEvictionAndBounds(t *testing.T) {
	now := time.Unix(1700000000, 0)
	cache := newProofDepStageCache(proofDepStageCacheConfig{
		TTL:        time.Minute,
		MaxEntries: 2,
		Now:        func() time.Time { return now },
	})
	fetcher := &proofDepCacheTestFetcher{contents: map[string]string{
		"term_search.py":   proofDepCacheTestTarget,
		"helper.py":        proofDepCacheTestHelper,
		"missing_dep.py":   "def gone():\n    return None\n",
		"requirements.txt": "requests==2.31.0\n",
	}}
	run := func(repo string) []ReviewContentItem {
		_, _, files := proofDepCacheTestFixture(repo, proofDepCacheTestCommit)
		targets := []string{"term_search.py"}
		wrapped, finish := proofDepStagingCachedFetch(context.Background(), cache, repo, proofDepCacheTestCommit, targets, fetcher.fetch)
		staged, _ := stageProofDependenciesWithFetcher(context.Background(), files, targets, wrapped, proofDepCacheTestLimits())
		finish(true)
		return staged
	}

	run("cachetest/ttl")
	if cache.stats().Stores != 1 || !cache.hasTarget("cachetest/ttl", proofDepCacheTestCommit) {
		t.Fatalf("first run did not store: %#v", cache.stats())
	}
	now = now.Add(30 * time.Second)
	fetcher.resetCalls()
	run("cachetest/ttl")
	if !reflect.DeepEqual(fetcher.calls(), proofDepCacheTestExpectedProbes) || cache.stats().Hits != 1 {
		t.Fatalf("run within TTL fetched %v, stats %#v; want a hit", fetcher.calls(), cache.stats())
	}

	now = now.Add(2 * time.Minute)
	fetcher.resetCalls()
	run("cachetest/ttl")
	if cache.stats().Invalidations != 1 {
		t.Fatalf("expired entry invalidations = %d; want 1", cache.stats().Invalidations)
	}
	if calls := fetcher.calls(); !containsString(calls, "term_search.py") || !containsString(calls, "helper.py") {
		t.Fatalf("expired entry must force fresh fetches, requested %v", calls)
	}

	cache.mu.Lock()
	target := proofDepStageCacheTarget("cachetest/ttl", proofDepCacheTestCommit)
	entry := cache.entries[cache.latest[target]]
	corrupt := entry.files["helper.py"]
	corrupt.content = "def fetch_terms(index):\n    return 'tampered'\n"
	corrupt.bytes = len(corrupt.content)
	entry.files["helper.py"] = corrupt
	cache.mu.Unlock()
	fetcher.resetCalls()
	run("cachetest/ttl")
	if calls := fetcher.calls(); !containsString(calls, "helper.py") {
		t.Fatalf("corrupted entry must force a fresh fetch, requested %v", calls)
	}
	if cache.stats().Invalidations != 2 {
		t.Fatalf("corruption invalidations = %d; want 2", cache.stats().Invalidations)
	}

	small := newProofDepStageCache(proofDepStageCacheConfig{MaxEntries: 1, Now: func() time.Time { return now }})
	if !small.store("cachetest/a", proofDepCacheTestCommit, "hash-a", map[string]string{"help.py": "a"}) {
		t.Fatalf("store a failed")
	}
	if !small.store("cachetest/b", proofDepCacheTestCommit, "hash-b", map[string]string{"help.py": "b"}) {
		t.Fatalf("store b failed")
	}
	if small.hasTarget("cachetest/a", proofDepCacheTestCommit) || small.stats().Evictions != 1 || small.stats().Entries != 1 {
		t.Fatalf("eviction state = %#v; want a evicted", small.stats())
	}

	tiny := newProofDepStageCache(proofDepStageCacheConfig{MaxBytes: 4})
	if tiny.store("cachetest/big", proofDepCacheTestCommit, "hash-big", map[string]string{"help.py": "0123456789"}) {
		t.Fatalf("oversize entry must not be cached")
	}
	if tiny.stats().Entries != 0 {
		t.Fatalf("oversize entry cached: %#v", tiny.stats())
	}
	trimmed := newProofDepStageCache(proofDepStageCacheConfig{MaxFileBytes: 4})
	if !trimmed.store("cachetest/trim", proofDepCacheTestCommit, "hash-trim", map[string]string{"big.py": "0123456789", "ok.py": "abc"}) {
		t.Fatalf("store with an oversized file should keep the small files")
	}
	cachedFiles, ok := trimmed.lookup("cachetest/trim", proofDepCacheTestCommit, "hash-trim")
	if !ok || len(cachedFiles) != 1 || cachedFiles["ok.py"].content != "abc" {
		t.Fatalf("bounded store kept %#v; want only ok.py", cachedFiles)
	}
	if _, ok := trimmed.lookup("cachetest/trim", proofDepCacheTestCommit, "other-hash"); ok {
		t.Fatalf("lookup with a different lockfile hash must miss")
	}
}

func TestProofDepStageCacheSkipsProbesWhenNothingFetched(t *testing.T) {
	repo := proofDepCacheTestRepo("nofetch")
	target := "def add(a, b):\n    return a + b\n"
	finding := ReviewFinding{Severity: "medium", File: "calc.py", Line: 2, Title: "Wrong arithmetic", Evidence: "return a + b"}
	files := []ReviewContentItem{{Path: "calc.py", Content: target}}
	job := ReviewJob{JobID: "job-cache", Repository: repo, CommitSHA: proofDepCacheTestCommit, Contents: files}
	fetcher := &proofDepCacheTestFetcher{contents: map[string]string{"calc.py": target, "requirements.txt": "requests==2.31.0\n"}}
	cache := proofDepStageCacheDefault()
	t.Cleanup(func() { cache.invalidateTarget(repo, proofDepCacheTestCommit) })
	if _, missing := stageProofDependenciesUsing(context.Background(), job, []ReviewFinding{finding}, files, fetcher.fetch); len(missing) != 0 {
		t.Fatalf("complete target missing = %v; want none", missing)
	}
	if calls := fetcher.calls(); len(calls) != 0 {
		t.Fatalf("complete target with no dependencies fetched %v; want no lockfile probes", calls)
	}
	if cache.hasTarget(repo, proofDepCacheTestCommit) {
		t.Fatalf("empty staging must not cache")
	}
}

func TestProofDepStageResolveLockfilesPerLanguage(t *testing.T) {
	contents := map[string]string{
		"requirements.txt":      "requests==2.31.0\n",
		"services/api/go.mod":   "module example.com/api\n",
		"services/api/go.sum":   "example.com/dep v1.0.0 h1:abc\n",
		"Cargo.toml":            "[workspace]\nmembers = [\"crates/core\"]\n",
		"Cargo.lock":            "version = 4\n",
		"web/package.json":      "{\"name\":\"web\"}\n",
		"web/package-lock.json": "{\"lockfileVersion\":3}\n",
	}
	fetch := func(_ context.Context, repoPath string) (string, bool) {
		c, ok := contents[repoPath]
		return c, ok
	}
	cases := []struct {
		name    string
		targets []string
		want    []string
	}{
		{"go", []string{"services/api/handler/main.go"}, []string{"services/api/go.mod", "services/api/go.sum"}},
		{"rust", []string{"crates/core/src/lib.rs"}, []string{"Cargo.lock", "Cargo.toml"}},
		{"node", []string{"web/src/index.ts"}, []string{"web/package-lock.json", "web/package.json"}},
		{"python", []string{"pkg/term_search.py"}, []string{"requirements.txt"}},
	}
	for _, tc := range cases {
		found, hash := proofDepStageResolveLockfiles(context.Background(), fetch, tc.targets)
		got := make([]string, 0, len(found))
		for p := range found {
			got = append(got, p)
		}
		if !sameStringSet(got, tc.want) || hash == "" {
			t.Fatalf("%s lockfile resolution = %v (hash %q); want %v", tc.name, got, hash, tc.want)
		}
	}

	contents["services/api/requirements.txt"] = "flask==3.0.0\n"
	nestedFound, nestedHash := proofDepStageResolveLockfiles(context.Background(), fetch, []string{"services/api/handler.py"})
	if len(nestedFound) != 1 || nestedHash == "" {
		t.Fatalf("nested python lockfile resolution = %v (%q); want only services/api/requirements.txt", nestedFound, nestedHash)
	}
	if _, ok := nestedFound["services/api/requirements.txt"]; !ok {
		t.Fatalf("nested python lockfile resolution = %v; want the module lockfile over the root one", nestedFound)
	}

	lockContents := map[string]string{
		"pyproject.toml": "[project]\nname = \"svc\"\n",
		"uv.lock":        "version = 1\n",
	}
	lockFetch := func(_ context.Context, repoPath string) (string, bool) {
		c, ok := lockContents[repoPath]
		return c, ok
	}
	manifestFound, manifestHash := proofDepStageResolveLockfiles(context.Background(), lockFetch, []string{"svc/app.py"})
	if !sameStringSet(mapKeys(manifestFound), []string{"pyproject.toml", "uv.lock"}) || manifestHash == "" {
		t.Fatalf("python manifest lockfile resolution = %v (%q); want pyproject.toml and uv.lock", manifestFound, manifestHash)
	}
	lockContents["uv.lock"] = "version = 2\n"
	_, editedHash := proofDepStageResolveLockfiles(context.Background(), lockFetch, []string{"svc/app.py"})
	if editedHash == manifestHash {
		t.Fatalf("python lockfile edit beside the manifest did not change the hash")
	}

	foundForward, hashForward := proofDepStageResolveLockfiles(context.Background(), fetch, []string{"a.py", "b.py"})
	_, hashReverse := proofDepStageResolveLockfiles(context.Background(), fetch, []string{"b.py", "a.py"})
	if len(foundForward) == 0 || hashForward != hashReverse {
		t.Fatalf("lockfile hash not deterministic across target order: %q vs %q", hashForward, hashReverse)
	}
	contents["requirements.txt"] = "requests==2.32.0\n"
	_, hashEdited := proofDepStageResolveLockfiles(context.Background(), fetch, []string{"a.py", "b.py"})
	if hashEdited == hashForward {
		t.Fatalf("lockfile edit did not change the hash")
	}
}

func TestProofDepStageResolveLockfilesProbeBudgetBound(t *testing.T) {
	var probes int
	fetch := func(_ context.Context, _ string) (string, bool) {
		probes++
		return "", false
	}
	found, hash := proofDepStageResolveLockfiles(context.Background(), fetch, []string{
		"a/b/c/d/e/one.py", "a/b/c/d/two.go", "a/b/c/three.rs", "a/b/four.ts", "five.py",
	})
	if len(found) != 0 || hash != "" {
		t.Fatalf("resolution without lockfiles = %v (%q); want none", found, hash)
	}
	if probes > proofDepStageCacheMaxProbes {
		t.Fatalf("lockfile probes = %d; want at most %d", probes, proofDepStageCacheMaxProbes)
	}
}

func TestProofDepStageCacheConcurrentStagingIsRaceFree(t *testing.T) {
	const repo = "cachetest/concurrent"
	cache := newProofDepStageCache(proofDepStageCacheConfig{})
	fetcher := &proofDepCacheTestFetcher{contents: map[string]string{
		"term_search.py":   proofDepCacheTestTarget,
		"helper.py":        proofDepCacheTestHelper,
		"missing_dep.py":   "def gone():\n    return None\n",
		"requirements.txt": "requests==2.31.0\n",
	}}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, files := proofDepCacheTestFixture(repo, proofDepCacheTestCommit)
			targets := []string{"term_search.py"}
			wrapped, finish := proofDepStagingCachedFetch(context.Background(), cache, repo, proofDepCacheTestCommit, targets, fetcher.fetch)
			staged, _ := stageProofDependenciesWithFetcher(context.Background(), files, targets, wrapped, proofDepCacheTestLimits())
			finish(true)
			byPath := proofDepCacheStagedByPath(staged)
			if !strings.Contains(byPath["helper.py"], "def fetch_terms") {
				t.Errorf("concurrent staged helper.py = %q", byPath["helper.py"])
			}
		}()
	}
	wg.Wait()
	if !cache.hasTarget(repo, proofDepCacheTestCommit) {
		t.Fatalf("concurrent staging stored no entry")
	}
}

func mapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func sameStringSet(items []string, want []string) bool {
	if len(items) != len(want) {
		return false
	}
	seen := make(map[string]int, len(items))
	for _, item := range items {
		seen[item]++
	}
	for _, item := range want {
		seen[item]--
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return true
}

package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Audit proof gate for mergevet review findings.
//
// MERGEVET_AUDIT_PROOF_GATE (default ON; only an explicit 0/false/no/off
// disables it) makes medium+ PR review findings pass a sandbox PoC proof
// gate before they stay labelled as review findings. The gate is selective
// and fail-closed to advisory:
//
//   - low/info findings and already-hardening/audit-scoped findings are
//     never touched;
//   - a finding stays a strict PR finding only when its PoC reproduces on
//     the head files, does NOT reproduce on the reconstructed base files
//     (differential proof that the change introduced the defect), and a
//     fresh sandbox re-exploit run confirms the head reproduction;
//   - unproven, inconclusive, errored, timed-out, sandbox-unavailable and
//     base-also-reproduces outcomes all downgrade the finding to hardening
//     scope (advisory), with the gate status recorded on the finding. No
//     eligible finding fails open into the strict channel.
//
// Two deterministic stages run before the sandbox PoC (both default ON,
// explicit 0/false/no/off disables): repo guard retrieval
// (MERGEVET_REPO_GUARD) downgrades claims contradicted by cited staged
// context, and the static differential (MERGEVET_STATIC_DIFFERENTIAL)
// keeps a finding strict without a PoC only when a deterministic tool
// diagnostic appears on head changed lines and not on base.
//
// Every gated finding carries dual-graph metadata (asset graph and
// exploration graph) in its JSON representation.

const (
	auditProofGateFlagEnv        = "MERGEVET_AUDIT_PROOF_GATE"
	auditProofGateTimeoutEnv     = "MERGEVET_AUDIT_PROOF_GATE_TIMEOUT"
	auditProofGateRunTimeoutEnv  = "MERGEVET_AUDIT_PROOF_GATE_RUN_TIMEOUT"
	auditProofGateConcurrencyEnv = "MERGEVET_AUDIT_PROOF_GATE_CONCURRENCY"

	defaultAuditProofGateTimeout     = 120 * time.Second
	defaultAuditProofGateRunTimeout  = 30 * time.Second
	defaultAuditProofGateConcurrency = 4
	maxAuditProofGateConcurrency     = 16
	maxAuditProofGateAssetScanLines  = 80
)

const (
	auditProofStatusError     = "error"
	auditProofStatusTimeout   = "timeout"
	auditProofStatusNotRun    = "not_run"
	auditProofStatusPassed    = "passed"
	auditProofStatusFailed    = "failed"
	auditProofStatusSuggested = "suggested"

	auditProofActionKept       = "kept"
	auditProofActionDowngraded = "downgraded_to_hardening"

	auditProofDifferentialPassed       = "passed"
	auditProofDifferentialFailed       = "failed"
	auditProofDifferentialInconclusive = "inconclusive"

	auditProofConfirmMethodFreshSandbox = "fresh_sandbox_reexploit"
)

// AuditGraphNode is one node in the asset graph attached to a gated finding.
type AuditGraphNode struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // file, function, endpoint, auth_flow
	Label       string `json:"label"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	EvidenceRef string `json:"evidence_ref"`
}

// AuditGraphEdge connects two asset graph nodes.
type AuditGraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// AuditAssetGraph lists the code assets a finding touches.
type AuditAssetGraph struct {
	Nodes []AuditGraphNode `json:"nodes"`
	Edges []AuditGraphEdge `json:"edges,omitempty"`
}

// AuditExplorationNode is one step of the proof exploration graph.
// Kind is "tried" (attempted without a decisive result), "proven"
// (exploit condition reproduced) or "failed" (PoC did not reproduce).
type AuditExplorationNode struct {
	Step        int    `json:"step"`
	Kind        string `json:"kind"`
	Action      string `json:"action"`
	Status      string `json:"status"`
	EvidenceRef string `json:"evidence_ref"`
	Detail      string `json:"detail,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
}

// AuditProofConfirmation records the independent re-exploit verification.
type AuditProofConfirmation struct {
	Method      string `json:"method"`
	Verdict     string `json:"verdict"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
}

// AuditPatchRetest records the sandbox fail-before / pass-after retest of a
// candidate fix patch.
type AuditPatchRetest struct {
	Status        string `json:"status"` // passed, failed, inconclusive, not_run
	BeforeVerdict string `json:"before_verdict"`
	AfterVerdict  string `json:"after_verdict"`
	Reason        string `json:"reason,omitempty"`
	EvidenceRef   string `json:"evidence_ref,omitempty"`
	DurationMS    int64  `json:"duration_ms"`
}

// AuditSuggestedPatch is a PR draft suggestion only; it is never merged
// automatically (AutoMerge is always false).
type AuditSuggestedPatch struct {
	Kind        string            `json:"kind"`
	Status      string            `json:"status"`
	Source      string            `json:"source,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	ProposalURL string            `json:"proposal_url,omitempty"`
	AutoMerge   bool              `json:"auto_merge"`
	Note        string            `json:"note,omitempty"`
	Retest      *AuditPatchRetest `json:"retest,omitempty"`
}

// AuditProofDifferential records the base-versus-head differential proof:
// the PoC must reproduce on head files and not on reconstructed base files.
type AuditProofDifferential struct {
	Status      string `json:"status"` // passed, failed, inconclusive
	HeadVerdict string `json:"head_verdict"`
	BaseVerdict string `json:"base_verdict"`
	BaseStatus  string `json:"base_status,omitempty"`
	Reason      string `json:"reason,omitempty"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
}

// AuditProofGate is stored on a gated ReviewFinding under "proof_gate".
type AuditProofGate struct {
	Flag             string                    `json:"flag"`
	Status           string                    `json:"status"`  // proven, unproven, inconclusive, error, timeout
	Verdict          string                    `json:"verdict"` // proven, unproven, inconclusive
	Action           string                    `json:"action"`  // kept, downgraded_to_hardening
	Confirmed        bool                      `json:"confirmed"`
	Reason           string                    `json:"reason,omitempty"`
	Language         string                    `json:"language,omitempty"`
	DurationMS       int64                     `json:"duration_ms"`
	Differential     *AuditProofDifferential   `json:"differential,omitempty"`
	RepoGuard        *RepoGuardResult          `json:"repo_guard,omitempty"`
	StaticDiff       *StaticDifferentialResult `json:"static_differential,omitempty"`
	Confirmation     *AuditProofConfirmation   `json:"confirmation,omitempty"`
	AssetGraph       AuditAssetGraph           `json:"asset_graph"`
	ExplorationGraph []AuditExplorationNode    `json:"exploration_graph"`
	SuggestedPatch   *AuditSuggestedPatch      `json:"suggested_patch,omitempty"`
}

// auditProofRunOutcome is one sandbox PoC execution result.
type auditProofRunOutcome struct {
	Verdict        string
	Reason         string
	Language       string
	DurationMS     int64
	EvidenceHash   string
	ProbeCompleted bool
}

// auditProofRunner runs a single PoC probe in an isolated sandbox.
type auditProofRunner interface {
	RunProof(ctx context.Context, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error)
}

// auditProofConfirmer performs the independent second verification pass.
type auditProofConfirmer interface {
	Confirm(ctx context.Context, finding AuditFinding, files []ReviewContentItem, language string, primary auditProofRunOutcome) (auditProofRunOutcome, error)
}

// auditPatchCandidate is a candidate AutoFix patch supplied by a patch
// generator or by a caller that already computed the fix.
type auditPatchCandidate struct {
	Summary     string
	Source      string
	ProposalURL string
	Files       []ReviewContentItem
}

// auditPatchSuggester is the optional AutoFix hook. The review path has no
// patch generator wired today, so production leaves this nil and a proven
// finding records suggested_patch.status = "not_generated".
type auditPatchSuggester interface {
	SuggestPatch(ctx context.Context, finding ReviewFinding, files []ReviewContentItem) (auditPatchCandidate, bool, error)
}

type auditProofGate struct {
	runner         auditProofRunner
	confirmer      auditProofConfirmer
	patchSuggester auditPatchSuggester
	staticRunner   staticSandboxRunner
	repoGuard      bool
	staticDiff     bool
	timeout        time.Duration
	runTimeout     time.Duration
	concurrency    int
	depFetch       proofDepFetchFunc
}

var errAuditProofSandboxUnavailable = errors.New("sandbox proof runner is not configured")

// sandboxAuditProofRunner reuses the existing E2B/sandbox PoC prover used by
// the audit proof endpoints (pocProverService.runPocOnce).
type sandboxAuditProofRunner struct {
	prover *pocProverService
}

func (r *sandboxAuditProofRunner) RunProof(ctx context.Context, finding AuditFinding, files []ReviewContentItem, language string) (auditProofRunOutcome, error) {
	if r == nil || r.prover == nil || strings.TrimSpace(r.prover.sandboxSocket) == "" || r.prover.sandboxClient == nil {
		return auditProofRunOutcome{}, errAuditProofSandboxUnavailable
	}
	out, err := r.prover.runPocOnce(ctx, finding, files, language)
	if err != nil {
		return auditProofRunOutcome{}, err
	}
	return auditProofRunOutcome{
		Verdict:        out.summary.Verdict,
		Reason:         out.summary.VerdictReason,
		Language:       out.summary.Language,
		DurationMS:     out.summary.DurationMs,
		EvidenceHash:   out.summary.EvidenceHash,
		ProbeCompleted: out.probeCompleted,
	}, nil
}

// freshSandboxAuditProofConfirmer confirms a proven finding with a fresh
// sandbox run (new sandbox execution and fresh per-run canary).
type freshSandboxAuditProofConfirmer struct {
	runner auditProofRunner
}

func (c *freshSandboxAuditProofConfirmer) Confirm(ctx context.Context, finding AuditFinding, files []ReviewContentItem, language string, primary auditProofRunOutcome) (auditProofRunOutcome, error) {
	if c == nil || c.runner == nil {
		return auditProofRunOutcome{}, errors.New("re-exploit confirmation runner unavailable")
	}
	return c.runner.RunProof(ctx, finding, files, language)
}

// auditProofGateEnabledFromEnv reports whether the proof gate runs. It is
// ON by default: an unset or empty value enables it, and only an explicit
// 0/false/no/off disables it.
func auditProofGateEnabledFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(mergevetGetenv(auditProofGateFlagEnv))) {
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

func auditProofDurationFromEnv(name string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(mergevetGetenv(name))
	if raw == "" {
		return fallback
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return fallback
}

func auditProofConcurrencyFromEnv() int {
	raw := strings.TrimSpace(mergevetGetenv(auditProofGateConcurrencyEnv))
	if raw == "" {
		return defaultAuditProofGateConcurrency
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return defaultAuditProofGateConcurrency
	}
	if n > maxAuditProofGateConcurrency {
		return maxAuditProofGateConcurrency
	}
	return n
}

// newAuditProofGateFromEnv returns nil only when the gate is explicitly
// disabled (0/false/no/off); unset means the default-on gate runs.
func newAuditProofGateFromEnv() *auditProofGate {
	if !auditProofGateEnabledFromEnv() {
		return nil
	}
	prover := newPocProverService(nil)
	runner := &sandboxAuditProofRunner{prover: prover}
	return &auditProofGate{
		runner:       runner,
		confirmer:    &freshSandboxAuditProofConfirmer{runner: runner},
		staticRunner: &sandboxStaticRunner{prover: prover},
		repoGuard:    repoGuardEnabledFromEnv(),
		staticDiff:   staticDifferentialEnabledFromEnv(),
		timeout:      auditProofDurationFromEnv(auditProofGateTimeoutEnv, defaultAuditProofGateTimeout),
		runTimeout:   auditProofDurationFromEnv(auditProofGateRunTimeoutEnv, defaultAuditProofGateRunTimeout),
		concurrency:  auditProofConcurrencyFromEnv(),
	}
}

func (g *auditProofGate) effectiveTimeout() time.Duration {
	if g != nil && g.timeout > 0 {
		return g.timeout
	}
	return defaultAuditProofGateTimeout
}

func (g *auditProofGate) effectiveRunTimeout() time.Duration {
	if g != nil && g.runTimeout > 0 {
		return g.runTimeout
	}
	return defaultAuditProofGateRunTimeout
}

func (g *auditProofGate) effectiveConcurrency() int {
	if g != nil && g.concurrency > 0 {
		if g.concurrency > maxAuditProofGateConcurrency {
			return maxAuditProofGateConcurrency
		}
		return g.concurrency
	}
	return defaultAuditProofGateConcurrency
}

func auditProofSeverityGated(severity string) bool {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high", "medium":
		return true
	default:
		return false
	}
}

// auditProofGateEligible selects medium+ PR findings. Low/info findings are
// already hardening (or audit scoped) and are left untouched.
func auditProofGateEligible(f ReviewFinding) bool {
	if !auditProofSeverityGated(f.Severity) {
		return false
	}
	switch f.Scope {
	case findingScopeHardening, findingScopeAudit:
		return false
	}
	return true
}

func auditProofFiles(job ReviewJob) []ReviewContentItem {
	files := make([]ReviewContentItem, 0, len(job.Contents)+len(job.ContextFiles))
	seen := make(map[string]bool, len(job.Contents)+len(job.ContextFiles))
	for _, item := range job.Contents {
		if seen[item.Path] {
			continue
		}
		seen[item.Path] = true
		files = append(files, item)
	}
	for _, item := range job.ContextFiles {
		if seen[item.Path] {
			continue
		}
		seen[item.Path] = true
		files = append(files, item)
	}
	return files
}

func auditProofFindingForSandbox(finding ReviewFinding, index int) AuditFinding {
	return AuditFinding{
		FindingID: fmt.Sprintf("review-finding-%d", index+1),
		Severity:  finding.Severity,
		File:      finding.File,
		Line:      finding.Line,
		Title:     finding.Title,
		Evidence:  finding.Evidence,
	}
}

// apply runs the gate over every eligible finding in parallel with a hard
// total deadline. Ineligible findings, and all findings when the gate is
// explicitly disabled (nil gate), are returned unchanged. Eligible findings
// that do not reach differential-proven + confirmed are downgraded to
// hardening (advisory), including on timeout and error.
func (g *auditProofGate) apply(ctx context.Context, job ReviewJob, findings []ReviewFinding) []ReviewFinding {
	if g == nil || g.runner == nil {
		return findings
	}
	eligible := make([]int, 0, len(findings))
	for i := range findings {
		if auditProofGateEligible(findings[i]) {
			eligible = append(eligible, i)
		}
	}
	if len(eligible) == 0 {
		return findings
	}

	out := make([]ReviewFinding, len(findings))
	copy(out, findings)
	files := auditProofFiles(job)
	diff := job.baseDiff
	if strings.TrimSpace(diff) == "" {
		diff = job.DiffContext
	}

	totalTimeout := g.effectiveTimeout()
	gateCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	files, missingDeps := stageProofDependenciesUsing(gateCtx, job, findings, files, g.depFetch)

	type gateOutcome struct {
		index   int
		finding ReviewFinding
	}
	results := make(chan gateOutcome, len(eligible))
	sem := make(chan struct{}, g.effectiveConcurrency())
	started := time.Now()

	for _, idx := range eligible {
		idx := idx
		original := findings[idx]
		go func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-gateCtx.Done():
				return
			}
			finding, meta := g.evaluate(gateCtx, original, files, diff, idx)
			if missing := missingDeps[proofDepTargetKey(original.File)]; len(missing) > 0 {
				finding, meta = applyMissingProofDependencyOutcome(finding, meta, missing)
			}
			meta.DurationMS = time.Since(started).Milliseconds()
			finding.ProofGate = &meta
			results <- gateOutcome{index: idx, finding: finding}
		}()
	}

	done := make(chan struct{})
	go func() {
		received := 0
		for received < len(eligible) {
			res := <-results
			received++
			out[res.index] = res.finding
		}
		close(done)
	}()

	select {
	case <-done:
		return out
	case <-gateCtx.Done():
	}

	// Hard deadline reached: collect whatever finished in time, then
	// downgrade the rest to advisory without waiting on stragglers. A
	// finding that could not be proven in time never stays strict.
drain:
	for {
		select {
		case res := <-results:
			out[res.index] = res.finding
		default:
			break drain
		}
	}
	for _, idx := range eligible {
		if out[idx].ProofGate != nil {
			continue
		}
		meta := AuditProofGate{
			Flag:       auditProofGateFlagEnv,
			Status:     auditProofStatusTimeout,
			Verdict:    PocVerdictInconclusive,
			Action:     auditProofActionDowngraded,
			Confirmed:  false,
			Reason:     "proof gate hard timeout reached before the sandbox probe completed; downgraded to hardening (advisory)",
			DurationMS: time.Since(started).Milliseconds(),
			AssetGraph: buildAuditAssetGraph(findings[idx], files),
			ExplorationGraph: []AuditExplorationNode{{
				Step:        1,
				Kind:        "tried",
				Action:      "sandbox_poc_primary",
				Status:      auditProofStatusTimeout,
				EvidenceRef: "gate://hard-timeout",
				Detail:      "hard timeout reached before sandbox proof completed",
				DurationMS:  time.Since(started).Milliseconds(),
			}},
		}
		f := findings[idx]
		f.Scope = findingScopeHardening
		f.ProofGate = &meta
		out[idx] = f
	}
	return out
}

// evaluate runs the differential proof for one eligible finding, in cost
// order: head PoC first (unproven/inconclusive/error downgrades immediately,
// skipping the base and confirmation runs), then the base PoC on files
// reconstructed by reverse-applying the finding file's diff hunks, then a
// fresh-sandbox confirmation on head. Only head-proven + base-unproven +
// confirm-proven stays strict; every other outcome downgrades to hardening.
func (g *auditProofGate) evaluate(ctx context.Context, finding ReviewFinding, files []ReviewContentItem, diff string, index int) (ReviewFinding, AuditProofGate) {
	meta := AuditProofGate{
		Flag:             auditProofGateFlagEnv,
		AssetGraph:       buildAuditAssetGraph(finding, files),
		ExplorationGraph: []AuditExplorationNode{},
	}
	auditFinding := auditProofFindingForSandbox(finding, index)
	proofID := generateAuditProofID(index)
	runTimeout := g.effectiveRunTimeout()
	downgrade := func(status, verdict, reason string) (ReviewFinding, AuditProofGate) {
		meta.Status = status
		meta.Verdict = verdict
		meta.Action = auditProofActionDowngraded
		meta.Confirmed = false
		meta.Reason = auditProofDetail(reason)
		finding.Scope = findingScopeHardening
		return finding, meta
	}

	// Stage 1: repo guard retrieval. A claim contradicted by cited,
	// deterministically verified staged context downgrades to advisory
	// before any sandbox work.
	if g.repoGuard {
		guard := evaluateRepoGuard(finding, files)
		meta.RepoGuard = &guard
		if guard.Status == repoGuardStatusRefuted {
			meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
				Step:        len(meta.ExplorationGraph) + 1,
				Kind:        "failed",
				Action:      "repo_guard_refutation",
				Status:      repoGuardStatusRefuted,
				EvidenceRef: "guard://" + guard.Citations[0].Rule,
				Detail:      auditProofDetail(guard.Reason),
			})
			return downgrade("refuted_by_repo_guard", PocVerdictUnproven,
				"repo guard retrieval refuted the claim with cited context ("+guard.Citations[0].Rule+"): "+guard.Reason+"; downgraded to hardening (advisory)")
		}
	} else {
		meta.RepoGuard = &RepoGuardResult{Status: repoGuardStatusDisabled}
	}

	// Stage 2: static differential. Deterministic head-only tool
	// evidence on a changed line at the finding location keeps the
	// finding strict without a sandbox PoC; anything else continues to
	// the PoC differential below (fail-closed).
	if g.staticDiff {
		staticCtx, cancelStatic := context.WithTimeout(ctx, runTimeout)
		static := evaluateStaticDifferential(staticCtx, g.staticRunner, finding, files, diff)
		cancelStatic()
		meta.StaticDiff = &static
		if static.Status == staticStatusStrict {
			meta.Status = "static_proven"
			meta.Verdict = PocVerdictProven
			meta.Action = auditProofActionKept
			meta.Confirmed = false
			meta.Reason = static.Reason
			meta.Differential = &AuditProofDifferential{
				Status:      auditProofDifferentialPassed,
				HeadVerdict: PocVerdictProven,
				BaseVerdict: PocVerdictUnproven,
				Reason:      auditProofDetail(static.Reason),
				EvidenceRef: "static://" + static.Diagnostics[0].Tool,
				DurationMS:  static.DurationMS,
			}
			meta.Confirmation = &AuditProofConfirmation{
				Method:      "static_differential",
				Verdict:     PocVerdictProven,
				Status:      staticStatusStrict,
				Reason:      auditProofDetail(static.Reason),
				EvidenceRef: "static://" + static.Diagnostics[0].Tool,
				DurationMS:  static.DurationMS,
			}
			meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
				Step:        len(meta.ExplorationGraph) + 1,
				Kind:        "proven",
				Action:      "static_differential",
				Status:      staticStatusStrict,
				EvidenceRef: "static://" + static.Diagnostics[0].Tool,
				Detail:      auditProofDetail(static.Reason),
				DurationMS:  static.DurationMS,
			})
			g.attachSuggestedPatch(ctx, &finding, &meta, files, index)
			return finding, meta
		}
		meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
			Step:        len(meta.ExplorationGraph) + 1,
			Kind:        "tried",
			Action:      "static_differential",
			Status:      static.Status,
			EvidenceRef: "static://differential",
			Detail:      auditProofDetail(static.Reason),
			DurationMS:  static.DurationMS,
		})
	} else {
		meta.StaticDiff = &StaticDifferentialResult{Status: staticStatusDisabled}
	}

	// Primary run may include LLM PoC generation (oracle + up to 3 repair
	// attempts) before the sandbox differential; give it a larger budget
	// inside the gate total. Base/confirm reuse the identical script and
	// stay on the per-run sandbox timeout. The session ID pins the
	// identical script across head/base/confirm.
	primaryTimeout := runTimeout
	if llmPocEnabledFromEnv() && primaryTimeout < 90*time.Second {
		if real, ok := g.runner.(*sandboxAuditProofRunner); ok && real.prover != nil && real.prover.llmPocURL != "" {
			primaryTimeout = 90 * time.Second
		}
	}
	sessionCtx := withPocSession(ctx, proofID)
	runCtx, cancel := context.WithTimeout(sessionCtx, primaryTimeout)
	primary, primaryErr := g.runner.RunProof(runCtx, auditFinding, files, "")
	cancel()
	if primaryErr != nil {
		return g.downgradeForError(finding, meta, primaryErr, ctx, "sandbox_poc_primary", auditProofEvidenceRef(proofID, "primary", ""))
	}
	meta.Language = primary.Language
	primaryStatus := classifyAuditProofOutcome(primary)
	primaryRef := auditProofEvidenceRef(proofID, "primary", primary.EvidenceHash)
	meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
		Step:        len(meta.ExplorationGraph) + 1,
		Kind:        auditProofExplorationKind(primaryStatus),
		Action:      "sandbox_poc_primary",
		Status:      primaryStatus,
		EvidenceRef: primaryRef,
		Detail:      auditProofDetail(primary.Reason),
		DurationMS:  primary.DurationMS,
	})

	switch primaryStatus {
	case PocVerdictUnproven:
		return downgrade(PocVerdictUnproven, PocVerdictUnproven,
			firstNonEmpty(primary.Reason, "sandbox PoC did not reproduce the finding on head files; downgraded to hardening"))
	case PocVerdictProven:
		// differential base run below
	default:
		return downgrade(primaryStatus, PocVerdictInconclusive,
			firstNonEmpty(primary.Reason, "sandbox PoC on head files was inconclusive; downgraded to hardening (advisory)"))
	}

	// Differential: reconstruct the base version of the finding's file and
	// rerun the same PoC. A defect that also reproduces on base is
	// pre-existing, not introduced by this change.
	baseFiles, baseErr := reconstructBaseFiles(files, finding, diff)
	if baseErr != nil {
		reason := "head PoC reproduced but the base differential could not be established (" + baseErr.Error() + "); downgraded to hardening (advisory)"
		meta.Differential = &AuditProofDifferential{
			Status:      auditProofDifferentialInconclusive,
			HeadVerdict: PocVerdictProven,
			BaseVerdict: PocVerdictInconclusive,
			Reason:      auditProofDetail(baseErr.Error()),
			EvidenceRef: auditProofEvidenceRef(proofID, "base", ""),
		}
		meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
			Step:        len(meta.ExplorationGraph) + 1,
			Kind:        "tried",
			Action:      "sandbox_poc_base",
			Status:      PocVerdictInconclusive,
			EvidenceRef: auditProofEvidenceRef(proofID, "base", ""),
			Detail:      auditProofDetail(baseErr.Error()),
		})
		return downgrade(PocVerdictInconclusive, PocVerdictInconclusive, reason)
	}
	baseStarted := time.Now()
	baseCtx, cancelBase := context.WithTimeout(withPocSession(ctx, proofID), runTimeout)
	base, baseRunErr := g.runner.RunProof(baseCtx, auditFinding, baseFiles, meta.Language)
	cancelBase()
	if base.DurationMS == 0 {
		base.DurationMS = time.Since(baseStarted).Milliseconds()
	}
	if baseRunErr != nil {
		status := auditProofStatusForError(baseRunErr, ctx)
		reason := auditProofDetail(auditProofReasonForError(baseRunErr, status))
		meta.Differential = &AuditProofDifferential{
			Status:      auditProofDifferentialInconclusive,
			HeadVerdict: PocVerdictProven,
			BaseVerdict: PocVerdictInconclusive,
			BaseStatus:  status,
			Reason:      reason,
			EvidenceRef: auditProofEvidenceRef(proofID, "base", ""),
			DurationMS:  base.DurationMS,
		}
		meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
			Step:        len(meta.ExplorationGraph) + 1,
			Kind:        "tried",
			Action:      "sandbox_poc_base",
			Status:      status,
			EvidenceRef: auditProofEvidenceRef(proofID, "base", ""),
			Detail:      reason,
			DurationMS:  base.DurationMS,
		})
		return downgrade(status, PocVerdictInconclusive,
			"head PoC reproduced but the base differential run "+status+"; downgraded to hardening (advisory)")
	}
	baseStatus := classifyAuditProofOutcome(base)
	baseRef := auditProofEvidenceRef(proofID, "base", base.EvidenceHash)
	meta.Differential = &AuditProofDifferential{
		HeadVerdict: PocVerdictProven,
		BaseVerdict: auditProofVerdictForStatus(baseStatus),
		BaseStatus:  baseStatus,
		Reason:      auditProofDetail(base.Reason),
		EvidenceRef: baseRef,
		DurationMS:  base.DurationMS,
	}
	meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
		Step:        len(meta.ExplorationGraph) + 1,
		Kind:        auditProofExplorationKind(baseStatus),
		Action:      "sandbox_poc_base",
		Status:      baseStatus,
		EvidenceRef: baseRef,
		Detail:      auditProofDetail(base.Reason),
		DurationMS:  base.DurationMS,
	})
	switch baseStatus {
	case PocVerdictProven:
		meta.Differential.Status = auditProofDifferentialFailed
		return downgrade(PocVerdictUnproven, PocVerdictUnproven,
			"sandbox PoC reproduces on both head and base files; pre-existing behavior not introduced by this change; downgraded to hardening")
	case PocVerdictUnproven:
		meta.Differential.Status = auditProofDifferentialPassed
	default:
		meta.Differential.Status = auditProofDifferentialInconclusive
		return downgrade(baseStatus, PocVerdictInconclusive,
			firstNonEmpty(base.Reason, "base differential PoC was inconclusive; downgraded to hardening (advisory)"))
	}

	// Independent re-exploit confirmation: a fresh sandbox execution with a
	// new per-run canary is required before the proven label is applied.
	if g.confirmer == nil {
		confirmErr := errors.New("re-exploit confirmation is not configured")
		return g.confirmationDowngrade(finding, meta, confirmErr, ctx, proofID, 0)
	}
	confirmStarted := time.Now()
	confirmCtx, cancelConfirm := context.WithTimeout(withPocSession(ctx, proofID), runTimeout)
	confirm, confirmErr := g.confirmer.Confirm(confirmCtx, auditFinding, files, "", primary)
	cancelConfirm()
	if confirm.DurationMS == 0 {
		confirm.DurationMS = time.Since(confirmStarted).Milliseconds()
	}
	if confirmErr != nil {
		return g.confirmationDowngrade(finding, meta, confirmErr, ctx, proofID, confirm.DurationMS)
	}
	confirmStatus := classifyAuditProofOutcome(confirm)
	confirmRef := auditProofEvidenceRef(proofID, "confirm", confirm.EvidenceHash)
	meta.Confirmation = &AuditProofConfirmation{
		Method:      auditProofConfirmMethodFreshSandbox,
		Verdict:     auditProofVerdictForStatus(confirmStatus),
		Status:      confirmStatus,
		Reason:      auditProofDetail(confirm.Reason),
		EvidenceRef: confirmRef,
		DurationMS:  confirm.DurationMS,
	}
	meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
		Step:        len(meta.ExplorationGraph) + 1,
		Kind:        auditProofExplorationKind(confirmStatus),
		Action:      "sandbox_poc_confirm",
		Status:      confirmStatus,
		EvidenceRef: confirmRef,
		Detail:      auditProofDetail(confirm.Reason),
		DurationMS:  confirm.DurationMS,
	})

	switch confirmStatus {
	case PocVerdictProven:
		meta.Status = PocVerdictProven
		meta.Verdict = PocVerdictProven
		meta.Action = auditProofActionKept
		meta.Confirmed = true
		meta.Reason = "sandbox PoC reproduced the finding on head files, did not reproduce on reconstructed base files, and a fresh re-exploit run confirmed it"
		g.attachSuggestedPatch(ctx, &finding, &meta, files, index)
		return finding, meta
	case PocVerdictUnproven:
		return downgrade(PocVerdictUnproven, PocVerdictUnproven,
			"head sandbox PoC reproduced the finding and base did not, but the fresh re-exploit confirmation did not; downgraded to hardening")
	default:
		return downgrade(confirmStatus, PocVerdictInconclusive,
			firstNonEmpty(confirm.Reason, "re-exploit confirmation was inconclusive; downgraded to hardening (advisory)"))
	}
}

func (g *auditProofGate) confirmationDowngrade(finding ReviewFinding, meta AuditProofGate, err error, parent context.Context, proofID string, durationMS int64) (ReviewFinding, AuditProofGate) {
	status := auditProofStatusForError(err, parent)
	reason := auditProofDetail(auditProofReasonForError(err, status))
	meta.Confirmation = &AuditProofConfirmation{
		Method:      auditProofConfirmMethodFreshSandbox,
		Verdict:     PocVerdictInconclusive,
		Status:      status,
		Reason:      reason,
		EvidenceRef: auditProofEvidenceRef(proofID, "confirm", ""),
		DurationMS:  durationMS,
	}
	meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
		Step:        len(meta.ExplorationGraph) + 1,
		Kind:        "tried",
		Action:      "sandbox_poc_confirm",
		Status:      status,
		EvidenceRef: auditProofEvidenceRef(proofID, "confirm", ""),
		Detail:      reason,
		DurationMS:  durationMS,
	})
	meta.Status = status
	meta.Verdict = PocVerdictInconclusive
	meta.Action = auditProofActionDowngraded
	meta.Confirmed = false
	meta.Reason = "head sandbox PoC reproduced the finding and base did not, but re-exploit confirmation " + status + "; downgraded to hardening (advisory)"
	finding.Scope = findingScopeHardening
	return finding, meta
}

func (g *auditProofGate) downgradeForError(finding ReviewFinding, meta AuditProofGate, err error, parent context.Context, action, evidenceRef string) (ReviewFinding, AuditProofGate) {
	status := auditProofStatusForError(err, parent)
	reason := auditProofDetail(auditProofReasonForError(err, status))
	meta.Status = status
	meta.Verdict = PocVerdictInconclusive
	meta.Action = auditProofActionDowngraded
	meta.Confirmed = false
	meta.Reason = reason
	meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
		Step:        len(meta.ExplorationGraph) + 1,
		Kind:        "tried",
		Action:      action,
		Status:      status,
		EvidenceRef: evidenceRef,
		Detail:      reason,
		DurationMS:  0,
	})
	finding.Scope = findingScopeHardening
	return finding, meta
}

func classifyAuditProofOutcome(outcome auditProofRunOutcome) string {
	switch outcome.Verdict {
	case PocVerdictProven:
		if outcome.ProbeCompleted {
			return PocVerdictProven
		}
	case PocVerdictUnproven:
		if outcome.ProbeCompleted {
			return PocVerdictUnproven
		}
	}
	return PocVerdictInconclusive
}

func auditProofVerdictForStatus(status string) string {
	switch status {
	case PocVerdictProven, PocVerdictUnproven:
		return status
	default:
		return PocVerdictInconclusive
	}
}

func auditProofExplorationKind(status string) string {
	switch status {
	case PocVerdictProven:
		return "proven"
	case PocVerdictUnproven:
		return "failed"
	default:
		return "tried"
	}
}

func auditProofStatusForError(err error, parent context.Context) string {
	if err == nil {
		return auditProofStatusError
	}
	if errors.Is(err, context.DeadlineExceeded) || (parent != nil && errors.Is(parent.Err(), context.DeadlineExceeded)) {
		return auditProofStatusTimeout
	}
	if errors.Is(err, context.Canceled) {
		return auditProofStatusTimeout
	}
	return auditProofStatusError
}

func auditProofReasonForError(err error, status string) string {
	if err == nil {
		return "sandbox proof failed without an error detail; downgraded to hardening (advisory)"
	}
	if errors.Is(err, errAuditProofSandboxUnavailable) {
		return "sandbox PoC proof runner is not configured; downgraded to hardening (advisory)"
	}
	if status == auditProofStatusTimeout {
		return "sandbox PoC proof timed out; downgraded to hardening (advisory): " + err.Error()
	}
	return "sandbox PoC proof error; downgraded to hardening (advisory): " + err.Error()
}

func auditProofDetail(text string) string {
	clean := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(text, "\r", " "), "\n", " "))
	clean = redactSecretsInText(clean)
	if clean == "" {
		return ""
	}
	return truncateUTF8Runes(clean, 240, "...")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func generateAuditProofID(index int) string {
	if id, err := generatePocID(); err == nil && id != "" {
		return id
	}
	return fmt.Sprintf("poc-gate-%d-%d", index+1, time.Now().UnixNano())
}

func auditProofEvidenceRef(proofID, role, evidenceHash string) string {
	ref := "sandbox://proof/" + proofID + "/" + role
	if evidenceHash != "" {
		ref += "#sha256:" + evidenceHash
	}
	return ref
}

// attachSuggestedPatch records the optional AutoFix PR draft suggestion and,
// when a candidate patch is available, retests it inside the sandbox by
// rerunning the PoC against the patched files. It never merges anything.
func (g *auditProofGate) attachSuggestedPatch(ctx context.Context, finding *ReviewFinding, meta *AuditProofGate, files []ReviewContentItem, index int) {
	auditFinding := auditProofFindingForSandbox(*finding, index)
	patch := &AuditSuggestedPatch{
		Kind:      "pr_draft_suggestion",
		Status:    "not_generated",
		AutoMerge: false,
		Note:      "no AutoFix patch generator is wired in the review path; suggested_patch is populated only when a patch candidate is supplied",
	}
	if g.patchSuggester == nil {
		meta.SuggestedPatch = patch
		return
	}
	candidate, ok, err := g.patchSuggester.SuggestPatch(ctx, *finding, files)
	if err != nil || !ok || len(candidate.Files) == 0 {
		meta.SuggestedPatch = patch
		return
	}
	patch.Status = auditProofStatusSuggested
	patch.Source = candidate.Source
	patch.Summary = auditProofDetail(candidate.Summary)
	patch.ProposalURL = candidate.ProposalURL
	meta.SuggestedPatch = patch
	retest := g.retestPatch(ctx, auditFinding, files, candidate.Files, meta.Language, PocVerdictProven)
	patch.Retest = &retest
	switch retest.Status {
	case auditProofStatusPassed:
		patch.Status = "retested_passed"
	case auditProofStatusFailed:
		patch.Status = "retested_failed"
	default:
		patch.Status = "retest_inconclusive"
	}
	stepKind := "tried"
	switch retest.Status {
	case auditProofStatusPassed:
		stepKind = "proven"
	case auditProofStatusFailed:
		stepKind = "failed"
	}
	meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
		Step:        len(meta.ExplorationGraph) + 1,
		Kind:        stepKind,
		Action:      "patch_retest",
		Status:      retest.Status,
		EvidenceRef: retest.EvidenceRef,
		Detail:      retest.Reason,
		DurationMS:  retest.DurationMS,
	})
}

// retestPatch applies a candidate patch to the staged files in the sandbox
// and reruns the PoC: pass means the exploit no longer reproduces on the
// patched copy.
func (g *auditProofGate) retestPatch(ctx context.Context, auditFinding AuditFinding, files, patchFiles []ReviewContentItem, language, beforeVerdict string) AuditPatchRetest {
	started := time.Now()
	retest := AuditPatchRetest{
		Status:        auditProofStatusFailed,
		BeforeVerdict: beforeVerdict,
		AfterVerdict:  PocVerdictInconclusive,
	}
	if beforeVerdict != PocVerdictProven {
		retest.Status = auditProofStatusNotRun
		retest.Reason = "fail-before baseline was not proven; patch retest is not applicable"
		return retest
	}
	patched := mergePatchFiles(files, patchFiles)
	runCtx, cancel := context.WithTimeout(ctx, g.effectiveRunTimeout())
	after, err := g.runner.RunProof(runCtx, auditFinding, patched, language)
	cancel()
	retest.DurationMS = time.Since(started).Milliseconds()
	if err != nil {
		status := auditProofStatusForError(err, ctx)
		retest.Status = "inconclusive"
		retest.Reason = auditProofDetail("patch retest " + status + ": " + err.Error())
		return retest
	}
	afterStatus := classifyAuditProofOutcome(after)
	retest.AfterVerdict = auditProofVerdictForStatus(afterStatus)
	retest.EvidenceRef = "sandbox://proof/" + generateAuditProofID(0) + "/patch-retest#" + after.EvidenceHash
	retest.Reason = auditProofDetail(after.Reason)
	switch afterStatus {
	case PocVerdictUnproven:
		retest.Status = auditProofStatusPassed
		retest.Reason = auditProofDetail(firstNonEmpty(after.Reason, "exploit no longer reproduced on the patched copy"))
	case PocVerdictProven:
		retest.Status = auditProofStatusFailed
		retest.Reason = auditProofDetail(firstNonEmpty(after.Reason, "exploit still reproduced after applying the patch"))
	default:
		retest.Status = "inconclusive"
	}
	return retest
}

// ---- base reconstruction for differential proof ----

// reconstructBaseFiles returns the staged file set with the finding's file
// replaced by its base version, reconstructed by reverse-applying that
// file's hunks from the unified diff onto the head content. Other files are
// unchanged. A file added by the change is removed for the base run. Any
// missing or unparseable diff, missing head content, or hunk that does not
// match the head content is an error: the differential is inconclusive and
// the finding downgrades to advisory (fail-closed).
func reconstructBaseFiles(files []ReviewContentItem, finding ReviewFinding, diff string) ([]ReviewContentItem, error) {
	if strings.TrimSpace(diff) == "" {
		return nil, errors.New("diff context missing; base version cannot be reconstructed")
	}
	parsed := parseUnifiedDiff(diff)
	if len(parsed) == 0 {
		return nil, errors.New("diff context is not a unified diff; base version cannot be reconstructed")
	}
	df, ok := diffFileForFinding(parsed, finding.File)
	if !ok {
		return nil, fmt.Errorf("finding file %q not present in diff context", finding.File)
	}
	if df.binary {
		return nil, errors.New("finding file is binary in the diff; base version cannot be reconstructed")
	}
	if df.deleted {
		return nil, errors.New("finding file is deleted by the diff; no head version to prove against")
	}
	headIdx := -1
	for i, f := range files {
		if f.Path == finding.File || f.Path == df.newPath {
			headIdx = i
			break
		}
	}
	if headIdx < 0 {
		base := finding.File
		if j := strings.LastIndex(base, "/"); j >= 0 {
			base = base[j+1:]
		}
		matches := 0
		for i, f := range files {
			name := f.Path
			if j := strings.LastIndex(name, "/"); j >= 0 {
				name = name[j+1:]
			}
			if name == base {
				headIdx = i
				matches++
			}
		}
		if matches != 1 {
			return nil, fmt.Errorf("head content for finding file %q is not staged", finding.File)
		}
	}
	out := append([]ReviewContentItem(nil), files...)
	if df.oldPath == "/dev/null" {
		// File added by this change: the base run stages everything else.
		return append(out[:headIdx], out[headIdx+1:]...), nil
	}
	if len(df.hunks) == 0 {
		return nil, errors.New("diff carries no hunks for the finding file; base version cannot be reconstructed")
	}
	baseContent, err := reverseApplyDiffHunks(files[headIdx].Content, df)
	if err != nil {
		return nil, err
	}
	out[headIdx].Content = baseContent
	return out, nil
}

func diffFileForFinding(parsed []diffFile, path string) (diffFile, bool) {
	for _, df := range parsed {
		if df.newPath == path {
			return df, true
		}
	}
	base := path
	if j := strings.LastIndex(base, "/"); j >= 0 {
		base = base[j+1:]
	}
	var found *diffFile
	matches := 0
	for i := range parsed {
		name := parsed[i].newPath
		if j := strings.LastIndex(name, "/"); j >= 0 {
			name = name[j+1:]
		}
		if name == base && base != "" {
			found = &parsed[i]
			matches++
		}
	}
	if matches == 1 {
		return *found, true
	}
	return diffFile{}, false
}

// reverseApplyDiffHunks rebuilds base content from head content by replacing
// each hunk's new-side lines (context + added) with its old-side lines
// (context + removed). Head content may be a windowed excerpt, so a hunk is
// located first at its declared new-start position and otherwise by unique
// exact segment match; an unmatched or ambiguous hunk is an error.
func reverseApplyDiffHunks(head string, df diffFile) (string, error) {
	lines := strings.Split(head, "\n")
	type splice struct {
		start  int
		newLen int
		old    []string
	}
	splices := make([]splice, 0, len(df.hunks))
	for _, hunk := range df.hunks {
		if hunk.remainingOld != 0 || hunk.remainingNew != 0 {
			return "", errors.New("diff hunk is truncated; base version cannot be reconstructed")
		}
		var newSide, oldSide []string
		for _, line := range hunk.lines {
			switch {
			case strings.HasPrefix(line, "\\"):
				// No-newline marker: no content on either side.
			case strings.HasPrefix(line, "+"):
				newSide = append(newSide, line[1:])
			case strings.HasPrefix(line, "-"):
				oldSide = append(oldSide, line[1:])
			case strings.HasPrefix(line, " "):
				newSide = append(newSide, line[1:])
				oldSide = append(oldSide, line[1:])
			default:
				// Blank context emitted without its leading space.
				newSide = append(newSide, line)
				oldSide = append(oldSide, line)
			}
		}
		start := -1
		declared := hunk.newStart - 1
		if len(newSide) == 0 {
			declared = hunk.newStart
		}
		if segmentMatchesAt(lines, newSide, declared) {
			start = declared
		} else {
			matches := 0
			for i := 0; i+len(newSide) <= len(lines); i++ {
				if segmentMatchesAt(lines, newSide, i) {
					start = i
					matches++
				}
			}
			if matches != 1 {
				return "", errors.New("diff hunk does not match the staged head content; base version cannot be reconstructed")
			}
		}
		splices = append(splices, splice{start: start, newLen: len(newSide), old: oldSide})
	}
	// Apply from last to first so earlier offsets stay valid; overlapping
	// splices mean the head excerpt cannot be trusted as a base source.
	for i := len(splices) - 1; i >= 0; i-- {
		sp := splices[i]
		if i+1 < len(splices) && sp.start+sp.newLen > splices[i+1].start {
			return "", errors.New("diff hunks overlap in the staged head content; base version cannot be reconstructed")
		}
		next := make([]string, 0, len(lines)-sp.newLen+len(sp.old))
		next = append(next, lines[:sp.start]...)
		next = append(next, sp.old...)
		next = append(next, lines[sp.start+sp.newLen:]...)
		lines = next
	}
	return strings.Join(lines, "\n"), nil
}

func segmentMatchesAt(lines, segment []string, start int) bool {
	if start < 0 || start+len(segment) > len(lines) {
		return false
	}
	for i, want := range segment {
		if lines[start+i] != want {
			return false
		}
	}
	return true
}

// ---- asset graph extraction ----

var (
	auditFuncPatterns = []*regexp.Regexp{
		regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
		regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
		regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`),
		regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(`),
		regexp.MustCompile(`^\s*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*(?:get\s+|set\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^;]*\)\s*(?::\s*[^{]+)?\{\s*$`),
		regexp.MustCompile(`^\s*(?:public\s+|private\s+|protected\s+|static\s+)*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
	}
	auditNonFunctionWords = map[string]bool{
		"if": true, "for": true, "while": true, "switch": true, "catch": true,
		"with": true, "function": true, "return": true, "else": true, "do": true,
	}
	auditRouteVerbRe  = regexp.MustCompile(`(?:app|router|server)\.(GET|POST|PUT|PATCH|DELETE|get|post|put|patch|delete|all)\(\s*['"]([^'"]+)['"]`)
	auditFlaskRouteRe = regexp.MustCompile(`@(?:app|router|blueprint)\.(?:route|get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]`)
	auditGoHandleRe   = regexp.MustCompile(`(?:HandleFunc|Handle)\(\s*"([^"]+)"`)
	auditHTTPVerbRe   = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\s+['"]?(/[A-Za-z0-9_./{}:\-]+)`)
	auditBarePathRe   = regexp.MustCompile("(?:^|[\\s'\"(`])(/[A-Za-z0-9_\\-]+(?:/[A-Za-z0-9_{}:\\-]+)+)")
	auditAuthTerms    = []string{"authentication", "authorization", "auth", "oauth", "token", "session", "jwt", "permission", "allowlist", "credential", "cookie", "login", "password", "bearer", "signature", "csrf", "nonce", "capability", "tenant"}
	auditAuthTermRe   = func() map[string]*regexp.Regexp {
		out := make(map[string]*regexp.Regexp, len(auditAuthTerms))
		for _, term := range auditAuthTerms {
			out[term] = regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(term) + `\b`)
		}
		return out
	}()
)

func buildAuditAssetGraph(finding ReviewFinding, files []ReviewContentItem) AuditAssetGraph {
	graph := AuditAssetGraph{Nodes: []AuditGraphNode{}}
	filePath := strings.TrimSpace(finding.File)
	if filePath == "" {
		filePath = "unknown"
	}
	fileID := "file:" + filePath
	fileRef := "file:" + filePath
	if finding.Line > 0 {
		fileRef += ":" + strconv.Itoa(finding.Line)
	}
	graph.Nodes = append(graph.Nodes, AuditGraphNode{
		ID:          fileID,
		Kind:        "file",
		Label:       truncateUTF8Runes(filePath, 160, "..."),
		File:        filePath,
		Line:        finding.Line,
		EvidenceRef: fileRef,
	})

	content, hasContent := auditFileContent(files, finding.File)
	var lines []string
	if hasContent {
		lines = strings.Split(content, "\n")
	}
	anchor := finding.Line
	if anchor < 1 {
		anchor = 1
	}
	if len(lines) > 0 && anchor > len(lines) {
		anchor = len(lines)
	}

	// function node: nearest enclosing function declaration above the anchor
	if len(lines) > 0 {
		start := anchor - 1
		lower := start - maxAuditProofGateAssetScanLines
		if lower < 0 {
			lower = 0
		}
		for i := start; i >= lower; i-- {
			name, ok := auditFunctionNameAtLine(lines[i])
			if !ok {
				continue
			}
			id := "function:" + name
			if !auditGraphHasNode(graph.Nodes, id) {
				graph.Nodes = append(graph.Nodes, AuditGraphNode{
					ID:          id,
					Kind:        "function",
					Label:       truncateUTF8Runes(name, 120, "..."),
					File:        filePath,
					Line:        i + 1,
					EvidenceRef: "file:" + filePath + ":" + strconv.Itoa(i+1),
				})
			}
			graph.Edges = append(graph.Edges, AuditGraphEdge{From: fileID, To: id, Kind: "defines"})
			break
		}
	}

	// endpoint nodes from finding text and nearby source lines
	nearbyLines := auditNearbySource(lines, anchor, 12)
	for _, ep := range auditExtractEndpoints(finding, nearbyLines) {
		id := "endpoint:" + ep.label
		if !auditGraphHasNode(graph.Nodes, id) {
			graph.Nodes = append(graph.Nodes, AuditGraphNode{
				ID:          id,
				Kind:        "endpoint",
				Label:       truncateUTF8Runes(ep.label, 120, "..."),
				File:        filePath,
				Line:        ep.line,
				EvidenceRef: ep.evidenceRef,
			})
		}
		if fnID := firstAuditGraphNode(graph.Nodes, "function"); fnID != "" {
			graph.Edges = append(graph.Edges, AuditGraphEdge{From: fnID, To: id, Kind: "handles"})
		} else {
			graph.Edges = append(graph.Edges, AuditGraphEdge{From: fileID, To: id, Kind: "contains"})
		}
	}

	// auth_flow nodes when auth-related terms are touched
	text := strings.ToLower(finding.Title + "\n" + finding.Evidence + "\n" + strings.Join(nearbyLines, "\n"))
	authAdded := 0
	for _, term := range auditAuthTerms {
		if authAdded >= 3 {
			break
		}
		if !auditAuthTermRe[term].MatchString(text) {
			continue
		}
		id := "auth_flow:" + term
		if auditGraphHasNode(graph.Nodes, id) {
			continue
		}
		graph.Nodes = append(graph.Nodes, AuditGraphNode{
			ID:          id,
			Kind:        "auth_flow",
			Label:       "auth flow: " + term,
			File:        filePath,
			Line:        finding.Line,
			EvidenceRef: fileRef,
		})
		authAdded++
		if epID := firstAuditGraphNode(graph.Nodes, "endpoint"); epID != "" {
			graph.Edges = append(graph.Edges, AuditGraphEdge{From: epID, To: id, Kind: "gated_by"})
		} else if fnID := firstAuditGraphNode(graph.Nodes, "function"); fnID != "" {
			graph.Edges = append(graph.Edges, AuditGraphEdge{From: fnID, To: id, Kind: "touches"})
		} else {
			graph.Edges = append(graph.Edges, AuditGraphEdge{From: fileID, To: id, Kind: "touches"})
		}
	}
	return graph
}

type auditEndpoint struct {
	label       string
	line        int
	evidenceRef string
}

func auditExtractEndpoints(finding ReviewFinding, nearbyLines []string) []auditEndpoint {
	type sourceText struct {
		text        string
		line        int
		evidenceRef string
	}
	findingRef := "finding:" + finding.File
	if finding.Line > 0 && finding.File != "" {
		findingRef = "finding:" + finding.File + ":" + strconv.Itoa(finding.Line)
	}
	sources := []sourceText{
		{text: finding.Title + "\n" + finding.Evidence, line: finding.Line, evidenceRef: findingRef},
	}
	for _, nl := range nearbyLines {
		idx := strings.Index(nl, ":")
		if idx <= 0 {
			continue
		}
		lineNo, err := strconv.Atoi(nl[:idx])
		if err != nil {
			continue
		}
		sources = append(sources, sourceText{
			text:        nl[idx+1:],
			line:        lineNo,
			evidenceRef: "file:" + finding.File + ":" + strconv.Itoa(lineNo),
		})
	}

	out := make([]auditEndpoint, 0, 2)
	seenPaths := map[string]bool{}
	add := func(label string, line int, ref string) {
		label = strings.TrimSpace(label)
		if label == "" || len(out) >= 2 {
			return
		}
		if !strings.HasPrefix(label, "/") && !strings.Contains(label, " /") {
			label = "/" + label
		}
		path := label
		if idx := strings.Index(label, " "); idx >= 0 {
			path = label[idx+1:]
		}
		if seenPaths[path] {
			return
		}
		if ref == "" {
			ref = "finding:" + finding.File
		}
		seenPaths[path] = true
		out = append(out, auditEndpoint{label: truncateUTF8Runes(label, 120, "..."), line: line, evidenceRef: ref})
	}
	for _, src := range sources {
		if m := auditRouteVerbRe.FindStringSubmatch(src.text); m != nil && m[1] != "" && m[2] != "" {
			verb := strings.ToUpper(m[1])
			if verb == "ALL" {
				verb = ""
			}
			add(strings.TrimSpace(verb+" "+m[2]), src.line, src.evidenceRef)
		}
		if m := auditFlaskRouteRe.FindStringSubmatch(src.text); m != nil && m[1] != "" {
			add(m[1], src.line, src.evidenceRef)
		}
		if m := auditGoHandleRe.FindStringSubmatch(src.text); m != nil && m[1] != "" {
			add(m[1], src.line, src.evidenceRef)
		}
		if m := auditHTTPVerbRe.FindStringSubmatch(src.text); m != nil && m[1] != "" && m[2] != "" {
			add(strings.ToUpper(m[1])+" "+m[2], src.line, src.evidenceRef)
		}
		if m := auditBarePathRe.FindStringSubmatch(src.text); m != nil && m[1] != "" {
			add(m[1], src.line, src.evidenceRef)
		}
		if len(out) >= 2 {
			break
		}
	}
	return out
}

func auditFileContent(files []ReviewContentItem, path string) (string, bool) {
	for _, f := range files {
		if f.Path == path {
			return f.Content, true
		}
	}
	base := path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		base = path[i+1:]
	}
	for _, f := range files {
		if f.Path == base {
			return f.Content, true
		}
	}
	return "", false
}

func auditFunctionNameAtLine(line string) (string, bool) {
	for _, re := range auditFuncPatterns {
		m := re.FindStringSubmatch(line)
		if len(m) == 2 && !auditNonFunctionWords[strings.ToLower(m[1])] {
			return m[1], true
		}
	}
	return "", false
}

func auditNearbySource(lines []string, anchor, radius int) []string {
	if len(lines) == 0 {
		return nil
	}
	if anchor < 1 {
		anchor = 1
	}
	lo := anchor - radius
	if lo < 1 {
		lo = 1
	}
	hi := anchor + radius
	if hi > len(lines) {
		hi = len(lines)
	}
	out := make([]string, 0, hi-lo+1)
	for i := lo; i <= hi; i++ {
		out = append(out, strconv.Itoa(i)+":"+lines[i-1])
	}
	return out
}

func auditGraphHasNode(nodes []AuditGraphNode, id string) bool {
	for _, n := range nodes {
		if n.ID == id {
			return true
		}
	}
	return false
}

func firstAuditGraphNode(nodes []AuditGraphNode, kind string) string {
	for _, n := range nodes {
		if n.Kind == kind {
			return n.ID
		}
	}
	return ""
}

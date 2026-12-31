package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

func autoFeedTestService(t *testing.T) *outcomeBankService {
	t.Helper()
	store, err := outcomebank.OpenStore(outcomebank.StoreConfig{IncludeDogfoodSeed: false})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	return &outcomeBankService{store: store}
}

func TestRecordProofOutcomeProvenFeedsUnprovenDoesNot(t *testing.T) {
	svc := autoFeedTestService(t)
	finding := AuditFinding{File: "a.go", Line: 10, Title: "nil deref", Category: "error-handling"}
	for _, verdict := range []string{PocVerdictUnproven, PocVerdictInconclusive, ""} {
		if svc.recordProofOutcome("owner/repo", finding, verdict) {
			t.Fatalf("verdict %q fed the outcome bank; only proven may feed", verdict)
		}
	}
	if got := svc.aggregateStats().Total; got != 0 {
		t.Fatalf("total after undecided verdicts = %d; want 0", got)
	}
	if !svc.recordProofOutcome("owner/repo", finding, PocVerdictProven) {
		t.Fatal("proven verdict did not feed")
	}
	// Re-proof of the same finding dedupes.
	svc.recordProofOutcome("owner/repo", finding, PocVerdictProven)
	stats := svc.aggregateStats()
	if stats.Total != 1 || stats.ByOutcome[string(outcomebank.OutcomeAccepted)] != 1 ||
		stats.BySource[string(outcomebank.SourceProofGate)] != 1 {
		t.Fatalf("stats after proven re-feed = %+v; want one accepted proof_gate record", stats)
	}
}

func TestRecordProofGateOutcomesConfirmedOnly(t *testing.T) {
	svc := autoFeedTestService(t)
	findings := []ReviewFinding{
		{File: "a.go", Line: 1, Title: "proven confirmed", ProofGate: &AuditProofGate{Verdict: PocVerdictProven, Confirmed: true}},
		{File: "b.go", Line: 2, Title: "proven unconfirmed", ProofGate: &AuditProofGate{Verdict: PocVerdictProven, Confirmed: false}},
		{File: "c.go", Line: 3, Title: "unproven", ProofGate: &AuditProofGate{Verdict: PocVerdictUnproven, Confirmed: false}},
		{File: "d.go", Line: 4, Title: "inconclusive", ProofGate: &AuditProofGate{Verdict: PocVerdictInconclusive, Confirmed: false}},
		{File: "e.go", Line: 5, Title: "not gated"},
	}
	if got := recordProofGateOutcomes(svc.store, "owner/repo", findings); got != 1 {
		t.Fatalf("recorded = %d; want exactly the confirmed-proven finding", got)
	}
	// Re-running the same review dedupes instead of double-counting.
	recordProofGateOutcomes(svc.store, "owner/repo", findings)
	if got := svc.aggregateStats().Total; got != 1 {
		t.Fatalf("total after re-run = %d; want 1", got)
	}
}

func TestTandemAdjudicationHandlerAuthPendingAndDedupe(t *testing.T) {
	const token = "test-admin-token-0123456789abcdef"
	t.Setenv(adminIssueTokenEnv, token)
	t.Setenv("MERGEVET_ADMIN_ISSUE_TOKEN", token)
	svc := autoFeedTestService(t)
	handler := svc.tandemAdjudicationHandler()
	fingerprint := outcomebank.HashFindingFingerprint("", "a.go", 10, "nil deref")

	post := func(remoteAddr, presentedToken, verdict string) *httptest.ResponseRecorder {
		body := `{"candidate_id":"0123456789abcdef","verdict":"` + verdict +
			`","finding_fingerprint":"` + fingerprint + `","language":"Go"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/internal/outcomes/tandem-adjudication", strings.NewReader(body))
		req.RemoteAddr = remoteAddr
		if presentedToken != "" {
			req.Header.Set(adminIssueTokenHeader, presentedToken)
		}
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}

	if rec := post("203.0.113.9:1234", token, "real"); rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback status = %d; want 403", rec.Code)
	}
	if rec := post("127.0.0.1:1234", "wrong-token-0123456789abcdef00", "real"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad token status = %d; want 401", rec.Code)
	}
	if rec := post("127.0.0.1:1234", token, "pending_adjudication"); rec.Code != http.StatusBadRequest {
		t.Fatalf("pending verdict status = %d; want 400 (pending never feeds)", rec.Code)
	}
	if got := svc.aggregateStats().Total; got != 0 {
		t.Fatalf("total before decided verdict = %d; want 0", got)
	}

	rec := post("127.0.0.1:1234", token, "real")
	if rec.Code != http.StatusCreated {
		t.Fatalf("decided verdict status = %d body=%s; want 201", rec.Code, rec.Body.String())
	}
	var resp tandemAdjudicationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Recorded || resp.Outcome != outcomebank.OutcomeAccepted ||
		resp.Source != outcomebank.SourceTandemAdjudication {
		t.Fatalf("response = %+v; want recorded accepted tandem_adjudication", resp)
	}
	// Re-adjudication of the same candidate dedupes (200, still one record).
	rec = post("127.0.0.1:1234", token, "false_positive")
	if rec.Code != http.StatusOK {
		t.Fatalf("re-adjudication status = %d; want 200", rec.Code)
	}
	stats := svc.aggregateStats()
	if stats.Total != 1 || stats.ByOutcome[string(outcomebank.OutcomeFalsePositive)] != 1 {
		t.Fatalf("stats after re-adjudication = %+v; want one false_positive record", stats)
	}
}

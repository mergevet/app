package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/bugbank"
	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

// Outcome Bank auto-feed: decided verdicts from the sandbox proof gate
// and tandem MergeVet/CodeRabbit adjudication feed the Outcome Bank so
// pattern weights learn from real dispositions instead of only the
// dogfood seed. Only decided verdicts feed:
//
//   - proof proven (canary-verified, and re-exploit-confirmed on the
//     review gate) -> accepted (confirmed true positive, not fixed);
//   - proof unproven/inconclusive -> never feeds, stays adjudicable;
//   - tandem entries feed only after operator adjudication with a
//     decided verdict; pending_adjudication never feeds.
//
// Records are metadata-only (hashed fingerprint + hashed actor, no code,
// no finding text, no repository name) and dedupe on
// (finding_fingerprint, actor_hash), so re-proofs, re-reviews and
// re-adjudications update one record instead of inflating totals.
// Auto-feed records never overwrite an explicit developer disposition
// (enforced in outcomebank.Store.Record).

// recordAutoFeedOutcome stores one auto-fed outcome. It returns the
// stored record, whether an existing record was updated, and whether
// this call actually wrote an auto-feed record (false when an explicit
// disposition already owned the dedupe key). Fail-open: errors are
// logged, never propagated into review/proof paths.
func recordAutoFeedOutcome(
	store *outcomebank.Store,
	stableIDNamespace, stableIDKey string,
	fingerprint string,
	outcome outcomebank.Outcome,
	patternIDs []string,
	category, language, actorHash string,
	source outcomebank.Source,
	now time.Time,
) (outcomebank.OutcomeRecord, bool, bool) {
	if store == nil {
		return outcomebank.OutcomeRecord{}, false, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	stored, updated, err := store.Record(outcomebank.OutcomeRecord{
		Version:            outcomebank.RecordVersion,
		ID:                 outcomebank.DeterministicID(stableIDNamespace, stableIDKey),
		FindingFingerprint: fingerprint,
		Outcome:            outcome,
		PatternIDs:         patternIDs,
		Category:           category,
		Language:           language,
		ActorHash:          actorHash,
		Timestamp:          now.UTC(),
		Source:             source,
	})
	if err != nil {
		log.Printf("veriforge platform: outcome auto-feed record failed: %s", sanitizeForLog(err.Error()))
		return outcomebank.OutcomeRecord{}, false, false
	}
	if stored.Source != source {
		// An explicit developer disposition already owns this finding.
		return stored, false, false
	}
	return stored, updated, true
}

func proofActorHash(repository string) string {
	repo := strings.ToLower(strings.TrimSpace(repository))
	if repo == "" {
		repo = "unknown"
	}
	return outcomebank.HashActor("repo", repo)
}

// recordProofOutcome auto-feeds a decided sandbox proof verdict for an
// audit finding. Only "proven" feeds (accepted); unproven and
// inconclusive verdicts are ignored here by design. The fingerprint is
// job-independent so proving the same finding in a later audit job
// dedupes instead of double-counting.
func (s *outcomeBankService) recordProofOutcome(repository string, finding AuditFinding, verdict string) bool {
	if s == nil || s.store == nil {
		return false
	}
	outcome, ok := outcomebank.MapProofVerdict(verdict)
	if !ok {
		return false
	}
	fingerprint := outcomebank.HashFindingFingerprint("", finding.File, finding.Line, finding.Title)
	now := time.Now().UTC()
	if s.now != nil {
		now = s.now().UTC()
	}
	_, _, recorded := recordAutoFeedOutcome(
		s.store, "proof_gate", fingerprint, fingerprint, outcome,
		hardNegativePatternIDs(finding.PatternHintIDs),
		hardNegativeCategory(finding.Category),
		hardNegativeLanguage(finding),
		proofActorHash(repository),
		outcomebank.SourceProofGate, now,
	)
	return recorded
}

// recordProofGateOutcomes auto-feeds every re-exploit-confirmed proven
// finding from the review proof gate. Findings without gate metadata,
// unproven/inconclusive verdicts, and proven-but-unconfirmed verdicts
// never feed. Returns how many records were written or updated.
func recordProofGateOutcomes(store *outcomebank.Store, repository string, findings []ReviewFinding) int {
	if store == nil {
		return 0
	}
	recorded := 0
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		if f.ProofGate == nil || !f.ProofGate.Confirmed {
			continue
		}
		outcome, ok := outcomebank.MapProofVerdict(f.ProofGate.Verdict)
		if !ok {
			continue
		}
		fingerprint := outcomebank.HashFindingFingerprint("", f.File, f.Line, f.Title)
		if seen[fingerprint] {
			continue
		}
		seen[fingerprint] = true
		language := "Other"
		if derived, okLang := bugbank.LanguageFromPath(f.File); okLang && outcomebank.ValidLanguages[derived] {
			language = derived
		}
		if _, _, wrote := recordAutoFeedOutcome(
			store, "proof_gate", fingerprint, fingerprint, outcome,
			nil, "uncategorized", language,
			proofActorHash(repository),
			outcomebank.SourceProofGate, time.Now().UTC(),
		); wrote {
			recorded++
		}
	}
	return recorded
}

var tandemCandidateIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

type tandemAdjudicationRequest struct {
	CandidateID        string   `json:"candidate_id"`
	Verdict            string   `json:"verdict"`
	FindingFingerprint string   `json:"finding_fingerprint"`
	Category           string   `json:"category,omitempty"`
	Language           string   `json:"language,omitempty"`
	PatternIDs         []string `json:"pattern_ids,omitempty"`
}

type tandemAdjudicationResponse struct {
	ID        string              `json:"id"`
	Updated   bool                `json:"updated"`
	Recorded  bool                `json:"recorded"`
	Outcome   outcomebank.Outcome `json:"outcome"`
	Source    outcomebank.Source  `json:"source"`
	Timestamp string              `json:"timestamp"`
}

// tandemAdjudicationHandler is the operator-only auto-feed endpoint the
// tandem review tool calls when an operator adjudicates a queue entry
// (tools/tandem-review/tandem_review.py adjudicate). Like admin key
// issuance it is loopback-only, rejects public ingress, requires the
// configured admin token, and is 404-blocked in the dashboard nginx.
// Only decided verdicts feed; a pending verdict is rejected so an
// undecided entry can never reach the bank through this path.
func (s *outcomeBankService) tandemAdjudicationHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !isLoopbackRemoteAddr(r.RemoteAddr) || r.Header.Get("X-Veriforge-Public-Ingress") == "1" {
			writeError(w, http.StatusForbidden, "tandem_adjudication_loopback_only", "tandem adjudication auto-feed is loopback only")
			return
		}
		configured, err := resolveAdminIssueToken(mergevetGetenv, "")
		if err != nil {
			log.Printf("veriforge platform: tandem adjudication auto-feed unavailable: %v", err)
			writeError(w, http.StatusServiceUnavailable, "tandem_adjudication_not_configured", "tandem adjudication auto-feed is not configured")
			return
		}
		presented := strings.TrimSpace(r.Header.Get(adminIssueTokenHeader))
		if presented == "" || !constantTimeTokenEqual(presented, configured) {
			writeError(w, http.StatusUnauthorized, "tandem_adjudication_unauthorized", "invalid admin token")
			return
		}
		if s == nil || s.store == nil {
			writeError(w, http.StatusServiceUnavailable, "outcome_bank_unavailable", "outcome bank storage is unavailable")
			return
		}

		var req tandemAdjudicationRequest
		if r.ContentLength > maxOutcomeBodyBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "tandem adjudication payload exceeds 8 KiB metadata-only limit")
			return
		}
		body := bufio.NewReader(http.MaxBytesReader(w, r.Body, maxOutcomeBodyBytes))
		decoder := json.NewDecoder(body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "tandem adjudication payload exceeds 8 KiB metadata-only limit")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_tandem_adjudication_request", "invalid tandem adjudication payload; only metadata fields are accepted (no source code)")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_tandem_adjudication_request", "request body must contain a single JSON object")
			return
		}

		candidateID := strings.ToLower(strings.TrimSpace(req.CandidateID))
		if !tandemCandidateIDPattern.MatchString(candidateID) {
			writeError(w, http.StatusBadRequest, "invalid_candidate_id", "candidate_id must be the 16-hex tandem queue candidate id")
			return
		}
		outcome, ok := outcomebank.MapTandemVerdict(req.Verdict)
		if !ok {
			writeError(w, http.StatusBadRequest, "undecided_verdict", "verdict must be decided: real, fixed, false_positive, or rejected; pending entries never feed the outcome bank")
			return
		}
		fingerprint := strings.ToLower(strings.TrimSpace(req.FindingFingerprint))
		if !outcomebank.IsSHA256Hex(fingerprint) {
			writeError(w, http.StatusBadRequest, "invalid_finding_fingerprint", "finding_fingerprint must be a 64-character lowercase SHA-256 hex digest")
			return
		}
		category, okCat := outcomebank.NormalizeCategory(req.Category)
		if !okCat {
			writeError(w, http.StatusBadRequest, "invalid_category", "category must be a supported Veriforge taxonomy label")
			return
		}
		language, okLang := outcomebank.NormalizeLanguage(req.Language)
		if !okLang {
			writeError(w, http.StatusBadRequest, "invalid_language", "language is not in the supported Veriforge language set")
			return
		}
		patternIDs, err := outcomebank.NormalizePatternIDs(req.PatternIDs)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_pattern_ids", err.Error())
			return
		}

		now := time.Now().UTC()
		if s.now != nil {
			now = s.now().UTC()
		}
		stored, updated, recorded := recordAutoFeedOutcome(
			s.store, "tandem_adjudication", candidateID, fingerprint, outcome,
			patternIDs, category, language,
			outcomebank.HashActor("tandem_adjudication", "operator"),
			outcomebank.SourceTandemAdjudication, now,
		)
		if stored.ID == "" {
			writeError(w, http.StatusServiceUnavailable, "outcome_persist_failed", "outcome could not be durably stored")
			return
		}
		statusCode := http.StatusCreated
		if updated || !recorded {
			statusCode = http.StatusOK
		}
		writeJSON(w, statusCode, tandemAdjudicationResponse{
			ID:        stored.ID,
			Updated:   updated,
			Recorded:  recorded,
			Outcome:   stored.Outcome,
			Source:    stored.Source,
			Timestamp: stored.Timestamp.UTC().Format(time.RFC3339),
		})
	}
}

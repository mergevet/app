package outcomebank

import "strings"

// Auto-feed mapping for decided verdicts from the sandbox proof gate and
// tandem MergeVet/CodeRabbit adjudication.
//
// Honesty rules:
//   - A sandbox-proven finding is a confirmed true positive, not a fix:
//     no code change has been observed, so it maps to OutcomeAccepted,
//     never OutcomeFixed.
//   - Unproven and inconclusive proofs map to nothing. A PoC that did
//     not reproduce may be a false positive or merely a weak harness;
//     recording it as false_positive would fabricate a disposition.
//     Such findings stay available for adjudication (and are already
//     recorded as hard negatives by the proof path).
//   - Tandem queue entries feed only after an operator adjudicates
//     them. Pending entries map to nothing.

// MapProofVerdict maps a decided sandbox proof verdict onto an outcome.
// Only "proven" feeds; every other verdict returns ok=false.
func MapProofVerdict(verdict string) (Outcome, bool) {
	if strings.EqualFold(strings.TrimSpace(verdict), "proven") {
		return OutcomeAccepted, true
	}
	return "", false
}

// MapTandemVerdict maps an operator adjudication verdict for a tandem
// queue entry onto an outcome. "real" means the MergeVet-only finding
// was confirmed genuine (accepted, not fixed: adjudication alone does
// not prove a code change). Pending or unknown verdicts return
// ok=false so undecided entries never feed the bank.
func MapTandemVerdict(verdict string) (Outcome, bool) {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case "real", "accepted":
		return OutcomeAccepted, true
	case "fixed":
		return OutcomeFixed, true
	case "false_positive":
		return OutcomeFalsePositive, true
	case "rejected":
		return OutcomeRejected, true
	default:
		return "", false
	}
}

// IsAutoFeedSource reports whether source is a machine/operator
// auto-feed channel whose records must never overwrite an explicit
// developer disposition for the same finding.
func IsAutoFeedSource(source Source) bool {
	switch source {
	case SourceGitHubAppInferred, SourceProofGate, SourceTandemAdjudication:
		return true
	default:
		return false
	}
}

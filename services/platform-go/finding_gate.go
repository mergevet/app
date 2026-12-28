package main

import "strings"

// Deterministic finding verification gate.
//
// External random-PR calibration (28 Dec 2026, 50 public PRs, strict
// adjudication) measured 13 changed-line findings with only 1-2 true
// bugs. The false positives fell into classes a machine can check
// without another model call: duplicate findings on one anchor line,
// titles contradicted by their own quoted evidence, known-safe language
// idioms, and absence-of-assignment claims that excerpt gaps fabricate.
// A finding that fails the gate is demoted to the visible hardening
// bucket, never hidden and never counted as a PR finding: the claim may
// still be true, but it is unproven on the evidence shown, so it must
// not block a pull request.
//
// Gate fixtures in finding_gate_test.go are the real false-positive
// titles from that calibration run, kept as permanent regressions.

// absenceAssignmentPhrases mark claims that a value is never assigned.
// Excerpts are fragments: the assignment often sits outside the shown
// window (the archiveweb.page#404 false positive claimed a branch left
// type/payload unset; both were set a few lines below the hunk), so an
// absence claim is unproven by construction and demotes to hardening.
var absenceAssignmentPhrases = []string{
	"never set", "not set", "remains unset", "left unset",
	"leaves ", "unset", "never assigned", "not assigned",
	"never initialized", "not initialized", "never populated",
}

// gateDemotionReason returns a short reason when a changed-line finding
// fails the verification gate, or "" when it passes. seenAnchors holds
// file:line anchors of findings already kept as PR findings.
func gateDemotionReason(finding ReviewFinding, seenAnchors map[string]bool) string {
	title := strings.ToLower(finding.Title)
	evidence := finding.Evidence

	// One root cause is one finding: a second finding on the exact
	// anchor line of a kept finding is a duplicate angle on the same
	// code, not a second defect (maxexcloo/today#37 produced two
	// medium findings on karakeep.go:53, both false).
	anchor := finding.File + ":" + itoa(finding.Line)
	if finding.Line > 0 && seenAnchors[anchor] {
		return "duplicate anchor"
	}

	// Title contradicted by its own evidence: a "constant literal"
	// claim whose quoted line interpolates or increments is disproven
	// by the citation itself (voidful/PalmRender#359 grappleId).
	if (strings.Contains(title, "constant literal") || strings.Contains(title, "hardcoded")) &&
		(strings.Contains(evidence, "${") || strings.Contains(evidence, "++") || strings.Contains(evidence, "+=")) {
		return "evidence contradicts constant claim"
	}

	// Known-safe idiom: reading a nil map in Go returns the zero
	// value; only writes panic. A nil-map-read finding on a .go file
	// is a language-semantics false positive unless it claims a write.
	if strings.HasSuffix(strings.ToLower(finding.File), ".go") &&
		strings.Contains(title, "nil map") &&
		!strings.Contains(title, "write") && !strings.Contains(title, "assign") &&
		!strings.Contains(title, "panic") {
		return "go nil map read is safe"
	}

	// Regex grouping claim contradicted by evidence that already
	// contains a non-capturing group (horusdb/debezium#3).
	if (strings.Contains(title, "non-capturing") || strings.Contains(title, "not wrapped")) &&
		strings.Contains(evidence, "(?:") {
		return "evidence already groups the alternation"
	}

	// Absence-of-assignment claims are unproven from a fragment.
	for _, phrase := range absenceAssignmentPhrases {
		if strings.Contains(title, phrase) {
			return "absence claim unproven from excerpt"
		}
	}
	return ""
}

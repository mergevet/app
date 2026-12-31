package outcomebank

import (
	"testing"
	"time"
)

func TestMapProofVerdictOnlyProvenFeeds(t *testing.T) {
	if outcome, ok := MapProofVerdict("proven"); !ok || outcome != OutcomeAccepted {
		t.Fatalf("proven = %q,%v; want accepted,true (confirmed true positive, not fixed)", outcome, ok)
	}
	for _, verdict := range []string{"unproven", "inconclusive", "", "error", "timeout", "fixed"} {
		if outcome, ok := MapProofVerdict(verdict); ok {
			t.Fatalf("MapProofVerdict(%q) = %q,true; undecided verdicts must never feed", verdict, outcome)
		}
	}
}

func TestMapTandemVerdictDecidedOnly(t *testing.T) {
	cases := map[string]Outcome{
		"real":           OutcomeAccepted,
		"fixed":          OutcomeFixed,
		"false_positive": OutcomeFalsePositive,
		"rejected":       OutcomeRejected,
	}
	for verdict, want := range cases {
		if outcome, ok := MapTandemVerdict(verdict); !ok || outcome != want {
			t.Fatalf("MapTandemVerdict(%q) = %q,%v; want %q,true", verdict, outcome, ok, want)
		}
	}
	for _, verdict := range []string{"pending_adjudication", "pending", "", "unknown"} {
		if outcome, ok := MapTandemVerdict(verdict); ok {
			t.Fatalf("MapTandemVerdict(%q) = %q,true; pending must never feed", verdict, outcome)
		}
	}
}

func autoFeedRecord(source Source, outcome Outcome) OutcomeRecord {
	fingerprint := HashFindingFingerprint("", "a.go", 10, "nil deref")
	return OutcomeRecord{
		Version:            RecordVersion,
		ID:                 DeterministicID("proof_gate", fingerprint),
		FindingFingerprint: fingerprint,
		Outcome:            outcome,
		Category:           "uncategorized",
		Language:           "Go",
		ActorHash:          HashActor("repo", "owner/repo"),
		Timestamp:          time.Now().UTC(),
		Source:             source,
	}
}

func TestAutoFeedDedupeAndExplicitPrecedence(t *testing.T) {
	store, err := OpenStore(StoreConfig{IncludeDogfoodSeed: false})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	// Re-feeding the same decided verdict dedupes to one record.
	for i := 0; i < 3; i++ {
		if _, _, err := store.Record(autoFeedRecord(SourceProofGate, OutcomeAccepted)); err != nil {
			t.Fatalf("Record proof feed %d: %v", i, err)
		}
	}
	if got := store.AggregateStats(WeightConfig{}).Total; got != 1 {
		t.Fatalf("total after re-feed = %d; want 1", got)
	}
	// Re-adjudication updates the same record instead of adding one.
	if _, updated, err := store.Record(autoFeedRecord(SourceTandemAdjudication, OutcomeFalsePositive)); err != nil || !updated {
		t.Fatalf("re-adjudication updated=%v err=%v; want update", updated, err)
	}
	if got := store.AggregateStats(WeightConfig{}).Total; got != 1 {
		t.Fatalf("total after re-adjudication = %d; want 1", got)
	}
	// An explicit developer disposition overwrites the auto-feed record.
	explicit := autoFeedRecord(SourceAPI, OutcomeFixed)
	explicit.ID = DeterministicID("api", "explicit")
	if _, _, err := store.Record(explicit); err != nil {
		t.Fatalf("Record explicit: %v", err)
	}
	// After that, auto-feed must not overwrite the explicit record.
	stored, updated, err := store.Record(autoFeedRecord(SourceProofGate, OutcomeAccepted))
	if err != nil {
		t.Fatalf("Record proof feed after explicit: %v", err)
	}
	if updated || stored.Source != SourceAPI || stored.Outcome != OutcomeFixed {
		t.Fatalf("auto-feed overwrote explicit disposition: %+v updated=%v", stored, updated)
	}
	if got := store.AggregateStats(WeightConfig{}).Total; got != 1 {
		t.Fatalf("final total = %d; want 1", got)
	}
}

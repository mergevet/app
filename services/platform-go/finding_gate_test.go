package main

import "testing"

// Permanent fixtures: real false-positive titles from the 28 Dec 2026
// external random-50 calibration (strict adjudication), plus the true
// bug from the same run, which must keep passing the gate.
func TestGateDemotesCalibrationFalsePositives(t *testing.T) {
	cases := []struct {
		name    string
		finding ReviewFinding
		demote  bool
	}{
		{"constant literal contradicted by interpolation", ReviewFinding{
			Severity: "medium", File: "src/core/grapple-escape.ts", Line: 247,
			Title:    "grappleId is a constant literal, so every start() overwrites the previous grapple",
			Evidence: "const grappleId = `grapple-${++this.#seq}`;",
		}, true},
		{"go nil map read is safe", ReviewFinding{
			Severity: "medium", File: "karakeep.go", Line: 53,
			Title:    "Nil map read on error path in bookmark handler",
			Evidence: "if kept[id] {",
		}, true},
		{"regex already grouped", ReviewFinding{
			Severity: "medium", File: "HorusConnectorConfig.java", Line: 225,
			Title:    "Table include regex is not wrapped in a non-capturing group, so alternation escapes the prefix",
			Evidence: `return "(?i)(?:" + String.join("|", parts) + ")";`,
		}, true},
		{"absence of assignment from excerpt gap", ReviewFinding{
			Severity: "high", File: "src/downloader.ts", Line: 1005,
			Title:    "Revisit branch leaves type and payload unset",
			Evidence: "type = \"revisit\";",
		}, true},
		{"nil map read with named consequence passes", ReviewFinding{
			Severity: "medium", File: "jobs.go", Line: 10,
			Title:    "Nil map read skips every scheduled job",
			Evidence: "if scheduled[id] { run(job) }",
		}, false},
		{"hardcoded host with interpolation passes", ReviewFinding{
			Severity: "medium", File: "src/api.ts", Line: 3,
			Title:    "Hardcoded localhost routes requests to the wrong server",
			Evidence: "fetch(`http://localhost:8080/items/${id}`)",
		}, false},
		{"constant literal with redacted template evidence demotes", ReviewFinding{
			Severity: "medium", File: "src/core/grapple-escape.ts", Line: 247,
			Title:    "grappleId is a constant literal, so every start() overwrites the previous active grapple",
			Evidence: "const grappleId = `[REDACTED]`",
		}, true},
		{"arguments interpolation demotes to hardening", ReviewFinding{
			Severity: "medium", File: "PingService.cs", Line: 46,
			Title:    "Server IP interpolated into ping Arguments string without quoting",
			Evidence: "Arguments = pingArgs",
		}, true},
		{"true bug passes", ReviewFinding{
			Severity: "medium", File: "src/plumb/gatherers/model.py", Line: 161,
			Title:    "positive_rate crashes when a slice has only zero weights",
			Evidence: "return float(np.average(y_true, weights=w))",
		}, false},
		{"ignored revocation failure passes", ReviewFinding{
			Severity: "medium", File: "apps/accounts/views.py", Line: 284,
			Title:    "Password reset confirm ignores JWT revocation failure",
			Evidence: "_blacklist_tokens(user)",
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason := gateDemotionReason(tc.finding, map[string]string{})
			if tc.demote && reason == "" {
				t.Fatalf("expected demotion, passed gate")
			}
			if !tc.demote && reason != "" {
				t.Fatalf("expected pass, demoted: %s", reason)
			}
		})
	}
}

func TestGateDemotesDuplicateAnchor(t *testing.T) {
	seen := map[string]string{"karakeep.go:53": "Error from kept() is overwritten before being checked"}
	dup := ReviewFinding{Severity: "medium", File: "karakeep.go", Line: 53,
		Title: "kept() error overwritten without being checked", Evidence: "err = unbookmark()"}
	if gateDemotionReason(dup, seen) == "" {
		t.Fatal("same-anchor duplicate describing same defect must demote")
	}
	distinct := ReviewFinding{Severity: "medium", File: "karakeep.go", Line: 53,
		Title: "Bookmark handler leaks the response body", Evidence: "resp, err := client.Do(req)"}
	if gateDemotionReason(distinct, seen) != "" {
		t.Fatal("distinct defect on same anchor must pass")
	}
}

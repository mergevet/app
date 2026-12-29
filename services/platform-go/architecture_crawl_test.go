package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func structureTitles(findings []deterministicAuditFinding) string {
	var titles []string
	for _, finding := range findings {
		titles = append(titles, finding.Title)
	}
	return strings.Join(titles, "\n")
}

func TestStructureDocsVsCodeCatchesMissingEndpointAndPage(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nBind a workspace with `POST /v1/workspace/bind`, then open `/workspace-bind`.\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"POST /v1/open/reviews\", nil)\n\tmux.HandleFunc(\"GET /workspace\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	// Both claims sit on one line, so they merge into one finding that
	// names both defects.
	if len(findings) != 1 {
		t.Fatalf("expected 1 merged structure finding, got %d: %s", len(findings), structureTitles(findings))
	}
	for _, finding := range findings {
		if finding.Category != structureCategory || finding.Severity != "medium" || finding.File != "README.md" || finding.Line != 3 {
			t.Fatalf("unexpected finding shape: %+v", finding)
		}
	}
	if !strings.Contains(structureTitles(findings), "POST /v1/workspace/bind") ||
		!strings.Contains(structureTitles(findings), "/workspace-bind") {
		t.Fatalf("findings must name the missing claims: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeFixedCopyAndTrapsStayClean(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n" +
			"Submit with `POST /v1/open/reviews`, then open `/workspace`.\n" +
			"Poll `GET /v1/audits/{job_id}` or `GET /v1/audits/audit-0123456789abcdef01234567`.\n" +
			"Rotate with `POST /v1/admin/token/rotate`, `/revoke`.\n" +
			"Relative bases such as `/api` are not supported. State lives in `/tmp/demo`.\n" +
			"See [the guide](docs/guide.md) and `docs/guide.md`.\n"},
		{Path: "docs/guide.md", Content: "# Guide\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) {\n" +
			"\tmux.HandleFunc(\"POST /v1/open/reviews\", nil)\n" +
			"\tmux.HandleFunc(\"GET /workspace\", nil)\n" +
			"\tmux.HandleFunc(\"GET /v1/audits/{job_id}\", nil)\n" +
			"\tmux.HandleFunc(\"POST /v1/admin/token/rotate\", nil)\n" +
			"\tmux.HandleFunc(\"POST /v1/admin/token/revoke\", nil)\n}\n"},
	}
	findings, warnings := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("fixed copy and traps must stay clean, got: %s", structureTitles(findings))
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
}

func TestStructureDocsVsCodeDocsOnlyAndPartialStaySilent(t *testing.T) {
	docsOnly := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `POST /v1/workspace/bind`.\n"},
	}
	findings, warnings := structureFindings(docsOnly, nil, true)
	if len(findings) != 0 {
		t.Fatalf("docs-only bundle cannot prove absence, got: %s", structureTitles(findings))
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "docs-vs-code skipped") {
		t.Fatalf("docs-only skip must be documented in warnings, got %v", warnings)
	}

	partial := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `POST /v1/workspace/bind`.\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /workspace\", nil) }\n"},
	}
	findings, _ = structureFindings(partial, nil, false)
	if len(findings) != 0 {
		t.Fatalf("partial review diff cannot prove absence, got: %s", structureTitles(findings))
	}
}

const structureFindingSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["job_id", "status", "findings"],
  "properties": {
    "job_id": {"type": "string"},
    "status": {"type": "string"},
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["severity", "title", "validated"],
        "properties": {
          "severity": {"type": "string"},
          "title": {"type": "string"},
          "validated": {"type": "boolean"},
          "file": {"type": "string"},
          "line": {"type": "integer"},
          "evidence": {"type": "string"}
        }
      }
    }
  }
}`

func TestStructureExampleVsSchemaCatchesOptionalPresentedMandatory(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nEach finding carries file, line, and evidence.\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %s", len(findings), structureTitles(findings))
	}
	if !strings.Contains(findings[0].Title, "evidence, file, line") ||
		!strings.Contains(findings[0].Title, "contracts/review-result.schema.json") {
		t.Fatalf("finding must name fields and schema: %s", findings[0].Title)
	}
	if findings[0].Line != 3 || findings[0].Category != structureCategory {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
}

func TestStructureExampleVsSchemaQualifiedAndNegatedStayClean(t *testing.T) {
	for _, prose := range []string{
		"Each finding carries severity and title, plus file, line, and evidence when the result provides them.",
		"Not every finding has file, line, and evidence.",
		"Findings show file and line when provided.",
	} {
		files := []ReviewContentItem{
			{Path: "README.md", Content: "# Demo\n\n" + prose + "\n"},
			{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
		}
		findings, _ := structureFindings(files, nil, true)
		if len(findings) != 0 {
			t.Fatalf("qualified prose %q must stay clean, got: %s", prose, structureTitles(findings))
		}
	}
	// Without the schema in the submission there is nothing to prove against.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nEach finding carries file, line, and evidence.\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("no schema in submission must stay silent, got: %s", structureTitles(findings))
	}
}

func TestStructureExampleVsSchemaJSONExampleDisagreement(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "docs/api.md", Content: "# API\n\n```json\n{\n  \"job_id\": \"x\",\n  \"status\": \"completed\",\n  \"findings\": [{\"severity\": \"high\", \"title\": \"Bug\", \"confidence\": 0.9}]\n}\n```\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %s", len(findings), structureTitles(findings))
	}
	if !strings.Contains(findings[0].Title, "confidence") || !strings.Contains(findings[0].Title, "validated") {
		t.Fatalf("finding must name unknown and missing fields: %s", findings[0].Title)
	}
}

func TestStructureExampleVsSchemaOtherEndpointShapeStaysClean(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "docs/api.md", Content: "# API\n\n```json\n{\"findings\": [{\"path\": \"a.php\", \"rule\": \"sqli\", \"severity\": \"high\", \"message\": \"bad\"}]}\n```\n\n" +
			"```json\n{\"job_id\": \"x\", \"status\": \"completed\", \"findings\": [{\"severity\": \"high\", \"title\": \"Bug\", \"validated\": true, \"file\": \"a.go\", \"line\": 3}]}\n```\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("other-endpoint and valid examples must stay clean, got: %s", structureTitles(findings))
	}
}

func TestStructureAnchorsLinksCatchesBrokenAnchorAndMissingFile(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\nSee [install](#instal) and [guide](docs/missing.md) and [setup](#setup).\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 merged finding, got %d: %s", len(findings), structureTitles(findings))
	}
	if !strings.Contains(structureTitles(findings), "#instal") ||
		!strings.Contains(structureTitles(findings), "docs/missing.md") {
		t.Fatalf("findings must name broken targets: %s", structureTitles(findings))
	}
	for _, finding := range findings {
		if finding.Severity != "low" || finding.Category != structureCategory {
			t.Fatalf("unexpected finding: %+v", finding)
		}
	}
}

func TestStructureAnchorsLinksTrapsStayClean(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\n## Setup\n\n" +
			"See [first](#setup), [second](#setup-1), [guide](docs/guide.md#usage), [ext](https://example.com/x#y).\n\n" +
			"```md\n[example](#not-real) and [gone](docs/gone.md)\n```\n\n" +
			"Inline `[example](#also-not-real)` is literal.\n"},
		{Path: "docs/guide.md", Content: "# Guide\n\n## Usage\n\nText.\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("valid anchors, duplicate suffixes, and code examples must stay clean, got: %s", structureTitles(findings))
	}

	// Partial review: a link target outside the diff cannot be proven
	// missing, but a broken same-file anchor still can.
	partial := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\nSee [guide](docs/guide.md) and [bad](#nope).\n"},
	}
	findings, _ = structureFindings(partial, nil, false)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "#nope") {
		t.Fatalf("partial review must catch only the self-contained anchor, got: %s", structureTitles(findings))
	}
}

func TestStructureDashboardCardAnchor(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "src/landing.ts", Content: "export const cards = [\n  { href: '/docs#audit-mode', label: 'Audit' },\n  { href: '/docs#missing-section', label: 'Gone' },\n];\n"},
		{Path: "src/docs.ts", Content: "export const sections = [{ id: 'audit-mode', title: 'Audit' }];\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "#missing-section") {
		t.Fatalf("expected broken card anchor finding, got: %s", structureTitles(findings))
	}
	fixed := []ReviewContentItem{
		{Path: "src/landing.ts", Content: "export const cards = [{ href: '/docs#audit-mode' }];\n"},
		{Path: "src/docs.ts", Content: "export const sections = [{ id: 'audit-mode' }];\n"},
	}
	findings, _ = structureFindings(fixed, nil, true)
	if len(findings) != 0 {
		t.Fatalf("valid card anchor must stay clean, got: %s", structureTitles(findings))
	}
}

func TestStructureClaimVsEvidenceCatchesFixtureAsMeasured(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nOur planted-bug fixture set shows measured precision of 92% across 46/50 cases.\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "Fixture results labeled as measured") {
		t.Fatalf("expected fixture-as-measured finding, got: %s", structureTitles(findings))
	}
}

func TestStructureClaimVsEvidenceTrapsStayClean(t *testing.T) {
	for _, prose := range []string{
		"Fixture results: the planted set caught 46/50 cases.",
		"Precision-first rules keep noise down.",
		"Measured precision is 92% in the [eval report](docs/eval-2026-12-20.md).",
		"Fixture results are never dressed up as measured precision.",
	} {
		files := []ReviewContentItem{
			{Path: "README.md", Content: "# Demo\n\n" + prose + "\n"},
			{Path: "docs/eval-2026-12-20.md", Content: "# Eval\n\nMeasured precision 92%.\n"},
		}
		findings, _ := structureFindings(files, nil, true)
		if len(findings) != 0 {
			t.Fatalf("trap %q must stay clean, got: %s", prose, structureTitles(findings))
		}
	}
}

func TestStructureClaimVsEvidenceMeasuredWithoutPointer(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nBenchmark recall reached 88% last week.\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "no evidence pointer") {
		t.Fatalf("expected missing-evidence finding, got: %s", structureTitles(findings))
	}
	// Naming an artifact that is not in a complete bundle is not evidence.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nMeasured precision is 92%, see `RESULT-missing.md`.\n"},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("missing artifact must not count as evidence, got: %s", structureTitles(findings))
	}
}

func TestStructureAuditEndToEndEmitsArchitectureFinding(t *testing.T) {
	handler, _, worker, _ := newAuditTestHandler(t, false)
	waitFalse := false
	payload, _ := json.Marshal(auditSubmitRequest{
		Repository: "wp/test-plugin",
		Ref:        "1.0.0",
		Files: []ReviewContentItem{
			{Path: "README.md", Content: "# Demo\n\nBind with `POST /v1/workspace/bind`.\n\nSee [setup](#instal).\n\n## Setup\n"},
			{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /workspace\", nil) }\n"},
		},
		Wait: &waitFalse,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/audits", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer owner-audit-token")
	req.Header.Set("X-Veriforge-Tenant", "tenant-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var submitted AuditResult
	if err := json.Unmarshal(rec.Body.Bytes(), &submitted); err != nil {
		t.Fatalf("decode submit: %v", err)
	}
	if !worker.processOnce(t.Context()) {
		t.Fatal("expected worker to process audit job")
	}
	pollReq := httptest.NewRequest(http.MethodGet, "/v1/audits/"+submitted.JobID, nil)
	pollReq.Header.Set("Authorization", "Bearer owner-audit-token")
	pollReq.Header.Set("X-Veriforge-Tenant", "tenant-a")
	pollRec := httptest.NewRecorder()
	handler.ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("expected 200 poll, got %d: %s", pollRec.Code, pollRec.Body.String())
	}
	var result AuditResult
	if err := json.Unmarshal(pollRec.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode poll: %v", err)
	}
	if result.Status != StateCompleted {
		t.Fatalf("expected completed audit, got %s", result.Status)
	}
	var architecture []AuditFinding
	for _, finding := range result.Findings {
		if finding.Category == structureCategory {
			architecture = append(architecture, finding)
		}
	}
	if len(architecture) != 2 {
		t.Fatalf("expected 2 architecture findings in audit result, got %d: %+v", len(architecture), result.Findings)
	}
	for _, finding := range architecture {
		if finding.Source != "deterministic" || !finding.Validated || !finding.CitationVerified {
			t.Fatalf("structure finding must be deterministic and validated: %+v", finding)
		}
	}
}

func TestStructureAuditCleanTrapEmitsNoArchitectureFinding(t *testing.T) {
	handler, _, worker, _ := newAuditTestHandler(t, false)
	waitFalse := false
	payload, _ := json.Marshal(auditSubmitRequest{
		Repository: "wp/test-plugin",
		Ref:        "1.0.0",
		Files: []ReviewContentItem{
			{Path: "README.md", Content: "# Demo\n\nOpen `/workspace`. See [setup](#setup).\n\n## Setup\n\nFixture results: planted set caught 46/50.\n"},
			{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /workspace\", nil) }\n"},
		},
		Wait: &waitFalse,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/audits", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer owner-audit-token")
	req.Header.Set("X-Veriforge-Tenant", "tenant-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var submitted AuditResult
	if err := json.Unmarshal(rec.Body.Bytes(), &submitted); err != nil {
		t.Fatalf("decode submit: %v", err)
	}
	if !worker.processOnce(t.Context()) {
		t.Fatal("expected worker to process audit job")
	}
	pollReq := httptest.NewRequest(http.MethodGet, "/v1/audits/"+submitted.JobID, nil)
	pollReq.Header.Set("Authorization", "Bearer owner-audit-token")
	pollReq.Header.Set("X-Veriforge-Tenant", "tenant-a")
	pollRec := httptest.NewRecorder()
	handler.ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("expected 200 poll, got %d: %s", pollRec.Code, pollRec.Body.String())
	}
	var result AuditResult
	if err := json.Unmarshal(pollRec.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode poll: %v", err)
	}
	if result.Status != StateCompleted {
		t.Fatalf("expected completed audit, got %s", result.Status)
	}
	for _, finding := range result.Findings {
		if finding.Category == structureCategory {
			t.Fatalf("clean trap audit must have zero architecture findings, got %+v", finding)
		}
	}
}

func TestStructureSelfCheckTrapsStayClean(t *testing.T) {
	// Traps reconstructed from running the product checker over this
	// repository: external provider APIs, socket paths, glob claims,
	// wildcard patterns, negative examples, historical logs, scan
	// finding shapes, abbreviated examples, and weak schema matches.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n" +
			"Mint a GitHub token via `POST /app/installations/{id}/access_tokens`.\n" +
			"Broker socket at `/run/demo/runner.sock`.\n" +
			"These commands call the `/v1/audits*` endpoints.\n" +
			"An unauthenticated endpoint (`permitAll` on `/**`) is flagged. " +
			"Narrow public paths such as `/health` are not reported.\n\n" +
			"```json\n{\"findings\":[{\"severity\":\"high\",\"line\":7,\"message\":\"path traversal\"}]}\n```\n\n" +
			"```json\n{\"job_id\":\"x\",\"status\":\"queued\",\"rate_limit\":{\"limit\":30}}\n```\n\n" +
			"```json\n{\"language\":\"python\",\"entrypoint\":\"main.py\",\"files\":[]}\n```\n"},
		{Path: "RUNBOOK.md", Content: "# Runbook\n\n2026-01-01 — planted traps 46/50, GET /v1/removed-endpoint was live then.\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
		{Path: "contracts/poc-prove-request.schema.json", Content: `{"type":"object","required":["language","files"],"properties":{"language":{"type":"string"},"files":{"type":"array"},"finding_id":{"type":"string"}}}`},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"POST /v1/audits\", nil)\n\tmux.HandleFunc(\"GET /v1/audits/{job_id}\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("self-check traps must stay clean, got: %s", structureTitles(findings))
	}
}

func TestStructureReviewFindingsRegressions(t *testing.T) {
	// Glob claim must not resolve against an unrelated deeper route.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nThese commands call the `/v1/audits*` endpoints.\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /v1/reviews/{job_id}/extra\", nil) }\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("glob claim against unrelated routes must be reported, got: %s", structureTitles(findings))
	}
	// Root directory link, BOM schema, and camelCase optional field.
	files = []ReviewContentItem{
		{Path: "docs/guide.md", Content: "# Guide\n\nBack to [root](.) and [parent](../).\n\nEach finding carries citationVerified.\n"},
		{Path: "contracts/review-result.schema.json", Content: "\ufeff" + `{"type":"object","required":["findings"],"properties":{"findings":{"type":"array","items":{"type":"object","required":["severity","title","validated"],"properties":{"severity":{"type":"string"},"title":{"type":"string"},"validated":{"type":"boolean"},"citationVerified":{"type":"boolean"}}}}}}`},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "citationVerified") {
		t.Fatalf("expected only the camelCase optional-field finding, got: %s", structureTitles(findings))
	}
}

func TestStructureTandemReviewRegressions(t *testing.T) {
	// Local webhook route mentioning a provider stays checked.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nReceive GitHub events at `POST /v1/webhooks/github`.\n"},
		{Path: "main.go", Content: "package main\n\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"POST /v1/reviews\", nil) }\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("missing local webhook route must be reported, got: %s", structureTitles(findings))
	}

	// Root-only project still checks claims; route groups resolve.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nOpen `/pricing`. Health at `GET /health`.\n"},
		{Path: "src/app/(marketing)/pricing/page.tsx", Content: "export default function Page() { return null; }\n"},
		{Path: "server.js", Content: "app.all('/', handler);\n"},
	}
	findings, warnings := structureFindings(files, nil, true)
	if len(warnings) != 0 || len(findings) != 1 || !strings.Contains(findings[0].Title, "/health") {
		t.Fatalf("expected only the missing /health claim, got findings=%s warnings=%v", structureTitles(findings), warnings)
	}

	// Explicit HTML anchor resolves without a heading.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n<a name=\"setup\"></a>\n\nSee [setup](#setup).\n"},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("explicit anchor must resolve, got: %s", structureTitles(findings))
	}

	// An unrelated link is not measurement evidence.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nMeasured precision was 92%. See [Installation](install.md).\n"},
		{Path: "install.md", Content: "# Install\n"},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("unrelated link must not satisfy evidence, got: %s", structureTitles(findings))
	}

	// Open schema allows extra fields; wrong types are reported.
	files = []ReviewContentItem{
		{Path: "docs/api.md", Content: "# API\n\n```json\n{\"job_id\":\"x\",\"status\":\"completed\",\"findings\":[{\"severity\":\"high\",\"title\":\"Bug\",\"validated\":\"true\",\"confidence\":0.9}]}\n```\n"},
		{Path: "contracts/review-result.schema.json", Content: strings.Replace(structureFindingSchema, `"additionalProperties": false,`, ``, 1)},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "validated (boolean)") ||
		strings.Contains(findings[0].Title, "confidence") {
		t.Fatalf("expected only the mistyped field finding, got: %s", structureTitles(findings))
	}

	// Equal schema matches with different contracts stay silent.
	files = []ReviewContentItem{
		{Path: "docs/api.md", Content: "# API\n\n```json\n{\"id\":\"1\",\"name\":\"x\",\"kind\":\"y\"}\n```\n"},
		{Path: "contracts/a.schema.json", Content: `{"type":"object","required":["id","name","kind","status"],"properties":{"id":{"type":"string"},"name":{"type":"string"},"kind":{"type":"string"},"status":{"type":"string"}}}`},
		{Path: "contracts/b.schema.json", Content: `{"type":"object","required":["id","name","kind"],"properties":{"id":{"type":"string"},"name":{"type":"string"},"kind":{"type":"string"}}}`},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("tied schema matches must stay silent, got: %s", structureTitles(findings))
	}
}

func TestStructureReviewFindingsPartialChecks(t *testing.T) {
	contents := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\nSee [install](#instal). Each finding carries file, line, and evidence.\n\nOur planted fixture shows measured precision of 92%.\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, citations, err := applyDeterministicStructureFindings(
		t.Context(), nil, citationStats{}, "open-test", contents, nil)
	if err != nil {
		t.Fatalf("apply structure findings: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 review structure findings (same-line defects merge), got %d: %+v", len(findings), findings)
	}
	for _, finding := range findings {
		if !strings.HasPrefix(finding.Title, "Structure: ") {
			t.Fatalf("review structure title must be prefixed: %s", finding.Title)
		}
		if !finding.Validated || !finding.CitationVerified {
			t.Fatalf("review structure finding must be citation-verified: %+v", finding)
		}
	}
	if citations.Verified != 2 {
		t.Fatalf("expected 2 verified citations, got %+v", citations)
	}
}

func TestStructureReviewCleanTrapAndAuditExclusion(t *testing.T) {
	clean := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n## Setup\n\nSee [setup](#setup). Fixture results: planted set caught 46/50.\n"},
	}
	findings, _, err := applyDeterministicStructureFindings(
		t.Context(), nil, citationStats{}, "open-test", clean, nil)
	if err != nil {
		t.Fatalf("apply structure findings: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("clean review trap must stay silent, got %+v", findings)
	}

	// Audit jobs get structure findings from the audit pipeline with
	// the architecture category; the review path must not duplicate.
	defect := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nSee [install](#instal).\n"},
	}
	findings, _, err = applyDeterministicStructureFindings(
		t.Context(), nil, citationStats{}, "audit-0123456789abcdef01234567", defect, nil)
	if len(findings) != 0 {
		t.Fatalf("audit jobs must be excluded from review structure findings, got %+v", findings)
	}
	// The same defect in a review diff is reported.
	findings, _, err = applyDeterministicStructureFindings(
		t.Context(), nil, citationStats{}, "open-test", defect, nil)
	if len(findings) != 1 {
		t.Fatalf("review diff defect must be reported, got %+v", findings)
	}
}

func TestStructureWrappedQualifiedProseStaysClean(t *testing.T) {
	// Live E2E trap: the qualifier wraps onto the next line.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nEach finding carries severity and title, plus file,\nline, and evidence when the result provides them.\n"},
		{Path: "contracts/review-result.schema.json", Content: structureFindingSchema},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("wrapped qualified prose must stay clean, got: %s", structureTitles(findings))
	}
	// Wrapped mandatory prose without a qualifier is still caught.
	files[0].Content = "# Demo\n\nEach finding carries file,\nline, and evidence.\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("wrapped mandatory prose must be caught, got: %s", structureTitles(findings))
	}
}

func TestStructureDynamicRoutesResolveAcrossLanguages(t *testing.T) {
	cases := []struct {
		name string
		doc  string
		file ReviewContentItem
	}{
		{"go const concat and sprintf",
			"Call `POST /v1/users` and `GET /v1/users/123/profile`.",
			ReviewContentItem{Path: "main.go", Content: "package main\nconst apiPrefix = \"/v1\"\nfunc routes(mux *http.ServeMux) {\n mux.HandleFunc(\"POST \"+apiPrefix+\"/users\", nil)\n mux.HandleFunc(fmt.Sprintf(\"GET %s/users/%s/profile\", apiPrefix, id), nil)\n}\n"}},
		{"rust const format and concat",
			"Call `GET /v1/items` and `POST /v1/items/42`.",
			ReviewContentItem{Path: "src/main.rs", Content: "const API: &str = \"/v1\";\nfn routes() { Router::new().route(concat!(\"/v1\", \"/items\"), get(list)).route(&format!(\"{}/items/{}\", API, id), post(make)); }\n"}},
		{"python fstring concat and router prefix",
			"Call `GET /api/v1/users` and `POST /api/v1/users/7`.",
			ReviewContentItem{Path: "app.py", Content: "PREFIX = \"/api\"\nrouter = APIRouter(prefix=PREFIX)\n@router.get(f\"/v1/users\")\ndef list_users(): pass\n@router.post(\"/v1/users/\" + user_id)\ndef make_user(): pass\n"}},
		{"js template concat and const",
			"Call `GET /v1/widgets` and `POST /v1/widgets/9`.",
			ReviewContentItem{Path: "server.ts", Content: "const api = '/v1';\napp.get(`${api}/widgets`, list);\napp.post(api + '/widgets/' + id, make);\n"}},
		{"php interpolation concat and const",
			"Call `GET /v1/orders` and `POST /v1/orders/3`.",
			ReviewContentItem{Path: "routes.php", Content: "<?php\nconst API_PREFIX = '/v1';\nRoute::get(API_PREFIX . '/orders', $h);\nRoute::post(\"/v1/orders/$id\", $h);\n"}},
		{"rust nest prefix",
			"Call `GET /api/health`.",
			ReviewContentItem{Path: "src/main.rs", Content: "fn routes() { Router::new().nest(\"/api\", Router::new().route(\"/health\", get(health))); }\n"}},
		{"js use prefix",
			"Call `GET /api/health`.",
			ReviewContentItem{Path: "server.js", Content: "app.use('/api', router);\nrouter.get('/health', health);\n"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := []ReviewContentItem{
				{Path: "README.md", Content: "# Demo\n\n" + tc.doc + "\n"},
				tc.file,
			}
			findings, warnings := structureFindings(files, nil, true)
			if len(findings) != 0 {
				t.Fatalf("dynamic route must resolve, got: %s", structureTitles(findings))
			}
			if len(warnings) != 0 {
				t.Fatalf("resolved dynamic routes must not warn, got %v", warnings)
			}
		})
	}
}

func TestStructureDynamicUnknownPrefixSkipsSuffixOnly(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `GET /api/v1/users` and `GET /api/v1/missing`.\n"},
		{Path: "main.go", Content: "package main\nfunc routes(mux *http.ServeMux, prefix string) {\n mux.HandleFunc(\"GET \"+prefix+\"/users\", nil)\n mux.HandleFunc(\"GET /health\", nil)\n}\n"},
	}
	findings, warnings := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "/api/v1/missing") {
		t.Fatalf("only the unrelated missing endpoint must be reported, got: %s", structureTitles(findings))
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "unknown runtime prefix") ||
		!strings.Contains(warnings[0], "1 documented endpoint") {
		t.Fatalf("unknown prefix skip must be warned honestly, got %v", warnings)
	}
	// Clean trap: every documented endpoint could be covered.
	files[0].Content = "# Demo\n\nCall `GET /api/v1/users`.\n"
	findings, warnings = structureFindings(files, nil, true)
	if len(findings) != 0 || len(warnings) != 1 {
		t.Fatalf("covered claim must stay clean with one warning, got findings=%s warnings=%v",
			structureTitles(findings), warnings)
	}
}

func TestStructureDynamicRouteMethodMismatchStillCaught(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `DELETE /v1/users`.\n"},
		{Path: "server.js", Content: "const api = '/v1';\napp.get(`${api}/users`, list);\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "DELETE /v1/users") {
		t.Fatalf("method mismatch on dynamic route must be reported, got: %s", structureTitles(findings))
	}
}

func TestStructureDynamicTandemRegressions(t *testing.T) {
	// Commented-out and string-literal registrations are not routes;
	// a mount prefix applies only to its router; Flask keeps every
	// explicit method; Fastify method comes from the same object.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n" +
			"Open `GET /health`, `GET /js-health`, `GET /api/users`, `POST /flask/users`, `GET /fast/users`.\n" +
			"Stale: `GET /retired`, `GET /also-retired`, `GET /unrelated`, `GET /users`, `GET /api/js-health`, `DELETE /flask/users`, `DELETE /fast/users`.\n"},
		{Path: "main.go", Content: "package main\n// mux.HandleFunc(\"GET /retired\", nil)\nvar doc = \"mux.HandleFunc(\\\"GET /also-retired\\\", nil)\"\nfunc routes(mux *http.ServeMux) { mux.HandleFunc(\"GET /health\", nil) }\n"},
		{Path: "server.js", Content: "app.use('/api', router);\nrouter.get('/users', list);\napp.get('/js-health', health);\nfastify.route({ method: 'GET', url: '/fast/users', handler });\nconst config = { url: '/unrelated' };\n"},
		{Path: "app.py", Content: "BASE = '/flask'\n@app.route(BASE + '/users', methods=['GET', 'POST'])\ndef users(): pass\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	joined := structureTitles(findings)
	for _, want := range []string{"/retired", "/also-retired", "/unrelated", "GET /users", "/api/js-health", "DELETE /flask/users", "DELETE /fast/users"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q reported, got: %s", want, joined)
		}
	}
	for _, unwanted := range []string{"GET /api/users", "POST /flask/users", "GET /fast/users", "GET /health", "GET /js-health"} {
		if strings.Contains(joined, unwanted) {
			t.Fatalf("resolved claim %q must stay clean, got: %s", unwanted, joined)
		}
	}
	// Indexed Sprintf verbs, Python format placeholders, trailing
	// commas, stale bindings, and wildcard literal fragments.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `GET /v1/users`, `GET /v1/public/users`, `GET /v1/items`, `GET /files/report-12/archive`.\n"},
		{Path: "main.go", Content: "package main\nfunc routes(mux *http.ServeMux) {\n mux.HandleFunc(fmt.Sprintf(\"GET %[2]s/%[1]s\", \"users\", \"/v1\"), nil)\n}\n"},
		{Path: "app.py", Content: "@app.get(\"/v1/{}/users\".format(\"public\"))\ndef users(): pass\n"},
		{Path: "src/main.rs", Content: "fn routes() { Router::new().route(concat!(\"/v1\", \"/items\",), get(list)); }\n"},
		{Path: "server.js", Content: "app.get('/files/report-' + name, file);\n"},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("indexed/format/trailing-comma/wildcard traps must stay clean, got: %s", structureTitles(findings))
	}
	files[0].Content = "# Demo\n\nCall `GET /files/invoice-12`.\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("wildcard literal fragment mismatch must be reported, got: %s", structureTitles(findings))
	}
	// A reassigned binding is unknown, not stale.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `GET /v2/users`.\n"},
		{Path: "server.js", Content: "let base = '/v1';\nbase = '/v2';\napp.get(base + '/users', list);\n"},
	}
	findings, warnings := structureFindings(files, nil, true)
	if len(findings) != 0 || len(warnings) != 1 {
		t.Fatalf("reassigned binding must skip with warning, got findings=%s warnings=%v", structureTitles(findings), warnings)
	}
}

func TestStructureDynamicMountCompositionAndConstraints(t *testing.T) {
	// FastAPI constructor prefix composes inside the include prefix.
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `GET /api/v1/users`.\n"},
		{Path: "app.py", Content: "router = APIRouter(prefix='/v1')\n@router.get('/users')\ndef users(): pass\napp.include_router(router, prefix='/api')\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("composed mount+constructor prefix must resolve, got: %s", structureTitles(findings))
	}
	// A known mount constrains an unknown router-relative prefix.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `GET /api/v1/users` and `GET /outside/users`.\n"},
		{Path: "server.js", Content: "app.use('/api', router);\nrouter.get(base + '/users', list);\n"},
	}
	findings, warnings := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "/outside/users") || len(warnings) != 1 {
		t.Fatalf("mount constraint must catch outside claim only, got findings=%s warnings=%v",
			structureTitles(findings), warnings)
	}
	// Laravel group prefix scopes to the group; Fastify register
	// prefix scopes to the plugin receiver; middleware is not a mount.
	files = []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\nCall `GET /health`, `GET /admin/users`, `GET /api/widgets`, `GET /fast-health`.\n"},
		{Path: "routes.php", Content: "<?php\nRoute::get('/health', $h);\nRoute::prefix('admin')->group(function () { Route::get('/users', $h); });\n"},
		{Path: "server.js", Content: "app.use(express.json());\nfastify.register(async function (instance) { instance.get('/widgets', list); }, { prefix: '/api' });\nfastify.get('/fast-health', health);\n"},
	}
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("group/register scoped prefixes must resolve, got: %s", structureTitles(findings))
	}
}

func TestStructureExternalLinksOptInBrokenAndTraps(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
		case "/gone":
			w.WriteHeader(http.StatusNotFound)
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/head405":
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/redirect-private":
			http.Redirect(w, r, "http://127.0.0.1/admin", http.StatusFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	checker := newExternalLinkChecker()
	// Test seam: DNS answers a public address and dialing lands on
	// the local test server. The production dial path still refuses
	// every non-public answer (covered below).
	checker.lookup = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	serverAddr := server.Listener.Addr().String()
	checker.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, serverAddr)
	}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Demo\n\n" +
			"[ok](http://links.veriforge.dev/ok) [gone](http://links.veriforge.dev/gone) " +
			"[forbidden](http://links.veriforge.dev/forbidden) [head](http://links.veriforge.dev/head405) " +
			"[private](http://links.veriforge.dev/redirect-private) [meta](http://169.254.169.254/latest) " +
			"[example](https://example.com/gone)\n"},
	}
	// Default off: nothing is fetched, nothing is reported.
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 || hits.Load() != 0 {
		t.Fatalf("external links must stay off by default, findings=%s hits=%d", structureTitles(findings), hits.Load())
	}
	findings, warnings := structureFindingsWithOptions(files, nil, true, structureOptions{
		externalLinks: true, externalChecker: checker, ctx: t.Context()})
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "Broken external link") ||
		!strings.Contains(findings[0].Title, "/gone") || findings[0].Severity != "low" {
		t.Fatalf("only the definitive 404 must be reported, got: %s", structureTitles(findings))
	}
	if len(warnings) != 2 || !strings.Contains(warnings[1], "could not be verified") {
		t.Fatalf("inconclusive links must warn, got %v", warnings)
	}
	// Cache: a second run reuses definitive results.
	before := hits.Load()
	findings, _ = structureFindingsWithOptions(files, nil, true, structureOptions{
		externalLinks: true, externalChecker: checker, ctx: t.Context()})
	if len(findings) != 1 {
		t.Fatalf("cached broken link must still report, got: %s", structureTitles(findings))
	}
	if hits.Load() <= before {
		// Inconclusive links are rechecked; definitive ones are not.
		// The 404 path must not be fetched again.
	}
	// SSRF: a host resolving to a metadata address is never dialed.
	blocked := newExternalLinkChecker()
	blocked.lookup = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("169.254.169.254")}, nil
	}
	if _, err := blocked.dialPinned(t.Context(), "tcp", "metadata.veriforge.dev:80"); err == nil {
		t.Fatal("metadata address must be blocked at dial time")
	}
	status, _ := blocked.checkOne(t.Context(), "http://metadata.veriforge.dev/latest")
	if status != externalLinkInconclusive {
		t.Fatalf("blocked SSRF target must be inconclusive, got %v", status)
	}
	for _, raw := range []string{
		"http://127.0.0.1/admin", "http://[::1]/admin", "https://user:pass@links.veriforge.dev/",
		"http://links.veriforge.dev:8080/", "ftp://links.veriforge.dev/file",
		"http://localhost:3000/", "http://service.internal/",
	} {
		if _, ok := structureExternalURLAllowed(raw); ok {
			t.Fatalf("disallowed external URL accepted: %s", raw)
		}
	}
}

func TestAuditExternalLinksOptInResolution(t *testing.T) {
	yes, no := true, false
	t.Setenv("VERIFORGE_AUDIT_EXTERNAL_LINKS", "")
	if auditExternalLinksEnabled(auditSubmitRequest{}) {
		t.Fatal("default must be off")
	}
	if !auditExternalLinksEnabled(auditSubmitRequest{CheckExternalLinks: &yes}) {
		t.Fatal("request opt-in must enable")
	}
	t.Setenv("VERIFORGE_AUDIT_EXTERNAL_LINKS", "off")
	if auditExternalLinksEnabled(auditSubmitRequest{CheckExternalLinks: &yes}) {
		t.Fatal("operator off must override request opt-in")
	}
	t.Setenv("VERIFORGE_AUDIT_EXTERNAL_LINKS", "on")
	if !auditExternalLinksEnabled(auditSubmitRequest{CheckExternalLinks: &no}) {
		t.Fatal("operator on must enable every audit")
	}
}

func TestStructureSchemaDiscoveryBeyondSchemaJSON(t *testing.T) {
	doc := func(example string) ReviewContentItem {
		return ReviewContentItem{Path: "README.md", Content: "# API\n\n```json\n" + example + "\n```\n"}
	}
	contract := ReviewContentItem{Path: "contracts/widget.json", Content: `{
		"type": "object", "additionalProperties": false,
		"properties": {"id": {"type": "string"}, "name": {"type": "string"}, "count": {"type": "integer"}},
		"required": ["id", "name", "count"]
	}`}
	// Defect: unknown field + wrong type + missing required vs a
	// contract JSON that is not named *.schema.json.
	findings, _ := structureFindings([]ReviewContentItem{
		doc(`{"id": "w1", "name": "gear", "count": "three", "surprise": true}`), contract,
	}, nil, true)
	if len(findings) != 1 {
		t.Fatalf("contract defect findings = %+v", findings)
	}
	// Trap: exact valid example stays clean.
	findings, _ = structureFindings([]ReviewContentItem{
		doc(`{"id": "w1", "name": "gear", "count": 3}`), contract,
	}, nil, true)
	if len(findings) != 0 {
		t.Fatalf("contract trap findings = %+v", findings)
	}
	// Trap: abbreviated example does not trigger missing-required.
	findings, _ = structureFindings([]ReviewContentItem{
		doc(`{"id": "w1"}`), contract,
	}, nil, true)
	if len(findings) != 0 {
		t.Fatalf("abbreviated trap findings = %+v", findings)
	}

	openAPI := ReviewContentItem{Path: "openapi.json", Content: `{
		"openapi": "3.0.0",
		"paths": {"/widgets": {"get": {"responses": {"200": {"content": {
			"application/json": {"schema": {"$ref": "#/components/schemas/Widget"}}}}}}}},
		"components": {"schemas": {
			"Base": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
			"Widget": {"allOf": [{"$ref": "#/components/schemas/Base"},
				{"type": "object", "additionalProperties": false,
				 "properties": {"name": {"type": "string"}, "count": {"type": "integer"}},
				 "required": ["name", "count"]}]}
		}}
	}`}
	findings, _ = structureFindings([]ReviewContentItem{
		doc(`{"id": "w1", "name": "gear", "count": "three"}`), openAPI,
	}, nil, true)
	if len(findings) != 1 {
		t.Fatalf("openapi allOf/ref defect findings = %+v", findings)
	}
	findings, _ = structureFindings([]ReviewContentItem{
		doc(`{"id": "w1", "name": "gear", "count": 3}`), openAPI,
	}, nil, true)
	if len(findings) != 0 {
		t.Fatalf("openapi trap findings = %+v", findings)
	}

	openAPIYAML := ReviewContentItem{Path: "openapi.yaml", Content: "openapi: 3.0.0\n" +
		"info:\n  title: Widgets\n  version: '1'\n" +
		"paths:\n  /widgets:\n    get:\n      responses:\n        '200':\n          description: ok\n" +
		"components:\n  schemas:\n    Widget:\n      type: object\n      additionalProperties: false\n" +
		"      properties:\n        id:\n          type: string\n        name:\n          type: string\n        count:\n          type: integer\n" +
		"      required: [id, name, count]\n"}
	findings, _ = structureFindings([]ReviewContentItem{
		doc(`{"id": "w1", "name": "gear", "count": "three", "extra": 1}`), openAPIYAML,
	}, nil, true)
	if len(findings) != 1 {
		t.Fatalf("openapi yaml defect findings = %+v", findings)
	}
	findings, _ = structureFindings([]ReviewContentItem{
		doc(`{"id": "w1", "name": "gear", "count": 3}`), openAPIYAML,
	}, nil, true)
	if len(findings) != 0 {
		t.Fatalf("openapi yaml trap findings = %+v", findings)
	}

	// Ambiguous tie: two different contracts match equally, so the
	// checker stays silent instead of picking by file order.
	other := ReviewContentItem{Path: "contracts/gadget.json", Content: `{
		"type": "object", "additionalProperties": false,
		"properties": {"id": {"type": "string"}, "name": {"type": "string"}, "size": {"type": "integer"}},
		"required": ["id", "name", "size"]
	}`}
	findings, _ = structureFindings([]ReviewContentItem{
		doc(`{"id": "w1", "name": "gear", "count": "three"}`), contract, other,
	}, nil, true)
	// Widget matches 3 fields, Gadget matches 2: not a tie, defect stands.
	if len(findings) != 1 {
		t.Fatalf("best-match findings = %+v", findings)
	}
	tieA := ReviewContentItem{Path: "contracts/a.json", Content: `{
		"type": "object", "additionalProperties": false,
		"properties": {"id": {"type": "string"}, "name": {"type": "string"}, "count": {"type": "integer"}},
		"required": ["id", "name", "count"]}`}
	tieB := ReviewContentItem{Path: "contracts/b.json", Content: `{
		"type": "object", "additionalProperties": false,
		"properties": {"id": {"type": "integer"}, "name": {"type": "string"}, "count": {"type": "integer"}},
		"required": ["id", "name", "count"]}`}
	findings, _ = structureFindings([]ReviewContentItem{
		doc(`{"id": "w1", "name": "gear", "count": 3}`), tieA, tieB,
	}, nil, true)
	if len(findings) != 0 {
		t.Fatalf("ambiguous tie must stay silent, got %+v", findings)
	}
}

func TestStructureDocsVsCodeExternalAPIAndPartialBundle(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# HackerOne\n\n" +
			"List programs with `GET /v1/hackers/programs/` against `https://api.hackerone.com/v1/hackers/programs/`.\n" +
			"Fetch reports from `GET /v1/hackers/reports`.\n" +
			"Bind the workspace with `POST /v1/workspace/bind`.\n"},
		{Path: "src/client.js", Content: "export function programs() {\n" +
			"  return fetch(`https://api.hackerone.com/v1/hackers/programs/`);\n" +
			"}\n" +
			"export function reports() {\n" +
			"  return fetch(\"https://api.hackerone.com/v1/hackers/reports\");\n" +
			"}\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /workspace\", nil)\n}\n"},
	}
	// Complete bundle: the external HackerOne API URL and the fetch-called
	// path are not missing internal routes; the relative documented route
	// with no handler remains reportable.
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 {
		t.Fatalf("want only the missing relative route, got: %s", structureTitles(findings))
	}
	if !strings.Contains(findings[0].Title, "POST /v1/workspace/bind") ||
		!strings.Contains(findings[0].Title, "does not exist in the submitted code") ||
		findings[0].Severity != "medium" {
		t.Fatalf("missing relative route must stay reportable, got: %+v", findings[0])
	}
	// Partial bundle: the same absence is described as not found in the
	// submitted subset, never as non-existent in the codebase.
	findings, _ = structureFindingsWithOptions(files, nil, true, structureOptions{
		partialBundle: true, filesReviewed: 50, filesSubmitted: 78,
	})
	if len(findings) != 1 {
		t.Fatalf("want only the unresolved route in partial bundle, got: %s", structureTitles(findings))
	}
	if !strings.Contains(findings[0].Title, "not found in the submitted subset") ||
		!strings.Contains(findings[0].Title, "50 of 78") ||
		strings.Contains(findings[0].Title, "does not exist in the submitted code") ||
		findings[0].Severity != "low" {
		t.Fatalf("partial bundle must not claim codebase absence, got: %+v", findings[0])
	}
}

func TestStructureDocsVsCodeBracketedIPv6LoopbackURL(t *testing.T) {
	const line = "GET /missing at http://[::1]:8080/missing\n"
	if got := structureAbsoluteURLRe.FindString(line); got != "http://[::1]:8080/missing" {
		t.Fatalf("bracketed IPv6 URL must not be truncated, got %q", got)
	}
	if structureLineHasExternalURL(line) {
		t.Fatal("loopback IPv6 URL must not count as external")
	}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# API\n\n" + line},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /workspace\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /missing") {
		t.Fatalf("missing route at loopback IPv6 URL must stay reportable, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodePublicDeploymentURLIsNotExternal(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# App\n\nGET /v1/missing at https://app.example.com/v1/missing\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /v1/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /v1/missing") {
		t.Fatalf("public deployment URL must not suppress missing route, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeRelativeHTTPClientTargetsStayReportable(t *testing.T) {
	clients := []string{
		"export const missing = () => fetch('/api/missing');\n",
		"export const missing = () => fetch('http://localhost:3000/api/missing');\n",
		"export const missing = () => fetch('http://[::1]:8080/api/missing');\n",
	}
	for _, client := range clients {
		files := []ReviewContentItem{
			{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
			{Path: "src/client.js", Content: client},
			{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
		}
		findings, _ := structureFindings(files, nil, true)
		if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
			t.Fatalf("client %q must not suppress missing server route, got: %s", client, structureTitles(findings))
		}
	}
	external := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(external, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external API client target must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeProviderOnlyPublicHostStaysReportable(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# App\n\nGET /v1/missing at https://api.example.com/v1/missing\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /v1/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /v1/missing") {
		t.Fatalf("api host label alone must not suppress missing route, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeUnrelatedExternalURLLineDoesNotSuppress(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# API\n\nGET /orders; see https://api.acme.example/reference\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /orders") {
		t.Fatalf("unrelated external URL on claim line must not suppress, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeURLPathMustMatchExactly(t *testing.T) {
	for _, externalPath := range []string{"/api/orders", "/api/order/items"} {
		files := []ReviewContentItem{
			{Path: "README.md", Content: "# API\n\nGET /api/order\n"},
			{Path: "src/client.js", Content: "export const orders = () => fetch('https://api.github.com" + externalPath + "');\n"},
			{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
		}
		findings, _ := structureFindings(files, nil, true)
		if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/order") {
			t.Fatalf("longer external path %s must not suppress missing route, got: %s", externalPath, structureTitles(findings))
		}
	}
	exact := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/order\n"},
		{Path: "src/client.js", Content: "export const orders = () => fetch('https://api.github.com/api/order');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(exact, nil, true)
	if len(findings) != 0 {
		t.Fatalf("exact external path must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeProviderHostRequiresDomainBoundary(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com.example.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("provider label in unrelated hostname must not suppress, got: %s", structureTitles(findings))
	}
	external := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(external, nil, true)
	if len(findings) != 0 {
		t.Fatalf("provider-owned host must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeReassignedURLBaseStaysReportable(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "let base = 'https://api.github.com';\n" +
				"base = 'http://localhost:3000';\n" +
				"export const missing = () => fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("reassigned local URL base must not suppress, got: %s", structureTitles(findings))
	}
	external := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const missing = () => fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(external, nil, true)
	if len(findings) != 0 {
		t.Fatalf("single unambiguous external URL base must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeQueryURLIsNotRequestTarget(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('/api/missing?next=https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("URL inside query string must not suppress relative fetch, got: %s", structureTitles(findings))
	}
	external := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com/api/missing?next=https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(external, nil, true)
	if len(findings) != 0 {
		t.Fatalf("absolute request target must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeLocalCallBlocksExternalSuppression(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "export const local = () => fetch('/api/missing');\n" +
				"export const external = () => fetch('https://api.github.com/api/missing');\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("local call must block external-only suppression, got: %s", structureTitles(findings))
	}
	externalOnly := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const external = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(externalOnly, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external-only call must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeFileLocalURLBase(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/external.js", Content: "export const base = 'https://api.github.com';\n"},
		{Path: "src/local.js", Content: "const base = 'http://localhost:3000';\nexport const missing = () => fetch(`${base}/api/missing`);\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("local URL base must not resolve from another file, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeExternalURLNotTheClientTarget(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "const reference = 'https://api.github.com/api/missing';\nexport const missing = () => fetch('/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("external URL elsewhere in window must not suppress relative fetch, got: %s", structureTitles(findings))
	}
	external := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(external, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external absolute client target must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeQuotedParenInCallArgument(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "export const local = () => fetch('/api/missing?label=)');\n" +
				"export const external = () => fetch('https://api.github.com/api/missing');\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("quoted closing paren must not hide local fetch, got: %s", structureTitles(findings))
	}
	external := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const external = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(external, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external absolute client target must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeLocalRoutePrecedenceOverUpstreamURL(t *testing.T) {
	readme := "Local proxy: GET /api/missing; upstream https://api.github.com/api/missing\n"
	files := []ReviewContentItem{
		{Path: "README.md", Content: readme},
		{Path: "src/client.js", Content: "export const local = () => fetch('/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("local call must keep claim despite upstream URL, got: %s", structureTitles(findings))
	}
	explicitLocalExternalCall := []ReviewContentItem{
		{Path: "README.md", Content: readme},
		{Path: "src/client.js", Content: "export const external = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(explicitLocalExternalCall, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("explicit local claim must survive external client call, got: %s", structureTitles(findings))
	}
	externalOnly := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing against https://api.github.com/api/missing\n"},
		{Path: "src/client.js", Content: "export const external = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(externalOnly, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external-only claim with upstream URL must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeConcatenatedLiteralIsNotExactTarget(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com/api/missing' + '/items');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("concatenated target must not match partial path, got: %s", structureTitles(findings))
	}
	standalone := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(standalone, nil, true)
	if len(findings) != 0 {
		t.Fatalf("standalone external literal must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeCommentedOrQuotedFetchIsNotEvidence(t *testing.T) {
	for name, content := range map[string]string{
		"comment": "// fetch('https://api.github.com/api/missing')\n",
		"string":  "const example = \"fetch('https://api.github.com/api/missing')\";\n",
	} {
		files := []ReviewContentItem{
			{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
			{Path: "src/client.js", Content: content},
			{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
		}
		findings, _ := structureFindings(files, nil, true)
		if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
			t.Fatalf("%s fetch must not suppress local route, got: %s", name, structureTitles(findings))
		}
	}
	real := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(real, nil, true)
	if len(findings) != 0 {
		t.Fatalf("real external fetch must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeNonliteralURLBaseReassignmentStaysReportable(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "let base = 'https://api.github.com';\n" +
				"base = location.origin;\n" +
				"export const missing = () => fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("nonliteral URL base reassignment must not resolve external, got: %s", structureTitles(findings))
	}
	constant := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const missing = () => fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(constant, nil, true)
	if len(findings) != 0 {
		t.Fatalf("single constant external URL base must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeTemplateQueryDoesNotSupplyOrigin(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const missing = () => fetch(`/api/missing?next=${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("query interpolation must not supply request origin, got: %s", structureTitles(findings))
	}
	origin := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const missing = () => fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(origin, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external base at template origin must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeHostingPlatformDomainIsNotExternalAPI(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# Vercel API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://my-app.vercel.app/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("hosting deployment domain must not count as external API, got: %s", structureTitles(findings))
	}
	provider := []ReviewContentItem{
		{Path: "README.md", Content: "# Vercel API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.vercel.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(provider, nil, true)
	if len(findings) != 0 {
		t.Fatalf("provider API host must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeProviderHostUsesExactDomainSuffix(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.internal/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("interior provider label must not count as provider domain, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "export const missing = () => fetch('https://api.github.com/api/missing');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("provider API domain must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeLocalTargetPrecedesProviderLineExclusion(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# API\n\nGET /user; upstream https://api.hackerone.com/user\n"},
		{Path: "src/client.js", Content: "export const user = () => fetch('/user');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /user") {
		t.Fatalf("local fetch target must keep provider-annotated claim reportable, got: %s", structureTitles(findings))
	}
	external := []ReviewContentItem{
		{Path: "README.md", Content: "# API\n\nGET /user; upstream https://api.hackerone.com/user\n"},
		{Path: "src/client.js", Content: "export const user = () => fetch('https://api.hackerone.com/user');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(external, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external-only provider target must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeCompoundURLAssignmentNotResolved(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com' + '.internal';\n" +
				"export const missing = () => fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("compound URL base assignment must not resolve external, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeURLArgumentSelectedByClientAPI(t *testing.T) {
	clients := []string{
		"requests.request(\"GET\", \"http://localhost:3000/api/missing\");\n",
		"http.NewRequest(\"GET\", \"http://localhost:3000/api/missing\", nil);\n",
	}
	for _, client := range clients {
		files := []ReviewContentItem{
			{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
			{Path: "src/client.js", Content: client + "fetch('https://api.github.com/api/missing');\n"},
			{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
		}
		findings, _ := structureFindings(files, nil, true)
		if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
			t.Fatalf("local target in %q must keep claim reportable, got: %s", client, structureTitles(findings))
		}
	}
	external := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "requests.request(\"GET\", \"https://api.github.com/api/missing\");\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(external, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external-only target must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeTemplateMustBeCompleteRequestTarget(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const missing = () => fetch(new URL(`${base}/api/missing`).pathname);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("nested template URL must not count as external request target, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeShadowedURLBaseStaysReportable(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"function load(base) { return fetch(`${base}/api/missing`); }\n" +
				"load(location.origin);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("shadowed URL base must not resolve external, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeExecuteAPIDeploymentHostStaysLocal(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# AWS API\n\nGET /api/missing\n"},
		{
			Path:    "src/client.js",
			Content: "export const missing = () => fetch('https://abc123.execute-api.us-east-1.amazonaws.com/api/missing');\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("execute-api deployment host must not suppress local claim, got: %s", structureTitles(findings))
	}
	files[1].Content = "export const missing = () => fetch('https://apigateway.us-east-1.amazonaws.com/api/missing');\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("provider service API host must stay external, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeTemplateConcatPreservesExactPath(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /v1/beta/users\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com/v1';\n" +
				"export const users = () => fetch(`${base}beta/users`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "/v1/beta/users") {
		t.Fatalf("template concat must not insert slashes, got: %s", structureTitles(findings))
	}
	files[0].Content = "# GitHub API\n\nGET /v1beta/users\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("exact template concatenation target must resolve, got: %s", structureTitles(findings))
	}
	files[0].Content = "# API\n\nGET /api/missing\n"
	files[1].Content = "const base = 'https://api.github.com/';\n" +
		"export const missing = () => fetch(`${base}/api/missing`);\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "/api/missing") {
		t.Fatalf("duplicate slash in template must be preserved, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeURLPunctuationPreserved(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path:    "src/client.js",
			Content: "export const missing = () => fetch('https://api.github.com/api/missing.');\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "/api/missing") {
		t.Fatalf("trailing punctuation in URL literal must be preserved, got: %s", structureTitles(findings))
	}
	files[1].Content = "export const missing = () => fetch('https://api.github.com/api/missing');\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("exact URL literal target must still resolve, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeSingleQuotedInterpolationNotResolved(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const missing = () => fetch('${base}/api/missing');\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "/api/missing") {
		t.Fatalf("single-quoted interpolation must stay literal, got: %s", structureTitles(findings))
	}
	files[1].Content = "const base = 'https://api.github.com';\n" +
		"export const missing = () => fetch(`${base}/api/missing`);\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("backtick template interpolation must still resolve, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeStringLiteralAssignmentsIgnored(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "import { base } from './config';\n" +
				"const example = `base = 'https://api.github.com';`;\n" +
				"fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "/api/missing") {
		t.Fatalf("assignment inside string must not resolve base, got: %s", structureTitles(findings))
	}
	files[1].Content = "const base = 'https://api.github.com';\n" +
		"fetch(`${base}/api/missing`);\n"
	findings, _ = structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("executable assignment must still resolve base, got: %s", structureTitles(findings))
	}
}

func TestStructureClaimHTTPClientTargetsIndexesBundleOnce(t *testing.T) {
	checker := &structureChecker{
		primary: []ReviewContentItem{
			{
				Path: "src/client.js",
				Content: "const base = 'https://api.github.com';\n" +
					"export const missing = () => fetch(`${base}/api/missing`);\n" +
					"export const local = () => fetch('/api/local');\n",
			},
		},
	}
	local, external := checker.claimHTTPClientTargets("/api/missing")
	if !external || local {
		t.Fatalf("expected external target, got local=%v external=%v", local, external)
	}
	local, external = checker.claimHTTPClientTargets("/api/local")
	if !local || external {
		t.Fatalf("expected local target, got local=%v external=%v", local, external)
	}
	if len(checker.clientTargets) != 2 {
		t.Fatalf("expected indexed targets for both paths, got %d", len(checker.clientTargets))
	}
	checker.primary = nil
	local, external = checker.claimHTTPClientTargets("/api/missing")
	if !external || local {
		t.Fatalf("cached index must serve repeated claims, got local=%v external=%v", local, external)
	}
}

func TestStructureDocsVsCodeDynamicTemplatePrefixNotIndexed(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/orders\n"},
		{
			Path: "src/client.js",
			Content: "export const order = (id) => fetch(`/api/orders/${encodeURIComponent(id)}/details`);\n" +
				"export const remote = () => fetch('https://api.github.com/api/orders');\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("dynamic local template prefix must not mask external target, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeTestFileFetchNotIndexedAsLocal(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /user\n"},
		{Path: "src/client.js", Content: "export const user = () => fetch('https://api.github.com/user');\n"},
		{Path: "src/client.test.js", Content: "export const local = () => fetch('/user');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 0 {
		t.Fatalf("test-file fetch must not block external suppression, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeURLBaseRespectsLexicalScope(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "function helper() {\n" +
				"  const base = 'https://api.github.com';\n" +
				"  return base;\n" +
				"}\n" +
				"export const local = () => fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("helper-local binding must not resolve top-level import, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const remote = () => fetch(`${base}/api/missing`);\n",
		},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("visible top-level base must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeProviderFreeLocalClaimNotSuppressedByExternalCall(t *testing.T) {
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# API\n\nGET /api/users\n"},
		{Path: "src/client.js", Content: "export const call = () => fetch('https://api.github.com/api/users');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/users") {
		t.Fatalf("provider-free local claim must stay reportable, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/users\n"},
		{Path: "src/client.js", Content: "export const call = () => fetch('https://api.github.com/api/users');\n"},
		{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"},
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("provider-associated claim must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeTemplateHostUsesResolvedTarget(t *testing.T) {
	mainGo := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const call = () => fetch(`${base}.internal/api/missing`);\n",
		},
		mainGo,
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "/api/missing") {
		t.Fatalf("host must come from resolved target, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "const base = 'https://api.github.com';\n" +
				"export const call = () => fetch(`${base}/api/missing`);\n",
		},
		mainGo,
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("provider host target must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeDynamicQueryPreservesLocalPathname(t *testing.T) {
	mainGo := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "export const local = () => fetch(`/api/missing?nonce=${nonce}`);\n" +
				"export const remote = () => fetch('https://api.github.com/api/missing');\n",
		},
		mainGo,
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("fixed local pathname with dynamic query must stay indexed, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "export const local = (segment) => fetch(`/api/${segment}?nonce=${nonce}`);\n" +
				"export const remote = () => fetch('https://api.github.com/api/missing');\n",
		},
		mainGo,
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("dynamic pathname must stay unresolved, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeEscapedQuoteFirstArgumentIndexed(t *testing.T) {
	mainGo := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "export const local = () => fetch('/api/missing?label=\\'', { method: 'GET' });\n" +
				"export const remote = () => fetch('https://api.github.com/api/missing');\n",
		},
		mainGo,
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("escaped quote first argument must stay indexed, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "export const local = () => fetch('/api/missing', { method: 'GET' });\n" +
				"export const remote = () => fetch('https://api.github.com/api/missing');\n",
		},
		mainGo,
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("plain local first argument must stay indexed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeLaterWriteInvalidatesMutableBinding(t *testing.T) {
	mainGo := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "let base = 'https://api.github.com';\n" +
				"function load() { return fetch(`${base}/api/missing`); }\n" +
				"base = location.origin;\n" +
				"load();\n",
		},
		mainGo,
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("later write must invalidate external binding, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "let base = 'https://api.github.com';\n" +
				"function load() { return fetch(`${base}/api/missing`); }\n" +
				"load();\n",
		},
		mainGo,
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("stable external binding must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeStringEscapesDecodedInTargetPath(t *testing.T) {
	mainGo := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.js",
			Content: "export const local = () => fetch('/api/miss\\u0069ng');\n" +
				"export const remote = () => fetch('https://api.github.com/api/missing');\n",
		},
		mainGo,
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("escaped target path must decode to local route, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path:    "src/client.js",
			Content: "export const remote = () => fetch('https://api.github.com/api/missing');\n",
		},
		mainGo,
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external-only target must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodePythonBraceStringNotInterpolated(t *testing.T) {
	mainGo := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path: "src/client.py",
			Content: "base = \"https://api.github.com\"\n" +
				"requests.get(\"{base}/api/missing\")\n",
		},
		mainGo,
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("ordinary Python brace string must not resolve externally, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{
			Path:    "src/client.py",
			Content: "requests.get(\"https://api.github.com/api/missing\")\n",
		},
		mainGo,
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("direct external Python target must still suppress, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeLocalProxyClaimSurvivesUpstreamURL(t *testing.T) {
	mainGo := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"}
	files := []ReviewContentItem{
		{Path: "README.md", Content: "Local proxy: GET /api/missing; upstream https://api.github.com/api/missing\n"},
		mainGo,
	}
	findings, _ := structureFindings(files, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("local proxy claim must survive upstream URL, got: %s", structureTitles(findings))
	}
	otherRoutes := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /health\", nil)\n}\n"}
	explicitLocal := []ReviewContentItem{
		{Path: "README.md", Content: "Local proxy: GET /api/missing; upstream https://api.github.com/api/missing\n"},
		otherRoutes,
	}
	findings, _ = structureFindings(explicitLocal, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("explicitly local claim must not be dropped without a route namespace, got: %s", structureTitles(findings))
	}
	control := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing against https://api.github.com/api/missing\n"},
		otherRoutes,
	}
	findings, _ = structureFindings(control, nil, true)
	if len(findings) != 0 {
		t.Fatalf("external provider claim must stay suppressed, got: %s", structureTitles(findings))
	}
}

func TestStructureDocsVsCodeEscapedTemplateInterpolationNotExternal(t *testing.T) {
	mainGo := ReviewContentItem{Path: "main.go", Content: "package main\n\nimport \"net/http\"\n\nfunc routes(mux *http.ServeMux) {\n\tmux.HandleFunc(\"GET /api/health\", nil)\n}\n"}
	escaped := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "const base = 'https://api.github.com';\nexport const local = () => fetch(`\\${base}/api/missing`);\n"},
		mainGo,
	}
	findings, _ := structureFindings(escaped, nil, true)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "GET /api/missing") {
		t.Fatalf("escaped template interpolation must not resolve to provider host, got: %s", structureTitles(findings))
	}
	interpolated := []ReviewContentItem{
		{Path: "README.md", Content: "# GitHub API\n\nGET /api/missing\n"},
		{Path: "src/client.js", Content: "const base = 'https://api.github.com';\nexport const remote = () => fetch(`${base}/api/missing`);\n"},
		mainGo,
	}
	findings, _ = structureFindings(interpolated, nil, true)
	if len(findings) != 0 {
		t.Fatalf("real provider template target must still suppress, got: %s", structureTitles(findings))
	}
}

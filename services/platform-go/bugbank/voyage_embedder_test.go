package bugbank

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeTestKeyFile(t *testing.T, perm os.FileMode, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "voyage.key")
	if err := os.WriteFile(p, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveVoyageAPIKeyFromFileStrictPermissions(t *testing.T) {
	good := writeTestKeyFile(t, 0o600, "pa-test-secret\n")
	key, err := ResolveVoyageAPIKeyFromFile(good)
	if err != nil || key != "pa-test-secret" {
		t.Fatalf("expected key from 0600 file, got err=%v keyLen=%d", err, len(key))
	}

	for _, perm := range []os.FileMode{0o644, 0o640, 0o604, 0o400, 0o660} {
		p := writeTestKeyFile(t, perm, "secret")
		if _, err := ResolveVoyageAPIKeyFromFile(p); err == nil {
			t.Fatalf("expected unsafe perm %04o to fail closed", perm)
		}
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "real.key")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveVoyageAPIKeyFromFile(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink to fail closed, got %v", err)
	}

	empty := writeTestKeyFile(t, 0o600, " \n")
	if _, err := ResolveVoyageAPIKeyFromFile(empty); err == nil {
		t.Fatal("expected empty key file to fail")
	}
	if _, err := ResolveVoyageAPIKeyFromFile(""); err == nil {
		t.Fatal("expected empty path to fail")
	}
	if _, err := ResolveVoyageAPIKeyFromFile(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("expected missing key file to fail")
	}
}

func TestVoyageEmbedConfigDefaultsAndEnv(t *testing.T) {
	cfg := VoyageEmbedConfigFromEnv(func(string) string { return "" })
	if cfg.Enabled || cfg.RerankEnabled {
		t.Fatal("voyage feature flags must default off")
	}
	if cfg.Model != DefaultVoyageEmbedModel || cfg.BaseURL != DefaultVoyageBaseURL {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.RerankModel != DefaultVoyageRerankModel {
		t.Fatalf("unexpected rerank default: %s", cfg.RerankModel)
	}

	env := map[string]string{
		"VERIFORGE_BUGBANK_VOYAGE_EMBED_ENABLED":  "true",
		"VERIFORGE_BUGBANK_VOYAGE_RERANK_ENABLED": "1",
		"MERGEVET_VOYAGE_API_KEY_FILE":            "/tmp/k",
		"VERIFORGE_BUGBANK_VOYAGE_EMBED_TOP_K":    "99999",
		"VERIFORGE_BUGBANK_VOYAGE_EMBED_MIN_SIM":  "nan",
	}
	cfg = VoyageEmbedConfigFromEnv(func(k string) string { return env[k] })
	if !cfg.Enabled || !cfg.RerankEnabled || cfg.APIKeyFile != "/tmp/k" {
		t.Fatalf("env not applied: %+v", cfg)
	}
	if cfg.TopK != DefaultVoyageEmbedTopK {
		t.Fatalf("out-of-range topK should keep default, got %d", cfg.TopK)
	}
	if cfg.MinSimilarity != DefaultVoyageEmbedMinSim {
		t.Fatalf("invalid min sim should keep default, got %v", cfg.MinSimilarity)
	}
}

func TestVoyageEmbedOrginsRequireHTTPS(t *testing.T) {
	keyFile := writeTestKeyFile(t, 0o600, "k")
	cfg := VoyageEmbedConfig{APIKeyFile: keyFile, BaseURL: "http://insecure.example/v1"}
	if _, err := NewVoyageEmbeddingClient(cfg, nil, nil); err == nil {
		t.Fatal("expected http origin to be rejected")
	}
	if _, err := NewVoyageReranker(cfg, nil, nil); err == nil {
		t.Fatal("expected http origin to be rejected")
	}
}

func TestVoyageEmbedQuerySendsExpectedRequestAndRecordsCost(t *testing.T) {
	keyFile := writeTestKeyFile(t, 0o600, "secret-key-value")
	var gotAuth, gotType, gotModel string
	var calls int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if r.URL.Path != "/embeddings" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		var body voyageEmbedAPIRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		gotType = body.InputType
		gotModel = body.Model
		json.NewEncoder(w).Encode(map[string]any{
			"model": body.Model,
			"data": []map[string]any{
				{"index": 0, "embedding": []float64{3, 4}},
			},
			"usage": map[string]any{"total_tokens": 1000},
		})
	}))
	defer srv.Close()

	ledger := filepath.Join(t.TempDir(), "ledger.json")
	cg := NewCostGuard(CostGuardConfig{MonthlyBudgetUSD: 1.0, AlertRatio: 0.8, LedgerPath: ledger})
	client, err := NewVoyageEmbeddingClient(VoyageEmbedConfig{
		Enabled:    true,
		BaseURL:    srv.URL,
		Model:      "voyage-code-4",
		APIKeyFile: keyFile,
		Timeout:    2 * time.Second,
	}, cg, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if client.Model() != "voyage-code-4" {
		t.Fatalf("unexpected model %s", client.Model())
	}
	vec, tokens, err := client.EmbedQuery(context.Background(), "sql injection")
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret-key-value" {
		t.Fatalf("missing bearer auth header")
	}
	if gotType != "document" || gotModel != "voyage-code-4" {
		t.Fatalf("unexpected request input_type=%s model=%s", gotType, gotModel)
	}
	if tokens != 1000 {
		t.Fatalf("expected 1000 tokens, got %d", tokens)
	}
	if len(vec) != 2 || math.Abs(float64(vec[0])-0.6) > 1e-5 || math.Abs(float64(vec[1])-0.8) > 1e-5 {
		t.Fatalf("vector not normalized: %v", vec)
	}
	wantCost := EstimateVoyageEmbedCostUSD("voyage-code-4", 1000)
	_, spent, _ := cg.Snapshot()
	if math.Abs(spent-wantCost) > 1e-9 {
		t.Fatalf("expected ledger spend %.9f, got %.9f", wantCost, spent)
	}
}

func TestVoyageEmbedErrorsAreSecretSafeAndFailOpen(t *testing.T) {
	keyFile := writeTestKeyFile(t, 0o600, "super-secret-token")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate limited"}`))
	}))
	defer srv.Close()
	client, err := NewVoyageEmbeddingClient(VoyageEmbedConfig{
		Enabled:    true,
		BaseURL:    srv.URL,
		APIKeyFile: keyFile,
		Timeout:    2 * time.Second,
	}, nil, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = client.EmbedQuery(context.Background(), "q")
	if err == nil {
		t.Fatal("expected 429 to return an error")
	}
	if strings.Contains(err.Error(), "super-secret-token") {
		t.Fatal("error leaked api key")
	}

	client.costGuard = NewCostGuard(CostGuardConfig{MonthlyBudgetUSD: 0.0000001, AlertRatio: 0.8})
	_, _, err = client.EmbedQuery(context.Background(), strings.Repeat("word ", 1000))
	if err == nil || !strings.Contains(err.Error(), "cost guard") {
		t.Fatalf("expected cost guard block, got %v", err)
	}
}

func TestVoyageEmbedBatchValidatesCountAndDim(t *testing.T) {
	keyFile := writeTestKeyFile(t, 0o600, "k")
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body voyageEmbedAPIRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.InputType != "document" {
			t.Errorf("expected document input_type, got %q", body.InputType)
		}
		if calls == 1 {
			// mismatch count
			json.NewEncoder(w).Encode(map[string]any{
				"data":  []map[string]any{{"index": 0, "embedding": []float32{1, 0}}},
				"usage": map[string]any{"total_tokens": 1},
			})
			return
		}
		// mismatched dims
		json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"index": 0, "embedding": []float32{1, 0}},
				{"index": 1, "embedding": []float32{1, 0, 0}},
			},
			"usage": map[string]any{"total_tokens": 2},
		})
	}))
	defer srv.Close()
	client, err := NewVoyageEmbeddingClient(VoyageEmbedConfig{
		Enabled:    true,
		BaseURL:    srv.URL,
		APIKeyFile: keyFile,
		Timeout:    2 * time.Second,
	}, nil, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.EmbedBatch(context.Background(), []string{"a", "b"}); err == nil {
		t.Fatal("expected count mismatch error")
	}
	if _, _, err := client.EmbedBatch(context.Background(), []string{"a", "b"}); err == nil {
		t.Fatal("expected dim mismatch error")
	}
}

func TestVoyageRerankerParsesDataAndSorts(t *testing.T) {
	keyFile := writeTestKeyFile(t, 0o600, "secret-key-value")
	var gotModel, gotQuery string
	var gotDocs []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rerank" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		var body voyageRerankAPIRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		gotModel, gotQuery, gotDocs = body.Model, body.Query, body.Documents
		json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"index": 0, "relevance_score": 0.1},
				{"index": 1, "relevance_score": 0.9},
			},
			"usage": map[string]any{"total_tokens": 500},
		})
	}))
	defer srv.Close()

	ledger := filepath.Join(t.TempDir(), "ledger.json")
	cg := NewCostGuard(CostGuardConfig{MonthlyBudgetUSD: 1.0, AlertRatio: 0.8, LedgerPath: ledger})
	rr, err := NewVoyageReranker(VoyageEmbedConfig{
		Enabled:       true,
		BaseURL:       srv.URL,
		RerankModel:   "rerank-3-lite",
		RerankTimeout: 2 * time.Second,
		APIKeyFile:    keyFile,
	}, cg, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if rr.Name() != "rerank-3-lite" {
		t.Fatalf("unexpected name %s", rr.Name())
	}
	scores, err := rr.Rerank(context.Background(), "ssrf query", []RerankDocument{
		{ID: "doc-a", Text: "first"},
		{ID: "doc-b", Text: "second"},
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if gotModel != "rerank-3-lite" || gotQuery != "ssrf query" || len(gotDocs) != 2 {
		t.Fatalf("unexpected request model=%s query=%s docs=%v", gotModel, gotQuery, gotDocs)
	}
	if len(scores) != 2 || scores[0].ID != "doc-b" || scores[1].ID != "doc-a" {
		t.Fatalf("expected doc-b then doc-a, got %+v", scores)
	}
	_, spent, _ := cg.Snapshot()
	want := EstimateVoyageRerankCostUSD("rerank-3-lite", 500)
	if math.Abs(spent-want) > 1e-9 {
		t.Fatalf("expected rerank ledger spend %.9f got %.9f", want, spent)
	}
}

func TestVoyageRerankerFailsOpenOnRateLimit(t *testing.T) {
	keyFile := writeTestKeyFile(t, 0o600, "k")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	rr, err := NewVoyageReranker(VoyageEmbedConfig{
		Enabled:       true,
		BaseURL:       srv.URL,
		RerankTimeout: 2 * time.Second,
		APIKeyFile:    keyFile,
	}, nil, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rr.Rerank(context.Background(), "q", []RerankDocument{{ID: "a", Text: "x"}}, 1); err == nil {
		t.Fatal("expected 429 error so caller fails open")
	}
}

func TestVoyageEmbedConfigAliasAndLocalGuardEnv(t *testing.T) {
	cfg := VoyageEmbedConfigFromEnv(func(k string) string {
		switch k {
		case "VERIFORGE_BUGBANK_VOYAGE_ENABLED":
			return "true"
		case "VERIFORGE_BUGBANK_VOYAGE_RERANK_ENABLED":
			return "true"
		case "VERIFORGE_BUGBANK_VOYAGE_LOCAL_GUARD_TOP_N":
			return "4"
		case "VERIFORGE_BUGBANK_VOYAGE_RERANK_DOC_FORMAT":
			return "mechanism_trap"
		}
		return ""
	})
	if !cfg.Enabled {
		t.Fatal("VERIFORGE_BUGBANK_VOYAGE_ENABLED alias must enable Voyage embedding")
	}
	if !cfg.RerankEnabled {
		t.Fatal("rerank flag must enable reranker")
	}
	if cfg.LocalGuardTopN != 4 {
		t.Fatalf("LocalGuardTopN = %d, want 4", cfg.LocalGuardTopN)
	}
	if cfg.RerankDocFormat != "mechanism_trap" {
		t.Fatalf("RerankDocFormat = %q, want mechanism_trap", cfg.RerankDocFormat)
	}
	off := VoyageEmbedConfigFromEnv(func(string) string { return "" })
	if off.Enabled || off.RerankEnabled || off.LocalGuardTopN != 0 {
		t.Fatalf("defaults must be off: %+v", off)
	}
	clamped := VoyageEmbedConfigFromEnv(func(k string) string {
		if k == "VERIFORGE_BUGBANK_VOYAGE_LOCAL_GUARD_TOP_N" {
			return "999"
		}
		return ""
	})
	if clamped.LocalGuardTopN != 0 {
		t.Fatalf("out-of-range guard topN must be ignored, got %d", clamped.LocalGuardTopN)
	}
}

func TestFormatMechanismTrapRerankDocumentIncludesTrap(t *testing.T) {
	entry := RetrievedEntry{Hint: PromptHint{
		Class:        "c",
		Trigger:      "trig",
		GuardMissing: "guard",
		Trap:         "not a defect when the error path is intentional",
	}}
	doc := FormatMechanismTrapRerankDocument(entry)
	if !strings.Contains(doc, "not a bug when: not a defect when the error path is intentional") {
		t.Fatalf("trap note missing from doc: %q", doc)
	}
	entry.Hint.Trap = ""
	plain := FormatMechanismTrapRerankDocument(entry)
	if strings.Contains(plain, "not a bug when") {
		t.Fatalf("empty trap must not add a trap clause: %q", plain)
	}
}

func TestSetVoyageLocalGuardDisablesOnNilOrZero(t *testing.T) {
	r := NewRetriever(NewHashedNGramEmbedder(), nil, 0.25, 4, 750)
	r.SetVoyageLocalGuard(nil, nil, 4)
	if r.voyageLocalGuardTopN != 0 || r.localGuardEmbedder != nil || r.localGuardIndex != nil {
		t.Fatal("nil guard inputs must leave the guard disabled")
	}
}

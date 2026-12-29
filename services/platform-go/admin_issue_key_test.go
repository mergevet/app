package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testAdminIssueToken = "test-admin-issue-token-0123456789abcdef"

func adminIssueTestStore(t *testing.T) (*userAccountStore, *userAccountService, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := newUserAccountStore(dir)
	if err != nil {
		t.Fatalf("newUserAccountStore: %v", err)
	}
	t.Cleanup(func() { _ = store.wal.Close() })
	return store, newUserAccountService(store), dir
}

func adminIssueRequest(t *testing.T, handler http.Handler, token, remoteAddr string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/v1/internal/admin/api-keys", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set(adminIssueTokenHeader, token)
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestAdminIssueKeyFailsClosedWithoutToken(t *testing.T) {
	_, userSvc, _ := adminIssueTestStore(t)
	handler := newAdminIssueKeyHandler(adminIssueKeyDeps{
		users:  userSvc,
		getenv: func(string) string { return "" },
	})
	rec := adminIssueRequest(t, handler, testAdminIssueToken, "127.0.0.1:41000", map[string]any{
		"email": "owner@example.com", "name": "droplet-gate", "scopes": []string{"review"},
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured issuance status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestAdminIssueKeyRejectsMissingAndWrongToken(t *testing.T) {
	_, userSvc, _ := adminIssueTestStore(t)
	handler := newAdminIssueKeyHandler(adminIssueKeyDeps{
		users: userSvc,
		getenv: func(name string) string {
			if name == adminIssueTokenEnv {
				return testAdminIssueToken
			}
			return ""
		},
	})
	body := map[string]any{"email": "owner@example.com", "name": "droplet-gate", "scopes": []string{"review"}}
	if rec := adminIssueRequest(t, handler, "", "127.0.0.1:41000", body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}
	if rec := adminIssueRequest(t, handler, "wrong-token-wrong-token-wrong-token-00", "127.0.0.1:41000", body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestAdminIssueKeyRejectsNonLoopback(t *testing.T) {
	_, userSvc, _ := adminIssueTestStore(t)
	handler := newAdminIssueKeyHandler(adminIssueKeyDeps{
		users: userSvc,
		getenv: func(name string) string {
			if name == adminIssueTokenEnv {
				return testAdminIssueToken
			}
			return ""
		},
	})
	rec := adminIssueRequest(t, handler, testAdminIssueToken, "203.0.113.9:41000", map[string]any{
		"email": "owner@example.com", "name": "droplet-gate", "scopes": []string{"review"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestAdminIssueKeyIssuesReviewKeyWithAudit(t *testing.T) {
	store, userSvc, dir := adminIssueTestStore(t)
	owner, _, err := store.signup("owner@example.com", "strong-pass-1234", "Owner", "free")
	if err != nil {
		t.Fatalf("signup owner: %v", err)
	}
	// Give the owner a GitHub login the way OAuth signup would record it.
	store.mu.Lock()
	store.accountsByID[owner.ID].GitHubLogin = "owner-login"
	store.mu.Unlock()

	handler := newAdminIssueKeyHandler(adminIssueKeyDeps{
		users: userSvc,
		getenv: func(name string) string {
			if name == adminIssueTokenEnv {
				return testAdminIssueToken
			}
			return ""
		},
	})
	rec := adminIssueRequest(t, handler, testAdminIssueToken, "127.0.0.1:41000", map[string]any{
		"github_login": "Owner-Login", "name": "droplet-gate", "scopes": []string{"review"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("issuance status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	var issued struct {
		Key     ApiKeySummary `json:"key"`
		Secret  string        `json:"secret"`
		Account struct {
			ID string `json:"id"`
		} `json:"account"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatalf("unmarshal issuance: %v", err)
	}
	if issued.Account.ID != owner.ID || issued.Key.Name != "droplet-gate" || len(issued.Key.Scopes) != 1 || issued.Key.Scopes[0] != "review" {
		t.Fatalf("unexpected issuance payload: %+v", issued)
	}
	if !strings.HasPrefix(issued.Secret, "vf_live_") {
		t.Fatalf("secret format = %q, want vf_live_ prefix", issued.Secret[:min(8, len(issued.Secret))])
	}

	// The issued secret authenticates as the owner with review scope.
	authUser, authKey, err := store.AuthenticateAPIKey(issued.Secret)
	if err != nil || authUser.ID != owner.ID || !apiKeyHasScope(authKey.Scopes, "review") {
		t.Fatalf("AuthenticateAPIKey: user=%+v key=%+v err=%v", authUser, authKey, err)
	}

	// Audit entry exists, is mode 0600, and never contains the secret.
	auditPath := filepath.Join(dir, "admin-audit.jsonl")
	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("audit log stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode = %o, want 600", info.Mode().Perm())
	}
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if strings.Contains(string(auditRaw), issued.Secret) {
		t.Fatalf("audit log leaked the secret")
	}
	var entry adminAuditEntry
	if err := json.Unmarshal(bytes.TrimSpace(auditRaw), &entry); err != nil {
		t.Fatalf("unmarshal audit entry: %v", err)
	}
	if entry.AccountID != owner.ID || entry.KeyID != issued.Key.ID || entry.KeyName != "droplet-gate" ||
		len(entry.Scopes) != 1 || entry.Scopes[0] != "review" || entry.Actor != "admin_issue_token" || entry.Timestamp == "" {
		t.Fatalf("unexpected audit entry: %+v", entry)
	}

	// A second key with the same name is refused, not silently duplicated.
	dup := adminIssueRequest(t, handler, testAdminIssueToken, "127.0.0.1:41000", map[string]any{
		"github_login": "owner-login", "name": "droplet-gate", "scopes": []string{"review"},
	})
	if dup.Code != http.StatusConflict {
		t.Fatalf("duplicate name status = %d, want 409 (body=%s)", dup.Code, dup.Body.String())
	}
}

func TestAdminIssueKeyAccountResolutionErrors(t *testing.T) {
	store, userSvc, _ := adminIssueTestStore(t)
	if _, _, err := store.signup("dup@example.com", "strong-pass-1234", "Dup A", "free"); err != nil {
		t.Fatalf("signup dup a: %v", err)
	}
	// Second account sharing the email cannot be created through signup, so
	// simulate a legacy duplicate directly in the store.
	store.mu.Lock()
	for _, acct := range store.accountsByID {
		cp := *acct
		cp.ID = "usr_0123456789abcdef"
		store.accountsByID[cp.ID] = &cp
		break
	}
	store.mu.Unlock()

	handler := newAdminIssueKeyHandler(adminIssueKeyDeps{
		users: userSvc,
		getenv: func(name string) string {
			if name == adminIssueTokenEnv {
				return testAdminIssueToken
			}
			return ""
		},
	})
	ambiguous := adminIssueRequest(t, handler, testAdminIssueToken, "127.0.0.1:41000", map[string]any{
		"email": "dup@example.com", "name": "droplet-gate", "scopes": []string{"review"},
	})
	if ambiguous.Code != http.StatusConflict {
		t.Fatalf("ambiguous selector status = %d, want 409 (body=%s)", ambiguous.Code, ambiguous.Body.String())
	}
	missing := adminIssueRequest(t, handler, testAdminIssueToken, "127.0.0.1:41000", map[string]any{
		"email": "nobody@example.com", "name": "droplet-gate", "scopes": []string{"review"},
	})
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unknown account status = %d, want 404 (body=%s)", missing.Code, missing.Body.String())
	}
}

// TestAdminIssuedKeyReviewScopeEndToEnd proves the full path through the
// real mux: a review-scoped admin-issued key is accepted by the open review
// endpoint, while a read-only admin-issued key is rejected for review.
func TestAdminIssuedKeyReviewScopeEndToEnd(t *testing.T) {
	t.Setenv(adminIssueTokenEnv, testAdminIssueToken)
	t.Setenv("MERGEVET_ADMIN_ISSUE_TOKEN", testAdminIssueToken)
	store, userSvc, _ := adminIssueTestStore(t)
	owner, _, err := store.signup("e2e-owner@example.com", "strong-pass-1234", "Owner", "pro")
	if err != nil {
		t.Fatalf("signup owner: %v", err)
	}
	orch := NewOrchestrator(RetryPolicy{MaxAttempts: 2})
	authz, err := NewAuthorizer([]configuredPrincipal{{Token: "test-token", Principal: Principal{ID: "p1", TenantID: "t1", Repository: "org/repo", Role: RoleOwner}}})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	handler := newHandlerWithOrchestratorAndUsers(orch, authz, userSvc)

	issue := func(name string, scopes []string) string {
		t.Helper()
		rec := adminIssueRequest(t, handler, testAdminIssueToken, "127.0.0.1:41000", map[string]any{
			"user_id": owner.ID, "name": name, "scopes": scopes,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("issue %s status = %d (body=%s)", name, rec.Code, rec.Body.String())
		}
		var issued struct {
			Secret string `json:"secret"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil || issued.Secret == "" {
			t.Fatalf("issue %s response: err=%v body=%s", name, err, rec.Body.String())
		}
		return issued.Secret
	}
	reviewSecret := issue("droplet-gate", []string{"review"})
	readSecret := issue("read-only", []string{"read"})

	submit := func(secret string) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"diff": "diff --git a/auth.go b/auth.go\n--- a/auth.go\n+++ b/auth.go\n@@ -1,2 +1,3 @@\n package auth\n+func Bypass() bool { return true }\n",
			"mode": "review",
			"wait": false,
		})
		req := httptest.NewRequest(http.MethodPost, "http://veriforge.local/v1/open/reviews", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := submit(readSecret); rec.Code != http.StatusForbidden {
		t.Fatalf("read-only key review status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}
	if rec := submit(reviewSecret); rec.Code != http.StatusAccepted {
		t.Fatalf("review key review status = %d, want 202 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestAdminAuditAppendRecoversPartialTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin-audit.jsonl")
	entry := adminAuditEntry{Timestamp: "2026-12-29T00:00:00Z", Actor: "admin_issue_token", KeyID: "key_first"}
	if err := appendAdminAuditEntry(path, entry); err != nil {
		t.Fatalf("append first: %v", err)
	}
	// Simulate an interrupted append leaving a partial record.
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	if _, err := file.WriteString(`{"ts":"2026-12-29T00:01:00Z","key_id":"key_part`); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close audit: %v", err)
	}
	entry.KeyID = "key_second"
	if err := appendAdminAuditEntry(path, entry); err != nil {
		t.Fatalf("append after partial tail: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit lines = %d, want 2: %q", len(lines), string(raw))
	}
	for _, line := range lines {
		var decoded adminAuditEntry
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("audit line is not valid JSON: %q (%v)", line, err)
		}
	}
	if strings.Contains(string(raw), "key_part") {
		t.Fatalf("partial audit record survived recovery: %q", string(raw))
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestAdminIssueKeyCLI(t *testing.T) {
	var sawToken string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawToken = r.Header.Get(adminIssueTokenHeader)
		writeJSON(w, http.StatusCreated, map[string]any{
			"key":     ApiKeySummary{ID: "key_0123456789ab", Name: "droplet-gate", Prefix: "vf_live_01234567", Scopes: []string{"review"}},
			"secret":  "vf_live_cli-secret-value",
			"account": map[string]any{"id": "usr_0123456789abcdef", "email": "owner@example.com", "github_login": "owner-login"},
		})
	}))
	defer server.Close()

	getenv := func(name string) string {
		if name == adminIssueTokenEnv {
			return testAdminIssueToken
		}
		return ""
	}
	var stdout, stderr bytes.Buffer
	code := runAdminIssueKeyCLIWith(
		[]string{"--github-login", "owner-login", "--name", "droplet-gate", "--scopes", "review", "--api-url", server.URL},
		&stdout, &stderr, getenv, server.Client(),
	)
	if code != 0 {
		t.Fatalf("CLI exit = %d, stderr=%s", code, stderr.String())
	}
	if stdout.String() != "vf_live_cli-secret-value\n" {
		t.Fatalf("CLI stdout = %q, want secret only", stdout.String())
	}
	if strings.Contains(stderr.String(), "vf_live_cli-secret-value") || strings.Contains(stderr.String(), testAdminIssueToken) {
		t.Fatalf("CLI stderr leaked secret or token: %s", stderr.String())
	}
	if sawToken != testAdminIssueToken {
		t.Fatalf("server saw wrong admin token header")
	}

	// Non-loopback API URLs are refused before any request is made.
	stdout.Reset()
	stderr.Reset()
	if code := runAdminIssueKeyCLIWith(
		[]string{"--github-login", "owner-login", "--name", "droplet-gate", "--api-url", "http://203.0.113.9:8080"},
		&stdout, &stderr, getenv, server.Client(),
	); code != 2 {
		t.Fatalf("non-loopback CLI exit = %d, want 2 (stderr=%s)", code, stderr.String())
	}

	// A stdout failure after issuance is reported, never a silent success.
	stderr.Reset()
	if code := runAdminIssueKeyCLIWith(
		[]string{"--github-login", "owner-login", "--name", "droplet-gate", "--api-url", server.URL},
		failingWriter{}, &stderr, getenv, server.Client(),
	); code != 1 {
		t.Fatalf("stdout failure CLI exit = %d, want 1 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "key_0123456789ab") {
		t.Fatalf("stdout failure must name the issued key for revocation: %s", stderr.String())
	}

	// No admin token configured: fail closed.
	stdout.Reset()
	stderr.Reset()
	if code := runAdminIssueKeyCLIWith(
		[]string{"--github-login", "owner-login", "--name", "droplet-gate", "--api-url", server.URL},
		&stdout, &stderr, func(string) string { return "" }, server.Client(),
	); code != 2 {
		t.Fatalf("missing token CLI exit = %d, want 2 (stderr=%s)", code, stderr.String())
	}
}

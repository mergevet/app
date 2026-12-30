package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInternalOperatorKeyBypassesMonthlyQuota(t *testing.T) {
	dir := t.TempDir()
	store, err := newUserAccountStore(dir)
	if err != nil {
		t.Fatalf("newUserAccountStore: %v", err)
	}
	defer store.wal.Close()
	userSvc := newUserAccountService(store)
	orch := NewOrchestrator(RetryPolicy{MaxAttempts: 2})
	svc := newOpenReviewService(orch)
	svc.setUserAccounts(userSvc)
	handler := svc.submitHandler()

	user, _, err := store.signup("operator@example.com", "strong-pass-1234", "Operator", "free")
	if err != nil {
		t.Fatalf("signup: %v", err)
	}
	_, customerSecret, err := store.createAPIKey(user.ID, "Customer Key", []string{"review", "read"})
	if err != nil {
		t.Fatalf("createAPIKey customer: %v", err)
	}
	_, operatorSecret, err := store.createAPIKey(user.ID, "Operator Key", []string{"review", "read", internalOperatorScope})
	if err != nil {
		t.Fatalf("createAPIKey operator: %v", err)
	}

	// Exhaust the free-plan monthly quota (50/50).
	now := time.Now().UTC()
	for i := 0; i < 50; i++ {
		if _, err := store.upsertReview(user.ID, UserReviewRecord{
			JobID: fmt.Sprintf("seed-operator-%02d", i), Kind: "open", Mode: "review",
			Status: "completed", RecordedAt: now,
		}); err != nil {
			t.Fatalf("seed review %d: %v", i, err)
		}
	}

	submit := func(secret, marker string) (int, string) {
		body, _ := json.Marshal(map[string]any{
			"diff": fmt.Sprintf("diff --git a/op%s.go b/op%s.go\n--- a/op%s.go\n+++ b/op%s.go\n@@ -1,2 +1,3 @@\n package op\n+func Run%s() bool { return true }\n", marker, marker, marker, marker, marker),
			"mode": "review", "wait": false,
		})
		req := httptest.NewRequest(http.MethodPost, "http://veriforge.local/v1/open/reviews", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Customer key still hits the plan limit.
	code, body := submit(customerSecret, "Cust")
	if code != http.StatusTooManyRequests || !strings.Contains(body, "monthly_quota_exceeded") {
		t.Fatalf("customer submit status=%d body=%s, want 429 monthly_quota_exceeded", code, body)
	}

	// Persisted key keeps the internal scope across a store reopen.
	reopened, err := newUserAccountStore(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer reopened.wal.Close()
	_, keyRec, err := reopened.AuthenticateAPIKey(operatorSecret)
	if err != nil || keyRec == nil || !apiKeyHasScope(keyRec.Scopes, internalOperatorScope) {
		t.Fatalf("reopened operator key scopes = %v err=%v, want internal preserved", keyRec, err)
	}

	// Internal operator key reviews past quota, repeatedly.
	for _, marker := range []string{"One", "Two", "Three"} {
		code, body = submit(operatorSecret, marker)
		if code != http.StatusAccepted {
			t.Fatalf("operator submit %s status=%d body=%s, want 202 past quota", marker, code, body)
		}
	}
}

func TestInternalScopeOnlyMintableViaAdminPath(t *testing.T) {
	if _, _, err := validateCreateAPIKeyInput(createAPIKeyRequest{Name: "x", Scopes: []string{"review", internalOperatorScope}}); err == nil {
		t.Fatal("public key creation must reject internal scope")
	}
	_, scopes, err := validateCreateAPIKeyInputAllowInternal(createAPIKeyRequest{Name: "x", Scopes: []string{"review", internalOperatorScope}}, true)
	if err != nil {
		t.Fatalf("admin validation: %v", err)
	}
	if !apiKeyHasScope(scopes, internalOperatorScope) {
		t.Fatalf("admin scopes = %v, want internal included", scopes)
	}
}

func TestInternalOperatorKeyBypassesPlanKeyLimit(t *testing.T) {
	dir := t.TempDir()
	store, err := newUserAccountStore(dir)
	if err != nil {
		t.Fatalf("newUserAccountStore: %v", err)
	}
	defer store.wal.Close()
	user, _, err := store.signup("operator-keys@example.com", "strong-pass-1234", "Operator", "free")
	if err != nil {
		t.Fatalf("signup: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := store.createAPIKey(user.ID, fmt.Sprintf("Key %d", i), []string{"review"}); err != nil {
			t.Fatalf("createAPIKey %d: %v", i, err)
		}
	}
	if _, _, err := store.createAPIKey(user.ID, "Key 4", []string{"review"}); err == nil {
		t.Fatal("customer key past plan limit must be refused")
	}
	if _, _, err := store.createAPIKey(user.ID, "Operator Internal", []string{"review", internalOperatorScope}); err != nil {
		t.Fatalf("internal operator key past plan limit: %v", err)
	}
	// The internal key must not block customer rotation either:
	// revoke one customer key, its replacement still issues.
	keys, err := store.listAPIKeys(user.ID)
	if err != nil {
		t.Fatalf("listAPIKeys: %v", err)
	}
	for _, k := range keys {
		if k.Name == "Key 0" {
			if err := store.deleteAPIKey(user.ID, k.ID); err != nil {
				t.Fatalf("deleteAPIKey: %v", err)
			}
		}
	}
	if _, _, err := store.createAPIKey(user.ID, "Key 0 replacement", []string{"review"}); err != nil {
		t.Fatalf("customer replacement with internal key present: %v", err)
	}
}

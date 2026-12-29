package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func signDodoWebhookForTest(rawSecret, webhookID string, ts int64, body []byte) string {
	key, err := decodeStandardWebhookSecret(rawSecret)
	if err != nil {
		panic(err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(webhookID))
	mac.Write([]byte("."))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func doDodoWebhookRequest(t *testing.T, handler http.Handler, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://veriforge.local/v1/webhooks/dodo", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestDodoStandardWebhookSignatureVerification(t *testing.T) {
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	paddedSecret := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	unpaddedSecret := "whsec_" + base64.RawStdEncoding.EncodeToString(rawKey)

	decodedPadded, err := decodeStandardWebhookSecret(paddedSecret)
	if err != nil || !bytes.Equal(decodedPadded, rawKey) {
		t.Fatalf("decode padded secret failed: err=%v len=%d", err, len(decodedPadded))
	}
	decodedUnpadded, err := decodeStandardWebhookSecret(unpaddedSecret)
	if err != nil || !bytes.Equal(decodedUnpadded, rawKey) {
		t.Fatalf("decode unpadded secret failed: err=%v len=%d", err, len(decodedUnpadded))
	}
	if _, err := decodeStandardWebhookSecret("whsec_!!!not-base64!!!"); err == nil {
		t.Fatal("expected error for malformed base64 secret")
	}

	now := time.Date(2026, 12, 17, 18, 30, 0, 0, time.UTC)
	body := []byte(`{"type":"subscription.active","data":{"subscription_id":"sub_1"}}`)
	validSig := signDodoWebhookForTest(paddedSecret, "msg_1", now.Unix(), body)

	// Valid single signature.
	if err := verifyStandardWebhookSignature(decodedPadded, "msg_1", strconv.FormatInt(now.Unix(), 10), validSig, body, now); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}

	// Multiple rotated signatures (bad first, valid second, unknown version third).
	rotated := "v1,aW52YWxpZHNpZ25hdHVyZQ== " + validSig + " v2,ignored"
	if err := verifyStandardWebhookSignature(decodedPadded, "msg_1", strconv.FormatInt(now.Unix(), 10), rotated, body, now); err != nil {
		t.Fatalf("rotated signature list rejected: %v", err)
	}

	// Bad signature.
	if err := verifyStandardWebhookSignature(decodedPadded, "msg_1", strconv.FormatInt(now.Unix(), 10), "v1,aW52YWxpZA==", body, now); err == nil {
		t.Fatal("expected bad signature to be rejected")
	}

	// Tampered body.
	if err := verifyStandardWebhookSignature(decodedPadded, "msg_1", strconv.FormatInt(now.Unix(), 10), validSig, []byte(`{"tampered":true}`), now); err == nil {
		t.Fatal("expected tampered body to be rejected")
	}

	// Expired timestamp (>5m old).
	oldTS := now.Add(-5*time.Minute - 1*time.Second).Unix()
	oldSig := signDodoWebhookForTest(paddedSecret, "msg_old", oldTS, body)
	if err := verifyStandardWebhookSignature(decodedPadded, "msg_old", strconv.FormatInt(oldTS, 10), oldSig, body, now); err == nil {
		t.Fatal("expected expired timestamp to be rejected")
	}

	// Future timestamp (>5m ahead).
	futureTS := now.Add(5*time.Minute + 1*time.Second).Unix()
	futureSig := signDodoWebhookForTest(paddedSecret, "msg_future", futureTS, body)
	if err := verifyStandardWebhookSignature(decodedPadded, "msg_future", strconv.FormatInt(futureTS, 10), futureSig, body, now); err == nil {
		t.Fatal("expected far-future timestamp to be rejected")
	}

	// Missing headers.
	if err := verifyStandardWebhookSignature(decodedPadded, "", strconv.FormatInt(now.Unix(), 10), validSig, body, now); err == nil {
		t.Fatal("expected empty webhook-id to be rejected")
	}
	if err := verifyStandardWebhookSignature(decodedPadded, "msg_1", "", validSig, body, now); err == nil {
		t.Fatal("expected empty webhook-timestamp to be rejected")
	}
	if err := verifyStandardWebhookSignature(decodedPadded, "msg_1", strconv.FormatInt(now.Unix(), 10), "", body, now); err == nil {
		t.Fatal("expected empty webhook-signature to be rejected")
	}
}

func TestDodoCheckoutEndpoint(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)
	user, cookie := signupTestUser(t, mux, "checkout@example.com")

	// 0. Checkout and portal require an authenticated session.
	anonCheckout := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
		"plan": "pro",
	}, nil, nil)
	if anonCheckout.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous checkout status = %d, want 401", anonCheckout.Code)
	}
	anonPortal := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/portal", nil, nil, nil)
	if anonPortal.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous portal status = %d, want 401", anonPortal.Code)
	}

	// 1. Unconfigured checkout returns 503.
	unconfRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
		"plan": "pro",
	}, cookie, nil)
	if unconfRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured checkout status = %d, want 503 (body=%s)", unconfRec.Code, unconfRec.Body.String())
	}
	assertNoStoreHeader(t, unconfRec)

	// 2. Mock Dodo Payments API server.
	var mockMu sync.Mutex
	var lastAuth string
	var lastReq dodoCreateCheckoutPayload
	var mockCheckoutURL atomic.Value
	mockCheckoutURL.Store("https://test.checkout.dodopayments.com/session/cks_pro_1")
	var checkoutCalls atomic.Int64

	dodoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/checkouts" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		checkoutCalls.Add(1)
		var decoded dodoCreateCheckoutPayload
		if err := json.NewDecoder(r.Body).Decode(&decoded); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mockMu.Lock()
		lastAuth = r.Header.Get("Authorization")
		lastReq = decoded
		mockMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{
			"session_id":   "cks_session_123",
			"checkout_url": mockCheckoutURL.Load().(string),
		})
	}))
	getLastCheckout := func() (string, dodoCreateCheckoutPayload) {
		mockMu.Lock()
		defer mockMu.Unlock()
		return lastAuth, lastReq
	}
	defer dodoServer.Close()

	svc.dodo = newDodoPaymentsService(dodoPaymentsConfig{
		Env:           "test",
		APIBaseURL:    dodoServer.URL,
		APIKey:        "dodo_test_secret_key",
		ProductProID:  "pdt_pro_001",
		ProductTeamID: "pdt_team_001",
		PublicBaseURL: "https://veriforge.sieralabs.com",
	})

	// 3. CSRF enforcement: cross-site blocked with 403.
	csrfRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
		"plan": "pro",
	}, cookie, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("cross-site checkout status = %d, want 403", csrfRec.Code)
	}

	// 4. Unknown fields rejected (DisallowUnknownFields).
	unknownRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
		"plan":    "pro",
		"ignored": true,
	}, cookie, nil)
	if unknownRec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field checkout status = %d, want 400", unknownRec.Code)
	}

	// 5. Invalid plan rejected.
	badPlanRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
		"plan": "free",
	}, cookie, nil)
	if badPlanRec.Code != http.StatusBadRequest {
		t.Fatalf("free plan checkout status = %d, want 400", badPlanRec.Code)
	}

	// 6. Pro checkout with external return_path injection attempt -> ignored, safe return_url used.
	proRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
		"plan":        "pro",
		"return_path": "https://evil.example/steal?token=1",
	}, cookie, nil)
	if proRec.Code != http.StatusOK {
		t.Fatalf("pro checkout status = %d, want 200 (body=%s)", proRec.Code, proRec.Body.String())
	}
	assertNoStoreHeader(t, proRec)
	gotAuth, gotReq := getLastCheckout()
	if gotAuth != "Bearer dodo_test_secret_key" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if len(gotReq.ProductCart) != 1 || gotReq.ProductCart[0].ProductID != "pdt_pro_001" || gotReq.ProductCart[0].Quantity != 1 {
		t.Fatalf("unexpected product_cart: %+v", gotReq.ProductCart)
	}
	if gotReq.Customer.Email != user.Email || gotReq.Customer.Name != user.DisplayName || gotReq.Customer.CustomerID != "" {
		t.Fatalf("unexpected new customer payload: %+v", gotReq.Customer)
	}
	wantReturn := "https://veriforge.sieralabs.com/settings/billing?checkout=success&plan=pro"
	if gotReq.ReturnURL != wantReturn {
		t.Fatalf("return_url = %q, want %q", gotReq.ReturnURL, wantReturn)
	}
	if gotReq.Metadata["user_id"] != user.ID || gotReq.Metadata["workspace_slug"] != user.WorkspaceSlug || gotReq.Metadata["plan"] != "pro" {
		t.Fatalf("unexpected metadata: %+v", gotReq.Metadata)
	}

	var checkoutResp struct {
		SessionID   string `json:"session_id"`
		CheckoutURL string `json:"checkout_url"`
		Plan        string `json:"plan"`
		Mode        string `json:"mode"`
	}
	if err := json.Unmarshal(proRec.Body.Bytes(), &checkoutResp); err != nil {
		t.Fatalf("decode checkout response: %v", err)
	}
	if checkoutResp.SessionID != "cks_session_123" ||
		checkoutResp.CheckoutURL != "https://test.checkout.dodopayments.com/session/cks_pro_1" ||
		checkoutResp.Plan != "pro" || checkoutResp.Mode != "test" {
		t.Fatalf("unexpected checkout response: %+v", checkoutResp)
	}

	// 7. Team checkout reuses existing DodoCustomerID instead of sending email/name.
	svc.store.mu.Lock()
	comp, err := svc.store.ensureCompleteLocked(user.ID)
	if err != nil {
		svc.store.mu.Unlock()
		t.Fatalf("ensureCompleteLocked: %v", err)
	}
	comp.DodoCustomerID = "cus_existing_999"
	if err := svc.store.persistCompleteLocked(user.ID, comp); err != nil {
		svc.store.mu.Unlock()
		t.Fatalf("persistCompleteLocked: %v", err)
	}
	svc.store.mu.Unlock()

	teamRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
		"plan":        "team",
		"return_path": "//evil.example/redirect",
	}, cookie, nil)
	if teamRec.Code != http.StatusOK {
		t.Fatalf("team checkout status = %d, want 200 (body=%s)", teamRec.Code, teamRec.Body.String())
	}
	_, gotTeamReq := getLastCheckout()
	if len(gotTeamReq.ProductCart) != 1 || gotTeamReq.ProductCart[0].ProductID != "pdt_team_001" || gotTeamReq.ProductCart[0].Quantity != 2 {
		t.Fatalf("expected team product_id with 2-seat minimum quantity, got %+v", gotTeamReq.ProductCart)
	}
	if gotTeamReq.Customer.CustomerID != "cus_existing_999" || gotTeamReq.Customer.Email != "" || gotTeamReq.Customer.Name != "" {
		t.Fatalf("expected customer_id reuse without email/name, got %+v", gotTeamReq.Customer)
	}
	wantTeamReturn := "https://veriforge.sieralabs.com/settings/billing?checkout=success&plan=team"
	if gotTeamReq.ReturnURL != wantTeamReturn {
		t.Fatalf("team return_url = %q, want %q", gotTeamReq.ReturnURL, wantTeamReturn)
	}

	// 7b. Team seat quantity is enforced server-side: explicit seats pass through,
	// below the 2-seat minimum or above the cap is rejected before any upstream call.
	seatsRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
		"plan":     "team",
		"quantity": 5,
	}, cookie, nil)
	if seatsRec.Code != http.StatusOK {
		t.Fatalf("team quantity=5 status = %d, want 200 (body=%s)", seatsRec.Code, seatsRec.Body.String())
	}
	_, gotSeatsReq := getLastCheckout()
	if len(gotSeatsReq.ProductCart) != 1 || gotSeatsReq.ProductCart[0].Quantity != 5 {
		t.Fatalf("team quantity=5 product_cart = %+v, want quantity 5", gotSeatsReq.ProductCart)
	}
	for _, tc := range []struct {
		name string
		plan string
		qty  int
	}{
		{"team one seat", "team", 1},
		{"team negative seats", "team", -3},
		{"team above cap", "team", 101},
		{"pro multi-seat", "pro", 2},
	} {
		before := checkoutCalls.Load()
		rejected := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
			"plan":     tc.plan,
			"quantity": tc.qty,
		}, cookie, nil)
		if rejected.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400 (body=%s)", tc.name, rejected.Code, rejected.Body.String())
		}
		if after := checkoutCalls.Load(); after != before {
			t.Fatalf("%s: rejected checkout must not call the Dodo API (calls %d -> %d)", tc.name, before, after)
		}
	}

	// 8. Upstream returning external / non-Dodo checkout_url MUST be rejected with 502.
	for _, badURL := range []string{
		"https://evil.example/phish",
		"https://dodopayments.com.evil.example/checkout",
		"http://checkout.dodopayments.com/insecure",
		"javascript:alert(1)",
	} {
		mockCheckoutURL.Store(badURL)
		badRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/checkout", map[string]any{
			"plan": "pro",
		}, cookie, nil)
		if badRec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 for bad checkout_url %q, got %d (body=%s)", badURL, badRec.Code, badRec.Body.String())
		}
	}
}

func TestDodoPortalEndpoint(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)
	user, cookie := signupTestUser(t, mux, "portal@example.com")

	// 1. Unconfigured returns 503.
	unconfRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/portal", nil, cookie, nil)
	if unconfRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured portal status = %d, want 503", unconfRec.Code)
	}

	var portalMu sync.Mutex
	var gotPath, gotReturnURL, gotAuth string
	var portalLink atomic.Value
	portalLink.Store("https://customer.dodopayments.com/portal/sess_abc")

	dodoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		portalMu.Lock()
		gotPath = r.URL.Path
		gotReturnURL = r.URL.Query().Get("return_url")
		gotAuth = r.Header.Get("Authorization")
		portalMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{
			"link": portalLink.Load().(string),
		})
	}))
	defer dodoServer.Close()

	svc.dodo = newDodoPaymentsService(dodoPaymentsConfig{
		Env:           "live",
		APIBaseURL:    dodoServer.URL,
		APIKey:        "dodo_live_key",
		ProductProID:  "pdt_pro_live",
		PublicBaseURL: "https://veriforge.sieralabs.com",
	})

	// 2. Missing DodoCustomerID -> 400.
	noCustRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/portal", nil, cookie, nil)
	if noCustRec.Code != http.StatusBadRequest {
		t.Fatalf("portal without customer status = %d, want 400 (body=%s)", noCustRec.Code, noCustRec.Body.String())
	}
	if !strings.Contains(noCustRec.Body.String(), "no billing portal available until you subscribe to a paid plan") {
		t.Fatalf("unexpected error body: %s", noCustRec.Body.String())
	}

	// 3. Persist DodoCustomerID and request portal link -> 200.
	svc.store.mu.Lock()
	comp, err := svc.store.ensureCompleteLocked(user.ID)
	if err != nil {
		svc.store.mu.Unlock()
		t.Fatalf("ensureCompleteLocked: %v", err)
	}
	comp.DodoCustomerID = "cus_portal_777"
	if err := svc.store.persistCompleteLocked(user.ID, comp); err != nil {
		svc.store.mu.Unlock()
		t.Fatalf("persistCompleteLocked: %v", err)
	}
	svc.store.mu.Unlock()

	okRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/portal", nil, cookie, nil)
	if okRec.Code != http.StatusOK {
		t.Fatalf("portal status = %d, want 200 (body=%s)", okRec.Code, okRec.Body.String())
	}
	assertNoStoreHeader(t, okRec)
	portalMu.Lock()
	pPath, pReturn, pAuth := gotPath, gotReturnURL, gotAuth
	portalMu.Unlock()
	if pPath != "/customers/cus_portal_777/customer-portal/session" {
		t.Fatalf("portal upstream path = %q", pPath)
	}
	if pReturn != "https://veriforge.sieralabs.com/settings/billing" {
		t.Fatalf("portal return_url = %q", pReturn)
	}
	if pAuth != "Bearer dodo_live_key" {
		t.Fatalf("portal auth = %q", pAuth)
	}
	var resp struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode portal response: %v", err)
	}
	if resp.URL != "https://customer.dodopayments.com/portal/sess_abc" {
		t.Fatalf("portal url = %q", resp.URL)
	}

	// 4. Reject non-Dodo portal URL.
	portalLink.Store("https://attacker.example/portal")
	badRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/billing/portal", nil, cookie, nil)
	if badRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for invalid portal link, got %d", badRec.Code)
	}
}

func TestDodoWebhookFullLifecycleAndPersistence(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)
	user, cookie := signupTestUser(t, mux, "lifecycle@example.com")

	// 1. Unconfigured webhook -> 503.
	unconf := doDodoWebhookRequest(t, mux, []byte(`{"type":"subscription.active"}`), nil)
	if unconf.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured webhook status = %d, want 503", unconf.Code)
	}

	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("super-secret-dodo-webhook-key-32"))
	fixedNow := time.Date(2026, 12, 17, 19, 0, 0, 0, time.UTC)
	configureDodo := func(s *userAccountService) {
		s.now = func() time.Time { return fixedNow }
		s.dodo = newDodoPaymentsService(dodoPaymentsConfig{
			Env:           "test",
			APIKey:        "dodo_key_test",
			WebhookSecret: secret,
			ProductProID:  "pdt_pro_lc",
			ProductTeamID: "pdt_team_lc",
			PublicBaseURL: "https://veriforge.sieralabs.com",
		})
	}
	configureDodo(svc)

	sendSigned := func(h http.Handler, webhookID string, payload any) *httptest.ResponseRecorder {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal webhook payload: %v", err)
		}
		sig := signDodoWebhookForTest(secret, webhookID, fixedNow.Unix(), raw)
		return doDodoWebhookRequest(t, h, raw, map[string]string{
			"webhook-id":        webhookID,
			"webhook-timestamp": strconv.FormatInt(fixedNow.Unix(), 10),
			"webhook-signature": sig,
		})
	}

	// 2. Bad signature -> 401.
	badSig := doDodoWebhookRequest(t, mux, []byte(`{"type":"subscription.active"}`), map[string]string{
		"webhook-id":        "msg_bad",
		"webhook-timestamp": strconv.FormatInt(fixedNow.Unix(), 10),
		"webhook-signature": "v1,bm90dmFsaWQ=",
	})
	if badSig.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", badSig.Code)
	}

	// 3. subscription.active -> upgrades user to Pro, raises API key limit from 3 to 15.
	nextBilling := fixedNow.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	activeRec := sendSigned(mux, "msg_sub_active_1", map[string]any{
		"type":      "subscription.active",
		"timestamp": fixedNow.Format(time.RFC3339),
		"data": map[string]any{
			"subscription_id":   "sub_lc_001",
			"product_id":        "pdt_pro_lc",
			"next_billing_date": nextBilling,
			"customer": map[string]any{
				"customer_id": "cus_lc_001",
				"email":       user.Email,
			},
			"metadata": map[string]any{
				"user_id": user.ID,
				"plan":    "pro",
			},
		},
	})
	if activeRec.Code != http.StatusOK {
		t.Fatalf("subscription.active status = %d, want 200 (body=%s)", activeRec.Code, activeRec.Body.String())
	}

	// Verify GET /v1/me/billing reflects Pro + active + portal_enabled.
	getRec := doJSONRequest(t, mux, http.MethodGet, "http://veriforge.local/v1/me/billing", nil, cookie, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/me/billing status = %d", getRec.Code)
	}
	var billing BillingPayload
	if err := json.Unmarshal(getRec.Body.Bytes(), &billing); err != nil {
		t.Fatalf("decode billing: %v", err)
	}
	if billing.Plan != "pro" || billing.PlanLabel != "Pro" || billing.MonthlyPriceUSD != 15 ||
		billing.Provider != "dodo" || !billing.CheckoutEnabled || billing.CheckoutMode != "test" ||
		!billing.PortalEnabled || billing.SubscriptionStatus != "active" || billing.CurrentPeriodEnd == nil ||
		billing.Usage.APIKeysLimit != 15 {
		t.Fatalf("unexpected billing after subscription.active: %+v", billing)
	}

	// Prove API key limit actually raised above Free (3) by creating 4 API keys!
	for i := 1; i <= 4; i++ {
		keyRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/me/api-keys", map[string]any{
			"name":   fmt.Sprintf("Pro Key %d", i),
			"scopes": []string{"review"},
		}, cookie, nil)
		if keyRec.Code != http.StatusCreated {
			t.Fatalf("create API key #%d on pro plan status = %d, want 201 (body=%s)", i, keyRec.Code, keyRec.Body.String())
		}
	}

	// 4. payment.succeeded -> records paid invoice ($15.00), dedups on webhook-id and payment_id.
	payPayload := map[string]any{
		"type":      "payment.succeeded",
		"timestamp": fixedNow.Format(time.RFC3339),
		"data": map[string]any{
			"payment_id":      "pay_lc_001",
			"subscription_id": "sub_lc_001",
			"product_id":      "pdt_pro_lc",
			"customer_id":     "cus_lc_001",
			"total_amount":    1500,
			"currency":        "USD",
		},
	}
	payRec1 := sendSigned(mux, "msg_pay_1", payPayload)
	if payRec1.Code != http.StatusOK {
		t.Fatalf("payment.succeeded #1 status = %d", payRec1.Code)
	}
	// Exact duplicate webhook-id -> idempotent 200, no duplicate invoice.
	payRecDupID := sendSigned(mux, "msg_pay_1", payPayload)
	if payRecDupID.Code != http.StatusOK {
		t.Fatalf("payment.succeeded duplicate webhook-id status = %d", payRecDupID.Code)
	}
	// New webhook-id with same payment_id -> idempotent 200, still no duplicate invoice.
	payRecDupPay := sendSigned(mux, "msg_pay_1_retry", payPayload)
	if payRecDupPay.Code != http.StatusOK {
		t.Fatalf("payment.succeeded duplicate payment_id status = %d", payRecDupPay.Code)
	}

	// Reload store from disk (tests WAL + atomic snapshot persistence!) and verify invoice & state survived.
	reloadedMux, reloadedSvc := newTestUserAccountMux(t, dir)
	configureDodo(reloadedSvc)

	getReloaded := doJSONRequest(t, reloadedMux, http.MethodGet, "http://veriforge.local/v1/me/billing", nil, cookie, nil)
	if getReloaded.Code != http.StatusOK {
		t.Fatalf("reloaded GET /v1/me/billing status = %d", getReloaded.Code)
	}
	var reloadedBilling BillingPayload
	if err := json.Unmarshal(getReloaded.Body.Bytes(), &reloadedBilling); err != nil {
		t.Fatalf("decode reloaded billing: %v", err)
	}
	if len(reloadedBilling.Invoices) != 1 ||
		reloadedBilling.Invoices[0].ID != "pay_lc_001" ||
		reloadedBilling.Invoices[0].AmountUSD != 15 ||
		reloadedBilling.Invoices[0].Status != "paid" {
		t.Fatalf("unexpected persisted invoices: %+v", reloadedBilling.Invoices)
	}

	// 5. subscription.on_hold (matched ONLY by subscription_id after restart!) -> past_due.
	holdRec := sendSigned(reloadedMux, "msg_hold_1", map[string]any{
		"type": "subscription.on_hold",
		"data": map[string]any{
			"subscription_id": "sub_lc_001",
		},
	})
	if holdRec.Code != http.StatusOK {
		t.Fatalf("subscription.on_hold status = %d", holdRec.Code)
	}
	getHold := doJSONRequest(t, reloadedMux, http.MethodGet, "http://veriforge.local/v1/me/billing", nil, cookie, nil)
	var holdBilling BillingPayload
	if err := json.Unmarshal(getHold.Body.Bytes(), &holdBilling); err != nil {
		t.Fatalf("decode hold billing: %v", err)
	}
	if holdBilling.SubscriptionStatus != "past_due" || !holdBilling.PortalEnabled || holdBilling.Plan != "pro" {
		t.Fatalf("expected past_due preserving portal and plan, got: %+v", holdBilling)
	}

	// 6. subscription.cancelled -> downgrades to free, status cancelled, portal still enabled.
	cancelRec := sendSigned(reloadedMux, "msg_cancel_1", map[string]any{
		"type": "subscription.cancelled",
		"data": map[string]any{
			"subscription_id": "sub_lc_001",
		},
	})
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("subscription.cancelled status = %d", cancelRec.Code)
	}
	getCancel := doJSONRequest(t, reloadedMux, http.MethodGet, "http://veriforge.local/v1/me/billing", nil, cookie, nil)
	var cancelBilling BillingPayload
	if err := json.Unmarshal(getCancel.Body.Bytes(), &cancelBilling); err != nil {
		t.Fatalf("decode cancel billing: %v", err)
	}
	if cancelBilling.Plan != "free" || cancelBilling.SubscriptionStatus != "cancelled" || !cancelBilling.PortalEnabled {
		t.Fatalf("expected free/cancelled/portal_enabled, got: %+v", cancelBilling)
	}

	// 7. payment.succeeded with Team product_id on free user (matched by customer.email fallback!) activates Team plan!
	teamPayRec := sendSigned(reloadedMux, "msg_team_pay_1", map[string]any{
		"type":      "payment.succeeded",
		"timestamp": fixedNow.Add(time.Hour).Format(time.RFC3339),
		"data": map[string]any{
			"payment_id": "pay_team_001",
			"product_cart": []map[string]any{
				{"product_id": "pdt_team_lc", "quantity": 1},
			},
			"customer": map[string]any{
				"email": user.Email,
			},
			"total_amount": 4900,
			"currency":     "USD",
		},
	})
	if teamPayRec.Code != http.StatusOK {
		t.Fatalf("team payment.succeeded status = %d", teamPayRec.Code)
	}
	getTeam := doJSONRequest(t, reloadedMux, http.MethodGet, "http://veriforge.local/v1/me/billing", nil, cookie, nil)
	var teamBilling BillingPayload
	if err := json.Unmarshal(getTeam.Body.Bytes(), &teamBilling); err != nil {
		t.Fatalf("decode team billing: %v", err)
	}
	if teamBilling.Plan != "team" || teamBilling.SubscriptionStatus != "active" || len(teamBilling.Invoices) != 2 || teamBilling.Invoices[0].AmountUSD != 49 {
		t.Fatalf("expected team activation + 2 invoices, got: %+v", teamBilling)
	}

	// 8. Unknown event type and unmatched user still return 200 {"received": true}.
	unkRec := sendSigned(reloadedMux, "msg_unknown_1", map[string]any{
		"type": "refund.succeeded",
		"data": map[string]any{"customer_id": "cus_does_not_exist"},
	})
	if unkRec.Code != http.StatusOK || !strings.Contains(unkRec.Body.String(), `"received":true`) {
		t.Fatalf("unknown/unmatched webhook status=%d body=%s", unkRec.Code, unkRec.Body.String())
	}
}

func TestDodoPatchBillingSecurityGuard(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)

	// Enable Dodo checkout.
	svc.dodo = newDodoPaymentsService(dodoPaymentsConfig{
		Env:           "test",
		APIKey:        "dodo_key_guard",
		ProductProID:  "pdt_pro_guard",
		ProductTeamID: "pdt_team_guard",
	})

	// Signup attempting to claim "pro" while checkout is enabled must start on "free".
	signupRec := doJSONRequest(t, mux, http.MethodPost, "http://veriforge.local/v1/auth/signup", map[string]any{
		"email":    "guard@example.com",
		"password": "correct-horse-battery",
		"plan":     "pro",
	}, nil, nil)
	if signupRec.Code != http.StatusCreated {
		t.Fatalf("signup status = %d, want 201", signupRec.Code)
	}
	var signupResp struct {
		User UserProfile `json:"user"`
	}
	if err := json.Unmarshal(signupRec.Body.Bytes(), &signupResp); err != nil {
		t.Fatalf("decode signup: %v", err)
	}
	if signupResp.User.Plan != "free" {
		t.Fatalf("expected signup plan coerced to free when checkout enabled, got %q", signupResp.User.Plan)
	}
	cookie := findSessionCookie(t, signupRec)

	// Raw PATCH /v1/me/billing attempting upgrade to "pro" or "team" -> 402.
	for _, targetPlan := range []string{"pro", "team"} {
		rec := doJSONRequest(t, mux, http.MethodPatch, "http://veriforge.local/v1/me/billing", map[string]any{
			"plan": targetPlan,
		}, cookie, nil)
		if rec.Code != http.StatusPaymentRequired {
			t.Fatalf("PATCH /v1/me/billing plan=%s status = %d, want 402 (body=%s)", targetPlan, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "paid plan upgrades require checkout") {
			t.Fatalf("unexpected 402 body: %s", rec.Body.String())
		}
	}

	// Raw PATCH /v1/me/preferences attempting upgrade to "pro" -> 402.
	prefRec := doJSONRequest(t, mux, http.MethodPatch, "http://veriforge.local/v1/me/preferences", map[string]any{
		"plan": "pro",
	}, cookie, nil)
	if prefRec.Code != http.StatusPaymentRequired {
		t.Fatalf("PATCH /v1/me/preferences plan=pro status = %d, want 402 (body=%s)", prefRec.Code, prefRec.Body.String())
	}

	// Updating spend_alert via PATCH /v1/me/billing STILL works 200!
	alertRec := doJSONRequest(t, mux, http.MethodPatch, "http://veriforge.local/v1/me/billing", map[string]any{
		"spend_alert": map[string]any{
			"enabled":         true,
			"monthly_cap_usd": 75,
			"alert_at_80_pct": true,
			"alert_email":     "ops@example.com",
		},
	}, cookie, nil)
	if alertRec.Code != http.StatusOK {
		t.Fatalf("PATCH spend_alert status = %d, want 200 (body=%s)", alertRec.Code, alertRec.Body.String())
	}
	var updated BillingPayload
	if err := json.Unmarshal(alertRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated billing: %v", err)
	}
	if updated.Plan != "free" || !updated.SpendAlert.Enabled || updated.SpendAlert.MonthlyCapUSD != 75 ||
		updated.Provider != "dodo" || !updated.CheckoutEnabled || updated.CheckoutMode != "test" || updated.PortalEnabled {
		t.Fatalf("unexpected spend_alert billing payload: %+v", updated)
	}

	// Downgrade to "free" via PATCH remains allowed -> 200.
	downRec := doJSONRequest(t, mux, http.MethodPatch, "http://veriforge.local/v1/me/billing", map[string]any{
		"plan": "free",
	}, cookie, nil)
	if downRec.Code != http.StatusOK {
		t.Fatalf("PATCH plan=free status = %d, want 200", downRec.Code)
	}
}

func readDodoAuditEntriesForTest(t *testing.T, dir string) []dodoActivationAuditEntry {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, dodoActivationAuditFile))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if strings.Contains(string(raw), "whsec_") || strings.Contains(string(raw), "stranger@example.com") || strings.Contains(string(raw), "auto@example.com") {
		t.Fatalf("audit log leaked secret or email: %s", string(raw))
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	entries := make([]dodoActivationAuditEntry, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e dodoActivationAuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		entries = append(entries, e)
	}
	return entries
}

func readBillingForTest(t *testing.T, mux http.Handler, cookie *http.Cookie) BillingPayload {
	t.Helper()
	rec := doJSONRequest(t, mux, http.MethodGet, "http://veriforge.local/v1/me/billing", nil, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/me/billing status = %d body=%s", rec.Code, rec.Body.String())
	}
	var billing BillingPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &billing); err != nil {
		t.Fatalf("decode billing: %v", err)
	}
	return billing
}

func TestDodoActivationReplayPendingCancelAndAudit(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)
	user, cookie := signupTestUser(t, mux, "auto@example.com")
	if rec := doJSONRequest(t, mux, http.MethodPatch, "http://veriforge.local/v1/me/billing", map[string]any{"plan": "free"}, cookie, nil); rec.Code != http.StatusOK {
		t.Fatalf("reset to free status=%d body=%s", rec.Code, rec.Body.String())
	}

	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("super-secret-dodo-webhook-key-32"))
	fixedNow := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return fixedNow }
	svc.dodo = newDodoPaymentsService(dodoPaymentsConfig{
		Env:           "test",
		APIKey:        "dodo_key_test",
		WebhookSecret: secret,
		ProductProID:  "pdt_pro_auto",
		ProductTeamID: "pdt_team_auto",
		PublicBaseURL: "https://mergevet.com",
	})
	sendSigned := func(webhookID string, payload any) *httptest.ResponseRecorder {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		sig := signDodoWebhookForTest(secret, webhookID, fixedNow.Unix(), raw)
		return doDodoWebhookRequest(t, mux, raw, map[string]string{
			"webhook-id":        webhookID,
			"webhook-timestamp": strconv.FormatInt(fixedNow.Unix(), 10),
			"webhook-signature": sig,
		})
	}

	nextBilling := fixedNow.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	activePayload := map[string]any{
		"type": "subscription.active",
		"data": map[string]any{
			"subscription_id":   "sub_auto_001",
			"product_id":        "pdt_pro_auto",
			"next_billing_date": nextBilling,
			"customer":          map[string]any{"customer_id": "cus_auto_001", "email": user.Email},
			"metadata":          map[string]any{"user_id": user.ID},
		},
	}
	if rec := sendSigned("msg_auto_active_1", activePayload); rec.Code != http.StatusOK {
		t.Fatalf("subscription.active status=%d body=%s", rec.Code, rec.Body.String())
	}
	billing := readBillingForTest(t, mux, cookie)
	if billing.Plan != "pro" || billing.Usage.ReviewsLimit != 200 || billing.SubscriptionStatus != "active" {
		t.Fatalf("expected pro/200 reviews/active after subscription.active, got %+v", billing)
	}

	// Replay exact event -> idempotent 200, no state change, audit duplicate_ignored.
	if rec := sendSigned("msg_auto_active_1", activePayload); rec.Code != http.StatusOK {
		t.Fatalf("replay status=%d", rec.Code)
	}
	// Replay same subscription/period under a rotated webhook-id -> still deduped by subscription id.
	if rec := sendSigned("msg_auto_active_retry", activePayload); rec.Code != http.StatusOK {
		t.Fatalf("rotated-id replay status=%d", rec.Code)
	}
	billing = readBillingForTest(t, mux, cookie)
	if billing.Plan != "pro" || billing.CurrentPeriodEnd == nil || billing.CurrentPeriodEnd.UTC().Format(time.RFC3339) != nextBilling {
		t.Fatalf("replay changed billing state: %+v", billing)
	}

	// Unknown account: recorded as pending, never guessed onto an existing account.
	unknownPayload := map[string]any{
		"type": "subscription.active",
		"data": map[string]any{
			"subscription_id":   "sub_unknown_001",
			"product_id":        "pdt_pro_auto",
			"next_billing_date": nextBilling,
			"customer":          map[string]any{"customer_id": "cus_unknown_001", "email": "stranger@example.com"},
		},
	}
	if rec := sendSigned("msg_unknown_active_1", unknownPayload); rec.Code != http.StatusOK {
		t.Fatalf("unknown account status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := sendSigned("msg_unknown_active_retry", unknownPayload); rec.Code != http.StatusOK {
		t.Fatalf("unknown account replay status=%d", rec.Code)
	}
	pendingRaw, err := os.ReadFile(filepath.Join(dir, dodoPendingActivationsFile))
	if err != nil {
		t.Fatalf("read pending activations: %v", err)
	}
	var pendingFile dodoPendingActivationsFileShape
	if err := json.Unmarshal(pendingRaw, &pendingFile); err != nil {
		t.Fatalf("parse pending activations: %v", err)
	}
	if len(pendingFile.Pending) != 1 || pendingFile.Pending[0].Plan != "pro" ||
		pendingFile.Pending[0].CustomerEmail != "stranger@example.com" ||
		pendingFile.Pending[0].SubscriptionID != "sub_unknown_001" {
		t.Fatalf("unexpected pending activations: %+v", pendingFile.Pending)
	}
	// The signed-in user must remain on Pro and the unknown event must not have created an account.
	billing = readBillingForTest(t, mux, cookie)
	if billing.Plan != "pro" {
		t.Fatalf("unknown event changed existing user's plan: %+v", billing)
	}

	// Cancellation downgrades to free; replay under a new webhook-id is idempotent.
	cancelPayload := map[string]any{
		"type": "subscription.cancelled",
		"data": map[string]any{"subscription_id": "sub_auto_001"},
	}
	if rec := sendSigned("msg_auto_cancel_1", cancelPayload); rec.Code != http.StatusOK {
		t.Fatalf("cancel status=%d", rec.Code)
	}
	if rec := sendSigned("msg_auto_cancel_retry", cancelPayload); rec.Code != http.StatusOK {
		t.Fatalf("cancel replay status=%d", rec.Code)
	}
	billing = readBillingForTest(t, mux, cookie)
	if billing.Plan != "free" || billing.Usage.ReviewsLimit != 50 || billing.SubscriptionStatus != "cancelled" {
		t.Fatalf("expected free/50 reviews/cancelled, got %+v", billing)
	}

	// Re-activate with a different subscription, then expire it -> free again.
	secondPayload := map[string]any{
		"type": "subscription.active",
		"data": map[string]any{
			"subscription_id":   "sub_auto_002",
			"product_id":        "pdt_team_auto",
			"next_billing_date": nextBilling,
			"customer":          map[string]any{"email": user.Email},
		},
	}
	if rec := sendSigned("msg_auto_active_2", secondPayload); rec.Code != http.StatusOK {
		t.Fatalf("second activation status=%d", rec.Code)
	}
	billing = readBillingForTest(t, mux, cookie)
	if billing.Plan != "team" || billing.Usage.ReviewsLimit != 1000 {
		t.Fatalf("expected team/1000 pooled reviews, got %+v", billing)
	}
	expirePayload := map[string]any{
		"type": "subscription.expired",
		"data": map[string]any{"subscription_id": "sub_auto_002"},
	}
	if rec := sendSigned("msg_auto_expire_1", expirePayload); rec.Code != http.StatusOK {
		t.Fatalf("expire status=%d", rec.Code)
	}
	billing = readBillingForTest(t, mux, cookie)
	if billing.Plan != "free" || billing.SubscriptionStatus != "expired" {
		t.Fatalf("expected free/expired, got %+v", billing)
	}

	// Audit log exists, is mode 0600, records decisions, and contains no secrets/emails.
	info, err := os.Stat(filepath.Join(dir, dodoActivationAuditFile))
	if err != nil {
		t.Fatalf("stat audit log: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode = %o, want 0600", info.Mode().Perm())
	}
	entries := readDodoAuditEntriesForTest(t, dir)
	results := map[string]int{}
	for _, e := range entries {
		results[e.Result]++
		if e.EventID == "" {
			t.Fatalf("audit entry missing event id: %+v", e)
		}
	}
	if results["activated"] != 2 || results["pending_activation"] != 1 || results["duplicate_ignored"] < 3 ||
		results["downgraded"] != 2 {
		t.Fatalf("unexpected audit result counts: %v (entries=%+v)", results, entries)
	}
}

func TestDodoActivationForgedUnsignedAndFailedPayment(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)
	user, cookie := signupTestUser(t, mux, "forged@example.com")
	if rec := doJSONRequest(t, mux, http.MethodPatch, "http://veriforge.local/v1/me/billing", map[string]any{"plan": "free"}, cookie, nil); rec.Code != http.StatusOK {
		t.Fatalf("reset to free status=%d body=%s", rec.Code, rec.Body.String())
	}

	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("another-secret-dodo-webhook-key-32"))
	fixedNow := time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return fixedNow }
	svc.dodo = newDodoPaymentsService(dodoPaymentsConfig{
		Env:           "test",
		APIKey:        "dodo_key_test",
		WebhookSecret: secret,
		ProductProID:  "pdt_pro_forged",
		ProductTeamID: "pdt_team_forged",
		PublicBaseURL: "https://mergevet.com",
	})

	activePayload := map[string]any{
		"type": "subscription.active",
		"data": map[string]any{
			"subscription_id": "sub_forged_001",
			"product_id":      "pdt_pro_forged",
			"customer":        map[string]any{"email": user.Email},
			"metadata":        map[string]any{"user_id": user.ID},
		},
	}
	raw, _ := json.Marshal(activePayload)

	// Unsigned event rejected, no activation.
	if rec := doDodoWebhookRequest(t, mux, raw, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned status=%d, want 401", rec.Code)
	}
	// Forged signature rejected, no activation.
	forgedHeaders := map[string]string{
		"webhook-id":        "msg_forged_1",
		"webhook-timestamp": strconv.FormatInt(fixedNow.Unix(), 10),
		"webhook-signature": "v1," + base64.StdEncoding.EncodeToString([]byte("forged-signature-bytes")),
	}
	if rec := doDodoWebhookRequest(t, mux, raw, forgedHeaders); rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged status=%d, want 401", rec.Code)
	}
	if billing := readBillingForTest(t, mux, cookie); billing.Plan != "free" || billing.Usage.ReviewsLimit != 50 {
		t.Fatalf("forged/unsigned event activated plan: %+v", billing)
	}

	signAndSend := func(webhookID string, payload any) *httptest.ResponseRecorder {
		rawPayload, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		sig := signDodoWebhookForTest(secret, webhookID, fixedNow.Unix(), rawPayload)
		return doDodoWebhookRequest(t, mux, rawPayload, map[string]string{
			"webhook-id":        webhookID,
			"webhook-timestamp": strconv.FormatInt(fixedNow.Unix(), 10),
			"webhook-signature": sig,
		})
	}

	// Signed payment.failed never activates.
	failedPayload := map[string]any{
		"type": "payment.failed",
		"data": map[string]any{
			"payment_id": "pay_failed_001",
			"product_id": "pdt_pro_forged",
			"customer":   map[string]any{"email": user.Email},
			"metadata":   map[string]any{"user_id": user.ID},
		},
	}
	if rec := signAndSend("msg_failed_1", failedPayload); rec.Code != http.StatusOK {
		t.Fatalf("payment.failed status=%d", rec.Code)
	}
	if billing := readBillingForTest(t, mux, cookie); billing.Plan != "free" {
		t.Fatalf("payment.failed activated plan: %+v", billing)
	}

	// Signed payment.succeeded activates Pro with the 200 review quota.
	paidPayload := map[string]any{
		"type": "payment.succeeded",
		"data": map[string]any{
			"payment_id": "pay_ok_001",
			"product_id": "pdt_pro_forged",
			"customer":   map[string]any{"email": user.Email},
			"metadata":   map[string]any{"user_id": user.ID},
		},
	}
	if rec := signAndSend("msg_paid_1", paidPayload); rec.Code != http.StatusOK {
		t.Fatalf("payment.succeeded status=%d", rec.Code)
	}
	billing := readBillingForTest(t, mux, cookie)
	if billing.Plan != "pro" || billing.Usage.ReviewsLimit != 200 || len(billing.Invoices) != 1 {
		t.Fatalf("expected pro/200 reviews/1 invoice, got %+v", billing)
	}
}

func TestDodoSecretFileResolutionFailsClosed(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "webhook_secret")
	if err := os.WriteFile(good, []byte("whsec_file_secret_value\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	getenv := func(name string) string {
		if name == dodoWebhookSecretFileEnvVar {
			return good
		}
		return ""
	}
	if got := resolveDodoSecretEnv(getenv, dodoWebhookSecretEnvVar, dodoWebhookSecretFileEnvVar); got != "whsec_file_secret_value" {
		t.Fatalf("file secret = %q", got)
	}
	if err := os.Chmod(good, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if got := resolveDodoSecretEnv(getenv, dodoWebhookSecretEnvVar, dodoWebhookSecretFileEnvVar); got != "" {
		t.Fatalf("group/world-readable file must fail closed, got %q", got)
	}
	if err := os.Chmod(good, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	link := filepath.Join(dir, "secret_link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	linkEnv := func(name string) string {
		if name == dodoWebhookSecretFileEnvVar {
			return link
		}
		return ""
	}
	if got := resolveDodoSecretEnv(linkEnv, dodoWebhookSecretEnvVar, dodoWebhookSecretFileEnvVar); got != "" {
		t.Fatalf("symlink file must fail closed, got %q", got)
	}
	inlineEnv := func(name string) string {
		if name == dodoWebhookSecretEnvVar {
			return "whsec_inline_secret"
		}
		return ""
	}
	if got := resolveDodoSecretEnv(inlineEnv, dodoWebhookSecretEnvVar, dodoWebhookSecretFileEnvVar); got != "whsec_inline_secret" {
		t.Fatalf("inline secret = %q", got)
	}
}

func TestDodoPendingActivationAdminApply(t *testing.T) {
	dir := t.TempDir()
	mux, svc := newTestUserAccountMux(t, dir)
	user, cookie := signupTestUser(t, mux, "pendingapply@example.com")
	if rec := doJSONRequest(t, mux, http.MethodPatch, "http://veriforge.local/v1/me/billing", map[string]any{"plan": "free"}, cookie, nil); rec.Code != http.StatusOK {
		t.Fatalf("reset to free status=%d body=%s", rec.Code, rec.Body.String())
	}

	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("pending-secret-dodo-webhook-key-32"))
	fixedNow := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return fixedNow }
	svc.dodo = newDodoPaymentsService(dodoPaymentsConfig{
		Env:           "test",
		APIKey:        "dodo_key_test",
		WebhookSecret: secret,
		ProductProID:  "pdt_pro_pending",
		ProductTeamID: "pdt_team_pending",
		PublicBaseURL: "https://mergevet.com",
	})
	payload := map[string]any{
		"type": "subscription.active",
		"data": map[string]any{
			"subscription_id": "sub_pending_001",
			"product_id":      "pdt_team_pending",
			"customer":        map[string]any{"customer_id": "cus_pending_001", "email": "buyer-other@example.com"},
		},
	}
	raw, _ := json.Marshal(payload)
	sig := signDodoWebhookForTest(secret, "msg_pending_1", fixedNow.Unix(), raw)
	rec := doDodoWebhookRequest(t, mux, raw, map[string]string{
		"webhook-id":        "msg_pending_1",
		"webhook-timestamp": strconv.FormatInt(fixedNow.Unix(), 10),
		"webhook-signature": sig,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("unknown event status=%d", rec.Code)
	}
	pending := svc.store.listPendingDodoActivations()
	if len(pending) != 1 {
		t.Fatalf("pending count = %d, want 1", len(pending))
	}

	adminToken := strings.Repeat("a", 40)
	env := map[string]string{"MERGEVET_ADMIN_ISSUE_TOKEN": adminToken}
	getenv := func(name string) string {
		if strings.HasPrefix(name, "VERIFORGE_") {
			name = "MERGEVET_" + strings.TrimPrefix(name, "VERIFORGE_")
		}
		return env[name]
	}
	deps := adminDodoPendingDeps{users: svc, getenv: getenv, now: func() time.Time { return fixedNow }}
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /v1/internal/admin/dodo-pending", newAdminDodoPendingHandler(deps, false))
	adminMux.HandleFunc("POST /v1/internal/admin/dodo-pending/apply", newAdminDodoPendingHandler(deps, true))

	doAdmin := func(method, path string, body any, remoteAddr, token string) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, "http://veriforge.local"+path, reader)
		req.RemoteAddr = remoteAddr
		if token != "" {
			req.Header.Set(adminIssueTokenHeader, token)
		}
		w := httptest.NewRecorder()
		adminMux.ServeHTTP(w, req)
		return w
	}

	if w := doAdmin(http.MethodGet, "/v1/internal/admin/dodo-pending", nil, "203.0.113.5:4000", adminToken); w.Code != http.StatusForbidden {
		t.Fatalf("public listener status=%d, want 403", w.Code)
	}
	if w := doAdmin(http.MethodGet, "/v1/internal/admin/dodo-pending", nil, "127.0.0.1:4000", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing admin token status=%d, want 401", w.Code)
	}
	if w := doAdmin(http.MethodGet, "/v1/internal/admin/dodo-pending", nil, "127.0.0.1:4000", "wrong-token"); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong admin token status=%d, want 401", w.Code)
	}
	listRec := doAdmin(http.MethodGet, "/v1/internal/admin/dodo-pending", nil, "127.0.0.1:4000", adminToken)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), pending[0].ID) {
		t.Fatalf("list pending status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	// Unknown field rejected at boundary.
	if w := doAdmin(http.MethodPost, "/v1/internal/admin/dodo-pending/apply", map[string]any{
		"pending_id": pending[0].ID, "user_id": user.ID, "extra": true,
	}, "127.0.0.1:4000", adminToken); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d, want 400", w.Code)
	}
	applyRec := doAdmin(http.MethodPost, "/v1/internal/admin/dodo-pending/apply", map[string]any{
		"pending_id": pending[0].ID, "user_id": user.ID, "applied_by": "operator-test",
	}, "127.0.0.1:4000", adminToken)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("apply pending status=%d body=%s", applyRec.Code, applyRec.Body.String())
	}
	billing := readBillingForTest(t, mux, cookie)
	if billing.Plan != "team" || billing.Usage.ReviewsLimit != 1000 || billing.SubscriptionStatus != "active" {
		t.Fatalf("expected applied team plan, got %+v", billing)
	}
	if len(svc.store.listPendingDodoActivations()) != 0 {
		t.Fatal("pending activation not removed after apply")
	}
	if w := doAdmin(http.MethodPost, "/v1/internal/admin/dodo-pending/apply", map[string]any{
		"pending_id": pending[0].ID, "user_id": user.ID,
	}, "127.0.0.1:4000", adminToken); w.Code != http.StatusNotFound {
		t.Fatalf("replayed apply status=%d, want 404", w.Code)
	}
}

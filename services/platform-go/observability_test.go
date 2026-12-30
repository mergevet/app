package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
)

func TestMetricsLatencyObservationsAreBoundedToNewestValues(t *testing.T) {
	metrics := NewMetrics()
	for value := 0; value < maxLatencyObservations+3; value++ {
		metrics.Observe(float64(value))
	}

	snapshot := metrics.Snapshot()
	observations := snapshot["latency_observations"].([]float64)
	if len(observations) != maxLatencyObservations {
		t.Fatalf("got %d observations, want %d", len(observations), maxLatencyObservations)
	}
	if observations[0] != 3 || observations[len(observations)-1] != maxLatencyObservations+2 {
		t.Fatalf("got oldest/newest %v/%v, want 3/%d", observations[0], observations[len(observations)-1], maxLatencyObservations+2)
	}
}

func TestMetricsOmitsUnimplementedZeroSeries(t *testing.T) {
	snapshot := NewMetrics().Snapshot()
	for _, key := range []string{"queue_depth", "audit_events"} {
		if _, ok := snapshot[key]; ok {
			t.Fatalf("unimplemented metric %q was published as zero", key)
		}
	}
}

func TestStructuredLogRedactsFieldsByConstruction(t *testing.T) {
	var output bytes.Buffer
	originalWriter := log.Writer()
	originalFlags := log.Flags()
	defer log.SetOutput(originalWriter)
	defer log.SetFlags(originalFlags)
	log.SetOutput(&output)
	log.SetFlags(0)

	fields := map[string]any{
		"token":  "secret-value",
		"nested": map[string]any{"password": "nested-secret", "message": "Bearer abc123"},
		"items":  []any{map[string]any{"api_key": "key-value"}},
	}
	structuredLog("test_event", "request-7", fields)

	line := output.String()
	for _, secret := range []string{"secret-value", "nested-secret", "Bearer abc123", "key-value"} {
		if strings.Contains(line, secret) {
			t.Fatalf("log leaked sensitive value %q: %s", secret, line)
		}
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &payload); err != nil {
		t.Fatalf("invalid structured log: %v", err)
	}
	if payload["request_id"] != "request-7" || payload["event"] != "test_event" {
		t.Fatalf("missing correlation fields: %#v", payload)
	}
	if fields["token"] != "secret-value" {
		t.Fatalf("structuredLog mutated caller fields: %#v", fields)
	}
}

func TestHealthAndReadyPreserveCorrelationID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Request-Id", "health-check-1")
	recorder := httptest.NewRecorder()
	newHandler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK || recorder.Header().Get("X-Request-Id") != "health-check-1" {
		t.Fatalf("health response code/id = %d/%q", recorder.Code, recorder.Header().Get("X-Request-Id"))
	}

	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	req.Header.Set("X-Request-Id", "ready-check-1")
	recorder = httptest.NewRecorder()
	newHandler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK || recorder.Header().Get("X-Request-Id") != "ready-check-1" {
		t.Fatalf("ready response code/id = %d/%q", recorder.Code, recorder.Header().Get("X-Request-Id"))
	}
}

type sentryCaptureTransport struct {
	mu      sync.Mutex
	options sentry.ClientOptions
	events  []*sentry.Event
}

func (t *sentryCaptureTransport) Configure(options sentry.ClientOptions) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.options = options
}

func (t *sentryCaptureTransport) SendEvent(event *sentry.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = append(t.events, event)
}

func (t *sentryCaptureTransport) Flush(time.Duration) bool              { return true }
func (t *sentryCaptureTransport) FlushWithContext(context.Context) bool { return true }
func (t *sentryCaptureTransport) Close()                                {}

func (t *sentryCaptureTransport) eventCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.events)
}

func (t *sentryCaptureTransport) optionsSnapshot() sentry.ClientOptions {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.options
}

func resetSentryForTest() {
	setSentryEnabled(false)
	sentry.CurrentHub().BindClient(nil)
}

func sentryTestEnv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestInitSentryEmptyDSNDisablesFailOpen(t *testing.T) {
	resetSentryForTest()
	t.Cleanup(resetSentryForTest)
	enabled := initSentryWithTransport(sentryTestEnv(map[string]string{}), nil)
	if enabled || sentryEnabled() {
		t.Fatalf("empty DSN must disable Sentry: enabled=%v active=%v", enabled, sentryEnabled())
	}
}

func TestInitSentryInvalidDSNDisablesFailOpen(t *testing.T) {
	resetSentryForTest()
	t.Cleanup(resetSentryForTest)
	enabled := initSentryWithTransport(sentryTestEnv(map[string]string{sentryDSNPlatformEnv: "not-a-dsn"}), nil)
	if enabled || sentryEnabled() {
		t.Fatalf("invalid DSN must disable Sentry: enabled=%v active=%v", enabled, sentryEnabled())
	}
}

func TestInitSentryValidDSNUsesEnvironmentAndErrorsOnlyTracing(t *testing.T) {
	resetSentryForTest()
	t.Cleanup(resetSentryForTest)
	transport := &sentryCaptureTransport{}
	enabled := initSentryWithTransport(sentryTestEnv(map[string]string{
		sentryDSNPlatformEnv: "http://public@example.invalid/1",
		sentryEnvironmentEnv: "staging",
	}), transport)
	if !enabled || !sentryEnabled() {
		t.Fatal("valid DSN must enable Sentry")
	}
	options := transport.optionsSnapshot()
	if options.Environment != "staging" {
		t.Fatalf("environment = %q, want staging", options.Environment)
	}
	if options.TracesSampleRate != 0 || options.EnableTracing {
		t.Fatalf("tracing must be disabled for errors-only rollout: rate=%v enabled=%v", options.TracesSampleRate, options.EnableTracing)
	}
}

func TestInitSentryDefaultsEnvironmentToProduction(t *testing.T) {
	resetSentryForTest()
	t.Cleanup(resetSentryForTest)
	transport := &sentryCaptureTransport{}
	if !initSentryWithTransport(sentryTestEnv(map[string]string{sentryDSNPlatformEnv: "http://public@example.invalid/1"}), transport) {
		t.Fatal("valid DSN must enable Sentry")
	}
	if got := transport.optionsSnapshot().Environment; got != "production" {
		t.Fatalf("environment = %q, want production", got)
	}
}

func TestSentryMiddlewareCapturesPanicsAnd5xx(t *testing.T) {
	resetSentryForTest()
	t.Cleanup(resetSentryForTest)
	transport := &sentryCaptureTransport{}
	if !initSentryWithTransport(sentryTestEnv(map[string]string{sentryDSNPlatformEnv: "http://public@example.invalid/1"}), transport) {
		t.Fatal("valid DSN must enable Sentry")
	}
	handler := sentryMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panic":
			panic("boom")
		case "/panic-after-write":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial"))
			panic("late boom")
		case "/fail":
			writeError(w, http.StatusInternalServerError, "internal_error", "failed")
		default:
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		}
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fail", nil))
	if rec.Code != http.StatusInternalServerError || transport.eventCount() != 1 {
		t.Fatalf("5xx: code=%d events=%d, want 500 and 1 event", rec.Code, transport.eventCount())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/panic", nil))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"internal_error"`) {
		t.Fatalf("panic: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if transport.eventCount() != 2 {
		t.Fatalf("panic captured %d events total, want 2", transport.eventCount())
	}

	func() {
		defer func() {
			if recovered := recover(); recovered != http.ErrAbortHandler {
				t.Fatalf("committed panic re-panic = %v, want http.ErrAbortHandler", recovered)
			}
		}()
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/panic-after-write", nil))
	}()
	if transport.eventCount() != 3 {
		t.Fatalf("panic after write captured %d events total, want 3", transport.eventCount())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ok", nil))
	if rec.Code != http.StatusOK || transport.eventCount() != 3 {
		t.Fatalf("2xx should not capture: code=%d events=%d", rec.Code, transport.eventCount())
	}
}

func TestSentryTestHandlerFailOpenAndGating(t *testing.T) {
	resetSentryForTest()
	t.Cleanup(resetSentryForTest)
	const adminToken = "0123456789abcdef0123456789abcdef"
	deps := sentryTestDeps{getenv: sentryTestEnv(map[string]string{adminIssueTokenEnv: adminToken})}
	handler := newSentryTestHandler(deps)

	request := func(remoteAddr, token, ingress string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/internal/sentry-test", nil)
		req.RemoteAddr = remoteAddr
		if token != "" {
			req.Header.Set(adminIssueTokenHeader, token)
		}
		if ingress != "" {
			req.Header.Set("X-Veriforge-Public-Ingress", ingress)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := request("127.0.0.1:1234", adminToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("disabled status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload["ok"] != true || payload["sentry_enabled"] != false {
		t.Fatalf("disabled payload = %#v", payload)
	}

	if rec := request("203.0.113.10:1234", adminToken, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback status = %d, want 403", rec.Code)
	}
	if rec := request("127.0.0.1:1234", adminToken, "1"); rec.Code != http.StatusForbidden {
		t.Fatalf("public ingress status = %d, want 403", rec.Code)
	}
	if rec := request("127.0.0.1:1234", "wrong-token", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}

	transport := &sentryCaptureTransport{}
	if !initSentryWithTransport(sentryTestEnv(map[string]string{
		sentryDSNPlatformEnv: "http://public@example.invalid/1",
		adminIssueTokenEnv:   adminToken,
	}), transport) {
		t.Fatal("valid DSN must enable Sentry")
	}
	rec = request("127.0.0.1:1234", adminToken, "")
	payload = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if rec.Code != http.StatusOK || payload["sentry_enabled"] != true || transport.eventCount() != 1 {
		t.Fatalf("enabled: code=%d payload=%#v events=%d", rec.Code, payload, transport.eventCount())
	}
}

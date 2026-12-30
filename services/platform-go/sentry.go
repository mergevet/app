package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/getsentry/sentry-go"
)

const (
	sentryDSNPlatformEnv     = "SENTRY_DSN_PLATFORM"
	sentryEnvironmentEnv     = "SENTRY_ENVIRONMENT"
	sentryDefaultEnvironment = "production"
)

var (
	sentryStateMu sync.Mutex
	sentryActive  bool
	sentryLogOnce sync.Once
)

func sentryEnabled() bool {
	sentryStateMu.Lock()
	defer sentryStateMu.Unlock()
	return sentryActive
}

func setSentryEnabled(enabled bool) {
	sentryStateMu.Lock()
	sentryActive = enabled
	sentryStateMu.Unlock()
}

func logSentryDisabledOnce(message string) {
	sentryLogOnce.Do(func() {
		log.Printf("veriforge platform: %s", message)
	})
}

// initSentry enables Sentry error monitoring when SENTRY_DSN_PLATFORM is set.
// An empty or invalid DSN disables Sentry fail-open: the service logs once and
// keeps running. TracesSampleRate is 0 because this rollout captures errors
// only; transaction tracing would add request span volume and overhead without
// a performance budget or dashboard yet.
func initSentry(getenv func(string) string) bool {
	return initSentryWithTransport(getenv, nil)
}

func initSentryWithTransport(getenv func(string) string, transport sentry.Transport) bool {
	if getenv == nil {
		getenv = mergevetGetenv
	}
	dsn := strings.TrimSpace(getenv(sentryDSNPlatformEnv))
	if dsn == "" {
		setSentryEnabled(false)
		logSentryDisabledOnce("sentry disabled: SENTRY_DSN_PLATFORM is empty")
		return false
	}
	if _, err := sentry.NewDsn(dsn); err != nil {
		setSentryEnabled(false)
		logSentryDisabledOnce("sentry disabled: SENTRY_DSN_PLATFORM is invalid")
		return false
	}
	environment := strings.TrimSpace(getenv(sentryEnvironmentEnv))
	if environment == "" {
		environment = sentryDefaultEnvironment
	}
	options := sentry.ClientOptions{
		Dsn:              dsn,
		Environment:      environment,
		TracesSampleRate: 0, // errors only; see initSentry comment.
		EnableTracing:    false,
		AttachStacktrace: true,
		SendDefaultPII:   false,
	}
	if transport != nil {
		options.Transport = transport
	}
	if err := sentry.Init(options); err != nil {
		setSentryEnabled(false)
		logSentryDisabledOnce("sentry disabled: SENTRY_DSN_PLATFORM is invalid")
		return false
	}
	setSentryEnabled(true)
	return true
}

func flushSentry(timeout time.Duration) {
	if !sentryEnabled() {
		return
	}
	sentry.Flush(timeout)
}

type sentryStatusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *sentryStatusWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.status = status
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *sentryStatusWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *sentryStatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *sentryStatusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func sentryRequestTags(r *http.Request) map[string]string {
	tags := map[string]string{"http.method": r.Method}
	if r.Pattern != "" {
		tags["http.route"] = r.Pattern
	}
	if id := strings.TrimSpace(r.Header.Get("X-Request-Id")); id != "" {
		tags["request_id"] = id
	}
	return tags
}

func captureSentryPanic(r *http.Request, recovered any) {
	if !sentryEnabled() {
		return
	}
	hub := sentry.CurrentHub().Clone()
	hub.Scope().SetTags(sentryRequestTags(r))
	hub.Recover(recovered)
}

func captureSentry5xx(r *http.Request, status int) {
	if !sentryEnabled() {
		return
	}
	path := sanitizeForLog(r.URL.Path)
	hub := sentry.CurrentHub().Clone()
	scope := hub.Scope()
	scope.SetLevel(sentry.LevelError)
	scope.SetTags(sentryRequestTags(r))
	scope.SetTag("http.status_code", strconv.Itoa(status))
	hub.CaptureMessage(fmt.Sprintf("http %d %s %s", status, r.Method, path))
}

// sentryMiddleware captures panics and 5xx responses and still returns the
// normal JSON error response so a Sentry failure can never take down a request.
func sentryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &sentryStatusWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if recovered := recover(); recovered != nil {
				captureSentryPanic(r, recovered)
				log.Printf("veriforge platform: recovered panic on %s %s: %s", r.Method, sanitizeForLog(r.URL.Path), sanitizeForLog(fmt.Sprint(recovered)))
				if !sw.wroteHeader {
					writeError(sw, http.StatusInternalServerError, "internal_error", "internal server error")
					return
				}
				panic(http.ErrAbortHandler)
			}
			if sw.status >= 500 {
				captureSentry5xx(r, sw.status)
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

type sentryTestDeps struct {
	getenv func(string) string
}

// newSentryTestHandler mirrors the internal admin gate (loopback, no public
// ingress, admin token) and captures one test exception when Sentry is enabled.
func newSentryTestHandler(deps sentryTestDeps) http.HandlerFunc {
	getenv := deps.getenv
	if getenv == nil {
		getenv = mergevetGetenv
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !isLoopbackRemoteAddr(r.RemoteAddr) || r.Header.Get("X-Veriforge-Public-Ingress") == "1" {
			writeError(w, http.StatusForbidden, "sentry_test_loopback_only", "sentry test is loopback only")
			return
		}
		configured, err := resolveAdminIssueToken(getenv, "")
		if err != nil || configured == "" {
			writeError(w, http.StatusServiceUnavailable, "sentry_test_not_configured", "admin token is not configured")
			return
		}
		presented := strings.TrimSpace(r.Header.Get(adminIssueTokenHeader))
		if presented == "" || !constantTimeTokenEqual(presented, configured) {
			writeError(w, http.StatusUnauthorized, "sentry_test_unauthorized", "invalid admin token")
			return
		}
		enabled := sentryEnabled()
		if enabled {
			sentry.CaptureException(errors.New("veriforge sentry test error"))
			flushSentry(2 * time.Second)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sentry_enabled": enabled})
	}
}

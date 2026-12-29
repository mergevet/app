package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	errPendingActivationNotFound = errors.New("pending activation not found")
	errPendingActivationPlan     = errors.New("pending activation has unknown plan")
)

const (
	dodoProcessedBillingEventsFile = "dodo-processed-billing-events.json"
	dodoPendingActivationsFile     = "dodo-pending-activations.json"
	dodoActivationAuditFile        = "dodo-activation-audit.jsonl"
	dodoActivationAuditPathEnvVar  = "MERGEVET_DODO_ACTIVATION_AUDIT_LOG"

	maxProcessedBillingEventKeys = 2000
	maxPendingDodoActivations    = 200
	pendingDodoActivationIDLen   = 24
)

type dodoProcessedBillingEventsFileShape struct {
	Version int      `json:"version"`
	Keys    []string `json:"keys"`
}

type dodoPendingActivationsFileShape struct {
	Version int                     `json:"version"`
	Pending []dodoPendingActivation `json:"pending"`
}

type dodoPendingActivation struct {
	ID             string    `json:"id"`
	DedupeKey      string    `json:"dedupe_key"`
	EventID        string    `json:"event_id,omitempty"`
	EventType      string    `json:"event_type"`
	PaymentID      string    `json:"payment_id,omitempty"`
	SubscriptionID string    `json:"subscription_id,omitempty"`
	CustomerID     string    `json:"customer_id,omitempty"`
	CustomerEmail  string    `json:"customer_email,omitempty"`
	Plan           string    `json:"plan"`
	IssuedAt       time.Time `json:"issued_at"`
	RecordedAt     time.Time `json:"recorded_at"`
}

type dodoActivationAuditEntry struct {
	Timestamp      string `json:"ts"`
	EventID        string `json:"event_id,omitempty"`
	EventType      string `json:"event_type,omitempty"`
	PaymentID      string `json:"payment_id,omitempty"`
	SubscriptionID string `json:"subscription_id,omitempty"`
	AccountID      string `json:"account_id,omitempty"`
	Plan           string `json:"plan,omitempty"`
	PreviousPlan   string `json:"previous_plan,omitempty"`
	Result         string `json:"result"`
	PendingID      string `json:"pending_id,omitempty"`
	Actor          string `json:"actor,omitempty"`
}

var dodoActivationAuditMu sync.Mutex

// dedupeKey identifies one billable business event so replaying the same event
// (with the same or a rotated webhook-id) never double-applies. Subscription
// renewals share a subscription id, so the renewal period is part of the key.
func (ev normalizedDodoWebhookEvent) dedupeKey() string {
	switch ev.EventType {
	case "payment.succeeded", "payment.failed":
		if ev.PaymentID != "" {
			return "payment:" + ev.PaymentID
		}
	case "subscription.active", "subscription.renewed":
		if ev.SubscriptionID != "" {
			if ev.NextBillingDate != nil {
				return "subscription:" + ev.SubscriptionID + ":" + ev.EventType + ":" + ev.NextBillingDate.UTC().Format(time.RFC3339)
			}
			if ev.WebhookID != "" {
				return "subscription:" + ev.SubscriptionID + ":" + ev.EventType + ":webhook:" + ev.WebhookID
			}
			return "subscription:" + ev.SubscriptionID + ":" + ev.EventType + ":" + ev.IssuedAt.UTC().Format(time.RFC3339)
		}
	case "subscription.cancelled", "subscription.expired", "subscription.on_hold", "subscription.failed":
		if ev.SubscriptionID != "" {
			return "subscription:" + ev.SubscriptionID + ":" + ev.EventType
		}
	}
	if ev.WebhookID != "" {
		return "webhook:" + ev.WebhookID
	}
	return ""
}

func dodoPendingActivationID(dedupeKey string) string {
	sum := sha256.Sum256([]byte(dedupeKey))
	return "pa_" + hex.EncodeToString(sum[:])[:pendingDodoActivationIDLen]
}

func (s *userAccountStore) loadDodoActivationState() error {
	if s.dir == "" {
		return nil
	}
	processedPath := filepath.Join(s.dir, dodoProcessedBillingEventsFile)
	if data, err := os.ReadFile(processedPath); err == nil {
		var disk dodoProcessedBillingEventsFileShape
		if err := json.Unmarshal(stripUTF8BOM(data), &disk); err != nil {
			return fmt.Errorf("parse %s: %w", dodoProcessedBillingEventsFile, err)
		}
		seen := make(map[string]struct{}, len(disk.Keys))
		for _, key := range disk.Keys {
			key = strings.TrimSpace(key)
			if key == "" {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			s.processedBillingKeys = append(s.processedBillingKeys, key)
		}
		if len(s.processedBillingKeys) > maxProcessedBillingEventKeys {
			s.processedBillingKeys = s.processedBillingKeys[len(s.processedBillingKeys)-maxProcessedBillingEventKeys:]
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", dodoProcessedBillingEventsFile, err)
	}

	pendingPath := filepath.Join(s.dir, dodoPendingActivationsFile)
	if data, err := os.ReadFile(pendingPath); err == nil {
		var disk dodoPendingActivationsFileShape
		if err := json.Unmarshal(stripUTF8BOM(data), &disk); err != nil {
			return fmt.Errorf("parse %s: %w", dodoPendingActivationsFile, err)
		}
		for _, p := range disk.Pending {
			if p.ID == "" || p.DedupeKey == "" || p.Plan == "" {
				continue
			}
			s.pendingDodoActivations = append(s.pendingDodoActivations, p)
		}
		if len(s.pendingDodoActivations) > maxPendingDodoActivations {
			s.pendingDodoActivations = s.pendingDodoActivations[len(s.pendingDodoActivations)-maxPendingDodoActivations:]
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", dodoPendingActivationsFile, err)
	}
	return nil
}

func (s *userAccountStore) persistProcessedBillingEventsLocked() error {
	if s.dir == "" {
		return nil
	}
	payload, err := json.MarshalIndent(dodoProcessedBillingEventsFileShape{
		Version: 1,
		Keys:    s.processedBillingKeys,
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic0600(filepath.Join(s.dir, dodoProcessedBillingEventsFile), payload)
}

func (s *userAccountStore) persistPendingDodoActivationsLocked() error {
	if s.dir == "" {
		return nil
	}
	payload, err := json.MarshalIndent(dodoPendingActivationsFileShape{
		Version: 1,
		Pending: s.pendingDodoActivations,
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic0600(filepath.Join(s.dir, dodoPendingActivationsFile), payload)
}

func (s *userAccountStore) isBillingEventProcessedLocked(key string) bool {
	return key != "" && containsString(s.processedBillingKeys, key)
}

func (s *userAccountStore) markBillingEventProcessedLocked(key string) {
	if key == "" || containsString(s.processedBillingKeys, key) {
		return
	}
	s.processedBillingKeys = append(s.processedBillingKeys, key)
	if len(s.processedBillingKeys) > maxProcessedBillingEventKeys {
		s.processedBillingKeys = s.processedBillingKeys[len(s.processedBillingKeys)-maxProcessedBillingEventKeys:]
	}
}

func (s *userAccountStore) recordPendingDodoActivationLocked(ev normalizedDodoWebhookEvent, plan string, now time.Time) (*dodoPendingActivation, bool) {
	key := ev.dedupeKey()
	for i := range s.pendingDodoActivations {
		existing := &s.pendingDodoActivations[i]
		if existing.DedupeKey == key || (ev.SubscriptionID != "" && existing.SubscriptionID == ev.SubscriptionID && existing.Plan == plan) {
			return existing, false
		}
	}
	pending := dodoPendingActivation{
		ID:             dodoPendingActivationID(key),
		DedupeKey:      key,
		EventID:        ev.WebhookID,
		EventType:      ev.EventType,
		PaymentID:      ev.PaymentID,
		SubscriptionID: ev.SubscriptionID,
		CustomerID:     ev.CustomerID,
		CustomerEmail:  strings.ToLower(strings.TrimSpace(ev.CustomerEmail)),
		Plan:           plan,
		IssuedAt:       ev.IssuedAt.UTC(),
		RecordedAt:     now.UTC(),
	}
	s.pendingDodoActivations = append(s.pendingDodoActivations, pending)
	if len(s.pendingDodoActivations) > maxPendingDodoActivations {
		s.pendingDodoActivations = s.pendingDodoActivations[len(s.pendingDodoActivations)-maxPendingDodoActivations:]
	}
	return &pending, true
}

func dodoActivationAuditPath(dir string) string {
	if override := strings.TrimSpace(os.Getenv(dodoActivationAuditPathEnvVar)); override != "" {
		return override
	}
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, dodoActivationAuditFile)
}

func (s *userAccountStore) appendDodoActivationAudit(entry dodoActivationAuditEntry) error {
	path := dodoActivationAuditPath(s.dir)
	if path == "" {
		return nil
	}
	if entry.Timestamp == "" {
		entry.Timestamp = s.now().UTC().Format(time.RFC3339Nano)
	}
	return appendDodoActivationAuditEntry(path, entry)
}

func appendDodoActivationAuditEntry(path string, entry dodoActivationAuditEntry) error {
	dodoActivationAuditMu.Lock()
	defer dodoActivationAuditMu.Unlock()
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("dodo activation audit log is not a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				return fmt.Errorf("tighten dodo activation audit log permissions: %w", err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	if size > 0 {
		recovered, err := truncateIncompleteAuditTail(file, size)
		if err != nil {
			return err
		}
		size = recovered
	}
	if _, err := file.Seek(size, 0); err != nil {
		return err
	}
	if _, err := file.Write(append(payload, '\n')); err != nil {
		_ = file.Truncate(size)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Truncate(size)
		return err
	}
	return nil
}

func isDodoActivationIntent(eventType string) bool {
	switch eventType {
	case "payment.succeeded", "subscription.active", "subscription.renewed":
		return true
	default:
		return false
	}
}

func planRank(plan string) int {
	switch plan {
	case "team":
		return 2
	case "pro":
		return 1
	default:
		return 0
	}
}

func (ev normalizedDodoWebhookEvent) auditEntry(result, accountID, plan, previousPlan string) dodoActivationAuditEntry {
	return dodoActivationAuditEntry{
		EventID:        ev.WebhookID,
		EventType:      ev.EventType,
		PaymentID:      ev.PaymentID,
		SubscriptionID: ev.SubscriptionID,
		AccountID:      accountID,
		Plan:           plan,
		PreviousPlan:   previousPlan,
		Result:         result,
	}
}

func (s *userAccountStore) applyPendingDodoActivation(pendingID, userID, actor string) (UserProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pendingID = strings.TrimSpace(pendingID)
	userID = strings.TrimSpace(userID)
	acct, ok := s.accountsByID[userID]
	if !ok {
		return UserProfile{}, errUserNotFound
	}
	idx := -1
	for i := range s.pendingDodoActivations {
		if s.pendingDodoActivations[i].ID == pendingID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return UserProfile{}, errPendingActivationNotFound
	}
	pending := s.pendingDodoActivations[idx]
	if pending.Plan != "pro" && pending.Plan != "team" {
		return UserProfile{}, errPendingActivationPlan
	}
	comp, err := s.ensureCompleteLocked(acct.ID)
	if err != nil {
		return UserProfile{}, err
	}

	prevAcct := *acct
	prevComp := cloneUserCompleteRecord(comp)
	prevPending := append([]dodoPendingActivation(nil), s.pendingDodoActivations...)

	prevPlan := acct.Plan
	acct.Plan = pending.Plan
	if pending.CustomerID != "" && comp.DodoCustomerID == "" {
		comp.DodoCustomerID = pending.CustomerID
	}
	if pending.SubscriptionID != "" && comp.DodoSubscriptionID == "" {
		comp.DodoSubscriptionID = pending.SubscriptionID
	}
	comp.SubscriptionStatus = "active"
	comp.ProcessedWebhookIDs = appendBoundedWebhookID(comp.ProcessedWebhookIDs, pending.EventID)
	s.pendingDodoActivations = append(s.pendingDodoActivations[:idx], s.pendingDodoActivations[idx+1:]...)

	if err := s.persistCompleteLocked(acct.ID, comp); err != nil {
		*acct = prevAcct
		s.complete[acct.ID] = prevComp
		s.pendingDodoActivations = prevPending
		return UserProfile{}, err
	}
	if err := s.persistAccountsLocked(); err != nil {
		*acct = prevAcct
		s.complete[acct.ID] = prevComp
		s.pendingDodoActivations = prevPending
		if rbErr := s.persistCompleteLocked(acct.ID, prevComp); rbErr != nil {
			log.Printf("veriforge platform: failed to roll back complete.json after pending activation failure for %s: %v", acct.ID, rbErr)
		}
		return UserProfile{}, err
	}
	if err := s.persistPendingDodoActivationsLocked(); err != nil {
		*acct = prevAcct
		s.complete[acct.ID] = prevComp
		s.pendingDodoActivations = prevPending
		if rbErr := s.persistAccountsLocked(); rbErr != nil {
			log.Printf("veriforge platform: failed to roll back accounts.json after pending activation failure for %s: %v", acct.ID, rbErr)
		}
		if rbErr := s.persistCompleteLocked(acct.ID, prevComp); rbErr != nil {
			log.Printf("veriforge platform: failed to roll back complete.json after pending activation failure for %s: %v", acct.ID, rbErr)
		}
		return UserProfile{}, err
	}
	if err := s.appendDodoActivationAudit(dodoActivationAuditEntry{
		EventID:        pending.EventID,
		EventType:      pending.EventType,
		PaymentID:      pending.PaymentID,
		SubscriptionID: pending.SubscriptionID,
		AccountID:      acct.ID,
		Plan:           pending.Plan,
		PreviousPlan:   prevPlan,
		Result:         "pending_activation_applied",
		PendingID:      pending.ID,
		Actor:          strings.TrimSpace(actor),
	}); err != nil {
		return UserProfile{}, err
	}
	return acct.UserProfile, nil
}

func (s *userAccountStore) listPendingDodoActivations() []dodoPendingActivation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]dodoPendingActivation(nil), s.pendingDodoActivations...)
	return out
}

type adminDodoPendingDeps struct {
	users  *userAccountService
	getenv func(string) string
	now    func() time.Time
}

type adminDodoPendingApplyRequest struct {
	PendingID string `json:"pending_id"`
	UserID    string `json:"user_id"`
	AppliedBy string `json:"applied_by,omitempty"`
}

func newAdminDodoPendingHandler(deps adminDodoPendingDeps, apply bool) http.HandlerFunc {
	if deps.getenv == nil {
		deps.getenv = mergevetGetenv
	}
	if deps.now == nil {
		deps.now = func() time.Time { return time.Now().UTC() }
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !isLoopbackRemoteAddr(r.RemoteAddr) || r.Header.Get("X-Veriforge-Public-Ingress") == "1" {
			writeError(w, http.StatusForbidden, "admin_dodo_loopback_only", "pending activation administration is loopback only")
			return
		}
		if deps.users == nil || deps.users.store == nil || deps.users.initErr != nil {
			writeError(w, http.StatusServiceUnavailable, "account_storage_unavailable", "account storage is unavailable")
			return
		}
		configured, err := resolveAdminIssueToken(deps.getenv, "")
		if err != nil {
			log.Printf("veriforge platform: admin Dodo pending unavailable: %v", err)
			writeError(w, http.StatusServiceUnavailable, "admin_not_configured", "admin token is not configured")
			return
		}
		presented := strings.TrimSpace(r.Header.Get(adminIssueTokenHeader))
		if presented == "" || !constantTimeTokenEqual(presented, configured) {
			log.Printf("veriforge platform: admin Dodo pending rejected: invalid admin token from %s", sanitizeForLog(r.RemoteAddr))
			writeError(w, http.StatusUnauthorized, "admin_unauthorized", "invalid admin token")
			return
		}
		if !apply {
			writeJSON(w, http.StatusOK, map[string]any{"pending": deps.users.store.listPendingDodoActivations()})
			return
		}
		var req adminDodoPendingApplyRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}
		if strings.TrimSpace(req.PendingID) == "" || strings.TrimSpace(req.UserID) == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "pending_id and user_id are required")
			return
		}
		profile, err := deps.users.store.applyPendingDodoActivation(req.PendingID, req.UserID, req.AppliedBy)
		if err != nil {
			switch {
			case errors.Is(err, errUserNotFound):
				writeError(w, http.StatusNotFound, "account_not_found", "account not found")
			case errors.Is(err, errPendingActivationNotFound):
				writeError(w, http.StatusNotFound, "pending_not_found", "pending activation not found")
			default:
				writeError(w, http.StatusBadRequest, "pending_apply_failed", err.Error())
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": profile})
	}
}

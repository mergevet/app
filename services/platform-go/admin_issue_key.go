package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Admin API-key issuance is the operator-only path for minting a personal
// vf_live_ key for an existing account without a dashboard session. It is
// deliberately not a public route:
//
//   - the dashboard nginx returns 404 for /v1/internal/admin/ on both its
//     public and operator listeners, so the path never reaches the platform
//     from the internet;
//   - the handler itself only accepts loopback callers (the platform port
//     is not host-published; operators reach it with docker exec) and
//     rejects requests marked as public ingress;
//   - a dedicated admin token must be configured out-of-band
//     (VERIFORGE_ADMIN_ISSUE_TOKEN_FILE, a mode-600 file, or
//     VERIFORGE_ADMIN_ISSUE_TOKEN; MERGEVET_* aliases work too). When no
//     usable token is configured the endpoint fails closed with 503.
//
// Issuance reuses the existing personal API-key machinery (createAPIKey):
// the same vf_live_ format, SHA-256-only storage, scopes, plan limits, and
// review authentication. Every successful issuance appends one audit entry
// (who/when/account/scope/key id, never the secret); if the audit append
// fails the freshly created key is deleted again, so no unaudited key can
// survive. Authentication is a header token, not a cookie, so CSRF does
// not apply; responses are no-store.

const (
	adminIssueTokenEnv     = "VERIFORGE_ADMIN_ISSUE_TOKEN"
	adminIssueTokenFileEnv = "VERIFORGE_ADMIN_ISSUE_TOKEN_FILE"
	adminAuditLogEnv       = "VERIFORGE_ADMIN_AUDIT_LOG"
	adminIssueTokenHeader  = "X-Admin-Issue-Token"
	adminIssueMinTokenLen  = 32
	maxAdminIssuedByRunes  = 80
)

var (
	errAdminAccountNotFound  = errors.New("account not found")
	errAdminAccountAmbiguous = errors.New("account selector matches multiple accounts")
	errAdminKeyNameExists    = errors.New("api key name already exists for this account")
)

type adminIssueKeyDeps struct {
	users  *userAccountService
	getenv func(string) string
	now    func() time.Time
}

type adminIssueKeyRequest struct {
	UserID      string   `json:"user_id,omitempty"`
	GitHubLogin string   `json:"github_login,omitempty"`
	Email       string   `json:"email,omitempty"`
	Name        string   `json:"name"`
	Scopes      []string `json:"scopes,omitempty"`
	IssuedBy    string   `json:"issued_by,omitempty"`
}

type adminAuditEntry struct {
	Timestamp   string   `json:"ts"`
	Actor       string   `json:"actor"`
	IssuedBy    string   `json:"issued_by"`
	AccountID   string   `json:"account_id"`
	AccountMail string   `json:"account_email,omitempty"`
	GitHubLogin string   `json:"github_login,omitempty"`
	KeyID       string   `json:"key_id"`
	KeyName     string   `json:"key_name"`
	KeyPrefix   string   `json:"key_prefix"`
	Scopes      []string `json:"scopes"`
	RemoteAddr  string   `json:"remote_addr"`
}

func newAdminIssueKeyHandler(deps adminIssueKeyDeps) http.HandlerFunc {
	if deps.getenv == nil {
		deps.getenv = mergevetGetenv
	}
	if deps.now == nil {
		deps.now = func() time.Time { return time.Now().UTC() }
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !isLoopbackRemoteAddr(r.RemoteAddr) || r.Header.Get("X-Veriforge-Public-Ingress") == "1" {
			writeError(w, http.StatusForbidden, "admin_issue_loopback_only", "admin key issuance is loopback only")
			return
		}
		if deps.users == nil || deps.users.store == nil || deps.users.initErr != nil {
			writeError(w, http.StatusServiceUnavailable, "account_storage_unavailable", "account storage is unavailable")
			return
		}
		configured, err := resolveAdminIssueToken(deps.getenv, "")
		if err != nil {
			// Fail closed: no token configured (or an unusable token file)
			// disables issuance entirely. The reason category is logged
			// without any token material.
			log.Printf("veriforge platform: admin key issuance unavailable: %v", err)
			writeError(w, http.StatusServiceUnavailable, "admin_issue_not_configured", "admin key issuance is not configured")
			return
		}
		presented := strings.TrimSpace(r.Header.Get(adminIssueTokenHeader))
		if presented == "" || !constantTimeTokenEqual(presented, configured) {
			log.Printf("veriforge platform: admin key issuance rejected: invalid admin token from %s", sanitizeForLog(r.RemoteAddr))
			writeError(w, http.StatusUnauthorized, "admin_issue_unauthorized", "invalid admin token")
			return
		}
		auditPath := adminAuditLogPath(deps.getenv, deps.users.store.dir)
		if auditPath == "" {
			writeError(w, http.StatusServiceUnavailable, "admin_issue_not_configured", "admin audit log is not configured")
			return
		}

		var req adminIssueKeyRequest
		if !decodeUserJSONBody(w, r, &req) {
			return
		}
		selectors := 0
		for _, value := range []string{req.UserID, req.GitHubLogin, req.Email} {
			if strings.TrimSpace(value) != "" {
				selectors++
			}
		}
		if selectors != 1 {
			writeUserError(w, http.StatusBadRequest, "exactly one of user_id, github_login, or email is required")
			return
		}
		name, scopes, err := validateCreateAPIKeyInputAllowInternal(createAPIKeyRequest{Name: req.Name, Scopes: req.Scopes}, true)
		if err != nil {
			writeUserError(w, http.StatusBadRequest, err.Error())
			return
		}
		issuedBy := strings.TrimSpace(req.IssuedBy)
		if issuedBy == "" {
			issuedBy = "droplet-operator"
		}
		if utf8.RuneCountInString(issuedBy) > maxAdminIssuedByRunes || containsControlChars(issuedBy) {
			writeUserError(w, http.StatusBadRequest, "issued_by must be between 1 and 80 characters")
			return
		}

		account, err := deps.users.store.findAccountForAdminIssue(req.UserID, req.GitHubLogin, req.Email)
		if err != nil {
			switch {
			case errors.Is(err, errAdminAccountNotFound):
				writeUserError(w, http.StatusNotFound, err.Error())
			case errors.Is(err, errAdminAccountAmbiguous):
				writeUserError(w, http.StatusConflict, err.Error())
			default:
				writeUserError(w, http.StatusInternalServerError, "failed to resolve account")
			}
			return
		}

		summary, rawSecret, err := deps.users.store.createAPIKeyUniqueName(account.ID, name, scopes)
		if err != nil {
			switch {
			case errors.Is(err, errAdminKeyNameExists), errors.Is(err, errAPIKeyLimit):
				writeUserError(w, http.StatusConflict, err.Error())
			case errors.Is(err, errUserNotFound):
				writeUserError(w, http.StatusNotFound, errAdminAccountNotFound.Error())
			default:
				writeUserError(w, http.StatusInternalServerError, "failed to create api key")
			}
			return
		}

		entry := adminAuditEntry{
			Timestamp:   deps.now().UTC().Format(time.RFC3339),
			Actor:       "admin_issue_token",
			IssuedBy:    issuedBy,
			AccountID:   account.ID,
			AccountMail: account.Email,
			GitHubLogin: account.GitHubLogin,
			KeyID:       summary.ID,
			KeyName:     summary.Name,
			KeyPrefix:   summary.Prefix,
			Scopes:      summary.Scopes,
			RemoteAddr:  r.RemoteAddr,
		}
		if err := appendAdminAuditEntry(auditPath, entry); err != nil {
			log.Printf("veriforge platform: admin audit append failed for key %s: %v", summary.ID, err)
			var deleteErr error
			for attempt := 0; attempt < 3; attempt++ {
				if deleteErr = deps.users.store.deleteAPIKey(account.ID, summary.ID); deleteErr == nil {
					break
				}
			}
			if deleteErr != nil {
				// The secret was never returned, so the surviving key is
				// unusable; it still holds its name until removed by hand.
				log.Printf("veriforge platform: admin key rollback failed for key %s (manual removal required): %v", summary.ID, deleteErr)
			}
			writeUserError(w, http.StatusInternalServerError, "failed to record admin audit entry")
			return
		}

		writeJSON(w, http.StatusCreated, map[string]any{
			"key":    summary,
			"secret": rawSecret,
			"account": map[string]any{
				"id":           account.ID,
				"email":        account.Email,
				"github_login": account.GitHubLogin,
			},
		})
	}
}

// resolveAdminIssueToken loads the configured admin token. A token file
// (explicit override first, then the env-configured path) wins over the
// plain env value. Token files must be regular, non-symlink, and not
// group/world accessible. The returned token must never be logged.
func resolveAdminIssueToken(getenv func(string) string, tokenFileOverride string) (string, error) {
	tokenFile := strings.TrimSpace(tokenFileOverride)
	if tokenFile == "" && getenv != nil {
		tokenFile = strings.TrimSpace(getenv(adminIssueTokenFileEnv))
	}
	if tokenFile != "" {
		info, err := os.Lstat(tokenFile)
		if err != nil {
			return "", fmt.Errorf("admin token file is unreadable")
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("admin token file is not a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("admin token file permissions are too open")
		}
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("admin token file is unreadable")
		}
		token := strings.TrimSpace(string(raw))
		if len(token) < adminIssueMinTokenLen {
			return "", fmt.Errorf("admin token is too short")
		}
		return token, nil
	}
	if getenv != nil {
		if token := strings.TrimSpace(getenv(adminIssueTokenEnv)); token != "" {
			if len(token) < adminIssueMinTokenLen {
				return "", fmt.Errorf("admin token is too short")
			}
			return token, nil
		}
	}
	return "", fmt.Errorf("admin token is not configured")
}

func constantTimeTokenEqual(presented, configured string) bool {
	presentedHash := sha256.Sum256([]byte(presented))
	configuredHash := sha256.Sum256([]byte(configured))
	return subtle.ConstantTimeCompare(presentedHash[:], configuredHash[:]) == 1
}

func isLoopbackRemoteAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func adminAuditLogPath(getenv func(string) string, usersDir string) string {
	if getenv != nil {
		if path := strings.TrimSpace(getenv(adminAuditLogEnv)); path != "" {
			return path
		}
	}
	if strings.TrimSpace(usersDir) == "" {
		return ""
	}
	return filepath.Join(usersDir, "admin-audit.jsonl")
}

var adminAuditMu sync.Mutex

// appendAdminAuditEntry appends one JSON line to the audit log, creating it
// mode 0600. Existing files that are symlinks or non-regular are refused,
// and loose permissions are tightened before writing. Appends are
// serialized, an incomplete trailing record left by an earlier failed
// write is truncated before appending, and a failed write is rolled back
// to the original size so the log never carries a partial line.
func appendAdminAuditEntry(path string, entry adminAuditEntry) error {
	adminAuditMu.Lock()
	defer adminAuditMu.Unlock()
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("admin audit log is not a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				return fmt.Errorf("tighten admin audit log permissions: %w", err)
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

// truncateIncompleteAuditTail removes a trailing partial record (no final
// newline) left by an interrupted append and returns the recovered size.
// Complete earlier entries are never touched; a tail with no newline in
// the bounded scan window fails closed instead of guessing.
func truncateIncompleteAuditTail(file *os.File, size int64) (int64, error) {
	const scanWindow = 64 << 10
	window := size
	if window > scanWindow {
		window = scanWindow
	}
	buf := make([]byte, window)
	if _, err := file.ReadAt(buf, size-window); err != nil {
		return 0, err
	}
	if buf[window-1] == '\n' {
		return size, nil
	}
	for i := window - 1; i >= 0; i-- {
		if buf[i] == '\n' {
			recovered := size - window + i + 1
			if err := file.Truncate(recovered); err != nil {
				return 0, err
			}
			return recovered, nil
		}
	}
	if size > scanWindow {
		return 0, fmt.Errorf("admin audit log tail is incomplete beyond recovery window")
	}
	if err := file.Truncate(0); err != nil {
		return 0, err
	}
	return 0, nil
}

// findAccountForAdminIssue resolves exactly one account by user id, GitHub
// login, or email (login/email case-insensitive). Ambiguity is an error so
// an operator can never mint a key for the wrong account by accident.
func (s *userAccountStore) findAccountForAdminIssue(userID, githubLogin, email string) (UserProfile, error) {
	userID = strings.TrimSpace(userID)
	githubLogin = strings.TrimSpace(githubLogin)
	email = strings.ToLower(strings.TrimSpace(email))

	s.mu.RLock()
	defer s.mu.RUnlock()

	var matches []UserProfile
	for _, acct := range s.accountsByID {
		switch {
		case userID != "":
			if acct.ID == userID {
				matches = append(matches, acct.UserProfile)
			}
		case githubLogin != "":
			if acct.GitHubLogin != "" && strings.EqualFold(acct.GitHubLogin, githubLogin) {
				matches = append(matches, acct.UserProfile)
			}
		case email != "":
			if strings.EqualFold(strings.TrimSpace(acct.Email), email) {
				matches = append(matches, acct.UserProfile)
			}
		}
	}
	switch len(matches) {
	case 0:
		return UserProfile{}, errAdminAccountNotFound
	case 1:
		return matches[0], nil
	default:
		return UserProfile{}, errAdminAccountAmbiguous
	}
}

// createAPIKeyUniqueName is createAPIKey plus an atomic per-account name
// uniqueness check, so a repeated operator command cannot silently mint a
// second key with the same name. Rotation is delete-then-issue.
func (s *userAccountStore) createAPIKeyUniqueName(userID, name string, scopes []string) (ApiKeySummary, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.ensureCompleteLocked(userID)
	if err != nil {
		return ApiKeySummary{}, "", err
	}
	for _, existing := range rec.APIKeys {
		if strings.EqualFold(strings.TrimSpace(existing.Name), strings.TrimSpace(name)) {
			return ApiKeySummary{}, "", errAdminKeyNameExists
		}
	}
	return s.createAPIKeyLocked(userID, name, scopes)
}

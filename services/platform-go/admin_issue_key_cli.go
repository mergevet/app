package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// runAdminIssueKeyCLI implements the operator client for admin API-key
// issuance:
//
//	veriforge-platform admin-issue-key --github-login <login> \
//	    --name droplet-gate --scopes review > /root/.config/mergevet/api-key
//
// It is meant to run inside the platform container (docker exec), where the
// admin token is already in the environment and the platform listens on
// loopback. The token is read from --token-file or the environment, never
// from argv, and never printed. The issued secret is the only stdout
// output, so the caller can redirect it straight into a mode-600 file;
// key metadata goes to stderr. Non-loopback API URLs are refused so the
// admin token can never be sent to a remote host by mistake.
func runAdminIssueKeyCLI(args []string) int {
	return runAdminIssueKeyCLIWith(args, os.Stdout, os.Stderr, mergevetGetenv, nil)
}

func runAdminIssueKeyCLIWith(args []string, stdout, stderr io.Writer, getenv func(string) string, httpClient *http.Client) int {
	flags := flag.NewFlagSet("admin-issue-key", flag.ContinueOnError)
	flags.SetOutput(stderr)
	userID := flags.String("user-id", "", "account user id (exactly one selector required)")
	githubLogin := flags.String("github-login", "", "account GitHub login (exactly one selector required)")
	email := flags.String("email", "", "account email (exactly one selector required)")
	name := flags.String("name", "", "API key name (required)")
	scopesFlag := flags.String("scopes", "review", "comma-separated scopes: review, security, read")
	issuedBy := flags.String("issued-by", "droplet-operator", "operator label recorded in the audit log")
	apiURL := flags.String("api-url", "http://127.0.0.1:8080", "loopback platform base URL")
	tokenFile := flags.String("token-file", "", "mode-600 admin token file (default: environment)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "admin-issue-key: unexpected positional arguments")
		return 2
	}
	selectors := 0
	for _, value := range []string{*userID, *githubLogin, *email} {
		if strings.TrimSpace(value) != "" {
			selectors++
		}
	}
	if selectors != 1 {
		fmt.Fprintln(stderr, "admin-issue-key: exactly one of --user-id, --github-login, or --email is required")
		return 2
	}
	if strings.TrimSpace(*name) == "" {
		fmt.Fprintln(stderr, "admin-issue-key: --name is required")
		return 2
	}
	var scopes []string
	for _, part := range strings.Split(*scopesFlag, ",") {
		if scope := strings.ToLower(strings.TrimSpace(part)); scope != "" {
			scopes = append(scopes, scope)
		}
	}
	if len(scopes) == 0 {
		fmt.Fprintln(stderr, "admin-issue-key: --scopes must name at least one scope")
		return 2
	}
	endpoint, err := adminIssueEndpoint(*apiURL)
	if err != nil {
		fmt.Fprintf(stderr, "admin-issue-key: %v\n", err)
		return 2
	}
	token, err := resolveAdminIssueToken(getenv, *tokenFile)
	if err != nil {
		fmt.Fprintf(stderr, "admin-issue-key: %v\n", err)
		return 2
	}

	payload, err := json.Marshal(adminIssueKeyRequest{
		UserID:      strings.TrimSpace(*userID),
		GitHubLogin: strings.TrimSpace(*githubLogin),
		Email:       strings.TrimSpace(*email),
		Name:        strings.TrimSpace(*name),
		Scopes:      scopes,
		IssuedBy:    strings.TrimSpace(*issuedBy),
	})
	if err != nil {
		fmt.Fprintf(stderr, "admin-issue-key: encode request: %v\n", err)
		return 1
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		fmt.Fprintf(stderr, "admin-issue-key: build request: %v\n", err)
		return 1
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(adminIssueTokenHeader, token)

	client := httpClient
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "admin-issue-key: request failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		fmt.Fprintf(stderr, "admin-issue-key: read response: %v\n", err)
		return 1
	}
	if resp.StatusCode != http.StatusCreated {
		fmt.Fprintf(stderr, "admin-issue-key: issuance rejected (%d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	var issued struct {
		Key     ApiKeySummary `json:"key"`
		Secret  string        `json:"secret"`
		Account struct {
			ID          string `json:"id"`
			Email       string `json:"email"`
			GitHubLogin string `json:"github_login"`
		} `json:"account"`
	}
	if err := json.Unmarshal(body, &issued); err != nil || issued.Secret == "" {
		fmt.Fprintln(stderr, "admin-issue-key: malformed issuance response")
		return 1
	}
	fmt.Fprintf(stderr, "admin-issue-key: issued key %s (%s) name=%q scopes=%s account=%s email=%s github_login=%s\n",
		issued.Key.ID, issued.Key.Prefix, issued.Key.Name, strings.Join(issued.Key.Scopes, ","),
		issued.Account.ID, issued.Account.Email, issued.Account.GitHubLogin)
	if _, err := fmt.Fprintln(stdout, issued.Secret); err != nil {
		fmt.Fprintf(stderr, "admin-issue-key: writing the issued secret failed: %v (key %s exists; revoke it before reissuing)\n", err, issued.Key.ID)
		return 1
	}
	return 0
}

// adminIssueEndpoint validates that the base URL is plain HTTP on a
// loopback host with no credentials, query, or fragment, and returns the
// issuance endpoint URL.
func adminIssueEndpoint(rawBase string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawBase))
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" {
		return "", fmt.Errorf("--api-url must be an http loopback URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("--api-url must not carry credentials, query, or fragment")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("--api-url must be a base URL without a path")
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("--api-url host must be loopback")
	}
	parsed.Path = "/v1/internal/admin/api-keys"
	return parsed.String(), nil
}

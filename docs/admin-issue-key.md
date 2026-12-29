# Admin API-key issuance (operator only)

Minting a personal API key normally happens in the dashboard
(`POST /v1/me/api-keys` with a signed-in session). For operator automation
on the droplet there is a second, internal-only path that reuses the exact
same key machinery: same `vf_live_` format, SHA-256-only storage, scopes
(`review`, `security`, `read`), plan limits, and review authentication.

## How it is fenced

- `POST /v1/internal/admin/api-keys` exists only on the platform service.
  The platform port is not host-published, and the dashboard nginx returns
  `404` for `/v1/internal/admin/` on both its public and operator
  listeners, so the path is unreachable from the internet.
- The handler additionally requires a loopback caller and rejects requests
  marked as public ingress.
- A dedicated admin token must be configured out-of-band:
  `VERIFORGE_ADMIN_ISSUE_TOKEN` (long random value in the droplet env;
  this is the shipped compose path), or
  `VERIFORGE_ADMIN_ISSUE_TOKEN_FILE` pointing at a mode-600 file. The
  shipped compose file mounts no token file, so the file variant needs a
  custom bind mount into the platform container, and the file must be
  readable by the platform user (UID 10001) while keeping mode `600`
  (for example `chown 10001:10001` on the host file).
  `MERGEVET_*` aliases work too. With no usable token configured the
  endpoint fails closed with `503`. Tokens shorter than 32 characters are
  refused, token files with group/world permissions are refused, and the
  presented token (`X-Admin-Issue-Token` header) is compared in constant
  time.
- The account selector (`user_id`, `github_login`, or `email`, exactly
  one) must resolve to exactly one account; ambiguity is a `409`, never a
  guess. A key name that already exists for the account is also a `409`
  (rotation is delete-then-issue).
- Every successful issuance appends one JSON line to the audit log
  (`VERIFORGE_ADMIN_AUDIT_LOG`, default `<users dir>/admin-audit.jsonl`,
  mode `0600`): timestamp, actor, operator label, account id/email/GitHub
  login, key id/name/prefix, scopes, and caller address. The secret is
  never written to the audit log. If the audit append fails, the new key
  is deleted again (with retries); in the worst case where the rollback
  also fails, the secret was never returned so the key is unusable, and
  the platform log names the key id for manual removal.

## Issuing a key on the droplet

The platform binary carries the operator client. Run it inside the
platform container, where the admin token is already in the environment
and the platform listens on loopback. The secret is the only stdout
output, so redirect it straight into a mode-600 file; metadata goes to
stderr:

```bash
install -d -m 700 /root/.config/mergevet
umask 077
# Write to a temp file first so a failed issuance (for example a duplicate
# key name) never truncates an existing working key file.
docker exec veriforge-staging-platform-1 /veriforge-platform admin-issue-key \
  --github-login <owner-login> --name droplet-gate --scopes review \
  > /root/.config/mergevet/api-key.tmp \
  && chmod 600 /root/.config/mergevet/api-key.tmp \
  && mv /root/.config/mergevet/api-key.tmp /root/.config/mergevet/api-key

MERGEVET_API_KEY="$(cat /root/.config/mergevet/api-key)" mergevet review
```

The client reads the admin token from `--token-file` or the environment
(never argv), refuses non-loopback `--api-url` values, and never prints
the token. Do not paste the issued secret into chat, logs, or tickets;
revoke it from the dashboard API-keys page if it ever leaks.

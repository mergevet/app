# Sentry error monitoring

Sentry captures errors for the three runtime services. Sentry is **fail-open**:
if a DSN is empty or invalid the service logs once at startup and keeps
running. No Sentry feature is required for the app to start, build or pass
tests.

## Environment variables

| Service | Env var | Notes |
| --- | --- | --- |
| Platform (Go) | `SENTRY_DSN_PLATFORM` | Empty/invalid disables Sentry. |
| Dashboard (browser SDK) | `SENTRY_DSN_DASHBOARD` | `NEXT_PUBLIC_SENTRY_DSN_DASHBOARD` overrides it when set. Build-time value. |
| AI (Python) | `SENTRY_DSN_AI` | Empty/invalid disables Sentry. |
| Any service | `SENTRY_ENVIRONMENT` | Optional environment tag; defaults to `production`. |

DSNs are not stored in this repository. The owner fills them in the deploy
environment file (`/root/veriforge/.env` on the staging host) as empty-value
slots:

```
SENTRY_DSN_PLATFORM=...
SENTRY_DSN_DASHBOARD=...
SENTRY_DSN_AI=...
```

Dashboard note: the dashboard is a static Vite single-page app served by
nginx, so there is no Next.js server runtime to hold a server-side DSN. It
uses `@sentry/browser`, and the DSN is baked into the bundle at image build
time (a Sentry DSN is a public client key). `NEXT_PUBLIC_SENTRY_DSN_DASHBOARD`
is supported as an optional override; if both are set the `NEXT_PUBLIC_`
value wins. No source-map upload and no `SENTRY_AUTH_TOKEN` are used.

## Enabling and redeploying

1. Set the DSN values in `/root/veriforge/.env`.
2. Redeploy from `/root/veriforge-deploy-main` (updated to merged `main`):

   ```bash
   flock /root/veriforge-deploy.lock \
     docker compose --env-file /root/veriforge/.env \
     -f docker-compose.staging.yml -f docker-compose.public.yml \
     up -d --build platform dashboard ai
   ```

   The dashboard DSN is compiled into the bundle, so `dashboard` needs
   `--build` after the DSN changes. Platform and AI read the DSN at container
   startup.

## Behavior and scope

- Platform: captures recovered panics and 5xx responses through middleware,
  flushes on shutdown. `TracesSampleRate` is `0` (errors only) to avoid
  transaction span volume and overhead for this rollout.
- AI: captures unhandled exceptions raised from the HTTP request handler path
  and flushes on shutdown. Transaction tracing is off (sample rate `0`).
- Dashboard: captures unhandled browser errors and promise rejections.
  Transaction tracing is off (sample rate `0`).
- Errors only means performance transactions are not sent; error events still
  include stack traces, and the Go and AI services tag them with request
  method and route.

## Testing

Platform internal check (loopback + admin token, same gate as the existing
internal admin endpoints):

```bash
docker exec <platform-container> sh -c \
  'wget -qO- --post-data="" --header="X-Admin-Issue-Token: $VERIFORGE_ADMIN_ISSUE_TOKEN" \
   http://127.0.0.1:8080/v1/internal/sentry-test'
```

It returns `{"ok":true,"sentry_enabled":false}` when `SENTRY_DSN_PLATFORM` is
empty and captures a test exception when it is set. The dashboard nginx
returns `404` for `/v1/internal/sentry-test` on both listeners, so the route
is never reachable through the public site.

Unit tests cover fail-open initialization with an empty DSN:

- Go: `cd services/platform-go && go test -run TestInitSentry ./...`
- Python: `cd services/ai-python && python -m unittest tests.test_observability`
  (install `requirements.txt` first to exercise the real SDK)
- Dashboard: `cd apps/dashboard && npm test` and `npm run build` (passes with
  no DSN set).

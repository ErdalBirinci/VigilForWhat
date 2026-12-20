# Deployment guide

Phase 1 can run locally with zero external services (JSON store, memory queue, local artefacts) or with the full
PostgreSQL + Redis/BullMQ + S3 stack from `docker-compose.yml`. Production should use the full stack: PostgreSQL for
durable audits and evidence, Redis/BullMQ for durable jobs, S3-compatible storage for artefacts, the API as a stateless
service and at least one separate worker. Docker and Fly.io were not available in the development environment, so the
steps below are a guide and the images/compose stack were not executed there.

## Build and publish images

```bash
docker build -f Dockerfile.api -t vigilforwhat-api:0.1.0 .
docker build -f Dockerfile.web --build-arg API_INTERNAL_URL=http://api.internal:3001 -t vigilforwhat-web:0.1.0 .
```

- `Dockerfile.api` installs workspace dependencies for the API and its internal packages and runs the API or the worker
  with `tsx` (no build step because internal packages export TypeScript source). The API process runs as the non-root
  `node` user.
- `Dockerfile.web` builds Next.js with `API_INTERNAL_URL` baked into the rewrite manifest. `API_INTERNAL_URL` must be an
  address the web server can reach at runtime, not a browser-facing URL: Next proxies `/api/*`, `/opt-out` and
  `/report/:id` server-side to that origin.

## Environment configuration

Copy `.env.example` and set values through your secret manager or hosting platform. Never commit real values.

Required differences from local defaults for production:

| Variable | Production guidance |
| --- | --- |
| `NODE_ENV` | `production` |
| `HOST` | `0.0.0.0` inside a container (Compose sets this) |
| `WEB_ORIGIN`, `PUBLIC_WEB_URL` | Real HTTPS web origin, for example `https://vigil.example` |
| `CONTACT_URL`, `ABUSE_EMAIL` | Real monitored contact page and abuse mailbox. The defaults are placeholders and must be changed before launch. |
| `STORE_DRIVER`, `DATABASE_URL` | `postgres` and a private TLS database URL in the EU region |
| `QUEUE_DRIVER`, `REDIS_URL` | `bullmq` and a private Redis URL in the EU region |
| `ARTIFACT_DRIVER`, `S3_*` | `s3` with an EU bucket, private access, and credentials limited to that bucket |
| `ADMIN_OVERRIDE_TOKEN` | Empty to disable overrides, or a long random secret stored only in the secret manager |
| `TRUST_PROXY` | `true` only behind a trusted proxy that overwrites `X-Forwarded-For`; otherwise leave `false` |
| `DNS_SERVERS` | Optional trusted resolvers for DNS queries |
| `CREDIT_TOKEN_SECRET` | Required in production. Long random secret used to derive HMAC keys for credit tokens and local CAPTCHA challenges. Changing it invalidates existing credit tokens. |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET` | Set together to enable hosted Stripe Checkout and signed webhooks. Configure the webhook endpoint at `<public-origin>/api/billing/webhook`. |
| `STRIPE_AUTOMATIC_TAX`, `STRIPE_INVOICE_CREATION` | Optional; automatic tax is off by default, invoice creation is on by default. Confirm tax settings with your accountant. |
| `RESEND_API_KEY`, `EMAIL_FROM` | Set to deliver mini-ready and credits-purchased emails. Without a key production records notifications as skipped and sends nothing. |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | Set together to enable the mini scan in production. Without keys the mini scan is disabled with 503 in production. |
| `LEGAL_OPERATOR_*` | Replace the placeholder operator name, legal form, address, emails, representative, jurisdiction and website used by the legal pages. |
| `MINI_SCANS_PER_IP_PER_HOUR`, `MINI_SCANS_PER_TARGET_PER_DAY`, `MINI_SCANS_PER_DAY`, `UNLOCK_ATTEMPTS_PER_10_MIN`, `CHECKOUTS_PER_IP_PER_HOUR` | Optional Phase 2 in-process limits; tune or move to shared storage/reverse-proxy limits for multi-instance deployments. |
| `ENABLE_SMTP_PROBE` | `true` only if the worker network can reach port 25; otherwise set `false` and accept the "source unavailable" limitation for STARTTLS |
| `API_INTERNAL_URL` | Build arg for the web image: private URL of the API reachable from the web server |

Keep `DATA_DIR` on a persistent volume only when using `json`/`local` drivers. Production should use `postgres` and `s3`.
Run the API before the worker so database migrations complete before jobs are processed.

## Fly.io (EU) API and worker

Fly.io machines and managed services in an EU region (for example Frankfurt `fra`) are a suitable target. Verify current
flyctl syntax and region options before deploying.

1. Create the backing services: a managed PostgreSQL database, a Redis instance and an S3-compatible bucket, all in the EU.
   Note their connection strings and credentials.
2. Create the API app from `Dockerfile.api` with an example `fly.toml`:

   ```toml
   app = "vigilforwhat-api"
   primary_region = "fra"

   [build]
     dockerfile = "Dockerfile.api"

   [processes]
     api = "pnpm --filter @vigil/api start"
     worker = "pnpm --filter @vigil/api worker"

   [env]
     NODE_ENV = "production"
     HOST = "0.0.0.0"
     PORT = "3001"
     STORE_DRIVER = "postgres"
     QUEUE_DRIVER = "bullmq"
     ARTIFACT_DRIVER = "s3"
     S3_FORCE_PATH_STYLE = "true"
     TRUST_PROXY = "true"

   [http_service]
     internal_port = 3001
     force_https = true
     auto_stop_machines = "stop"
     auto_start_machines = true
     min_machines_running = 1
     processes = ["api"]

     [[http_service.checks]]
       interval = "15s"
       timeout = "5s"
       grace_period = "10s"
       method = "GET"
       path = "/healthz"
   ```

3. Set secrets with `fly secrets set` (one command per value, or import from a secret manager):
   `DATABASE_URL`, `REDIS_URL`, `S3_BUCKET`, `S3_REGION`, `S3_ENDPOINT`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`,
   `WEB_ORIGIN`, `PUBLIC_WEB_URL`, `CONTACT_URL`, `ABUSE_EMAIL`, optionally `ADMIN_OVERRIDE_TOKEN`, `DNS_SERVERS`,
   `VIGIL_USER_AGENT`. Do not put secrets in `[env]` or in the repository.
4. Ensure one `api` machine and one `worker` machine run (`fly scale count api=1 worker=1` or the current equivalent).
   The worker exposes no public service.
5. Check outbound connectivity. The worker must reach DNS (53), HTTPS (443) and, if STARTTLS is enabled, MX hosts on port
   25. Many cloud networks block outbound port 25. Confirm this before launch; if blocked, set `ENABLE_SMTP_PROBE=false` so
   reports truthfully say the STARTTLS check was unavailable, or route egress through a provider that allows port 25.
6. Set `AUTO_MIGRATE=false` only if you run migrations as a separate release step. Otherwise the API migrates at startup.
   Roll out the API first, then the worker.
7. Firewall the database, Redis and bucket to the API/worker network only. Back up the database and bucket on a schedule
   and test restore (see `docs/runbook.md`).

## Web hosting

The Phase 1 web app is a Next.js server because it proxies `/api/*`, `/opt-out` and `/report/:id` to the API. Options:

- **Container/PaaS (EU region):** deploy `Dockerfile.web` as a Node service, for example on Fly.io in the same organisation
  so it can reach the API over the private network (for example `http://vigilforwhat-api.internal:3001`). Pass that URL as
  the `API_INTERNAL_URL` build arg. Point the public web hostname at the web app and set `WEB_ORIGIN` and `PUBLIC_WEB_URL`
  on the API to the same HTTPS origin.
- **CDN in front:** put a CDN/WAF in front of the web service for TLS, caching of static assets and rate limiting. The
  marketing page is static, but `/audit` and `/verify` need the Next server for their client bundles and `/api` proxy.
- **Separate domains:** if the web and API are on different origins, set `API_INTERNAL_URL` to the API origin and ensure
  `WEB_ORIGIN` matches the browser origin so CORS allows the preflight. Using the proxy avoids CORS entirely.

If the web container runs as a non-root user in your platform, add a matching `USER` directive to `Dockerfile.web`; the
current image does not set one.

## Reverse proxy and limits

- Terminate TLS at the platform or reverse proxy and forward HTTPS.
- Add per-IP rate limits at the proxy/CDN in addition to the in-process limits. The API limiters are per process; multiple
  API machines each allow their own quota. A Redis-backed limiter is not implemented yet.
- Set `TRUST_PROXY=true` only when the proxy strips and sets `X-Forwarded-For`; otherwise clients can spoof it.
- Restrict request body sizes at the proxy as well as the API (64 KiB JSON, 8 KiB form).

## Launch checklist (minimum)

- [ ] Replace `CONTACT_URL` and `ABUSE_EMAIL` placeholders and confirm the abuse mailbox is monitored.
- [ ] Set strong, unique database, Redis, S3 and admin override secrets; store them outside the repository.
- [ ] Confirm EU region for compute, database, cache, object storage and backups; complete processor agreements.
- [ ] Run `pnpm check`, `pnpm build`, `pnpm audit --audit-level high`; deploy the matching commit and SBOM.
- [ ] Confirm PostgreSQL migrations ran and the worker is consuming jobs; run one audit you own end to end and verify it.
- [ ] Test port 25 reachability or set `ENABLE_SMTP_PROBE=false`.
- [ ] Test backup and restore of database and artefacts, then verify a sealed report.
- [ ] Confirm `/opt-out`, abuse contact and blocklist behaviour; decide who can approve overrides.
- [ ] Complete privacy notice, terms, DPIA, retention and deletion procedure (Phase 2 adds legal pages generator and
      retention/deletion work).
- [ ] Put monitoring/alerts on `/healthz`, worker errors, `valid:false` verification spikes, and unexpected override use.

## What is not production-ready in Phase 1

- No accounts, workspaces, roles, payments or PDF delivery.
- Report and export access is bearer-token based on the audit UUID.
- In-process rate limits and memory queue are for single-instance/local use.
- No external ledger timestamp anchor.
- Legal pages, retention jobs and deletion endpoint are Phase 2 or later.
- The Dockerfiles and Compose stack have not been built or run in the development environment; test them in CI or a
  staging host before relying on them.

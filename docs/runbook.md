# Runbook

## Services and ports

| Service | Local address | Health / check |
| --- | --- | --- |
| API (`apps/api`) | `http://127.0.0.1:3001` | `GET /healthz` |
| Web (`apps/web`) | `http://127.0.0.1:3000` | `GET /` |
| Worker | no port in BullMQ mode; runs `apps/api/src/worker.ts` | logs `"VigilForWhat worker started"` |
| PostgreSQL (Compose) | internal `postgres:5432` | `pg_isready` |
| Redis (Compose) | internal `redis:6379` | `redis-cli ping` |
| MinIO (Compose) | internal `minio:9000`, console `127.0.0.1:9001` | bucket `vigilforwhat-artifacts` created by `minio-init` |

## Local development

```bash
pnpm install
pnpm dev:api      # API + in-process worker, default JSON store and memory queue
pnpm dev:web      # Next.js dev server on 127.0.0.1:3000
```

The API and worker read configuration from the process environment; they do not load `.env` files automatically. Export
variables in your shell when overriding defaults outside Compose. Docker Compose reads a root `.env` file for
interpolation. The default settings need no database or Redis. If your shell exports `PORT=0` or an empty `PORT`, start the
API with `PORT=3001 pnpm dev:api` or export `PORT=3001`.

With Docker available:

```bash
docker compose up --build
docker compose logs -f api worker web
docker compose down            # add -v only if you want to delete local volumes
```

## Phase 2 operations

- **Mini scan CAPTCHA:** without Turnstile keys, dev/test uses the local signed arithmetic challenge; production disables
  the mini scan (`503 MINI_SCAN_DISABLED`). To enable it in production set both `TURNSTILE_SITE_KEY` and
  `TURNSTILE_SECRET_KEY` and restart the API.
- **Stripe:** set `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET` together. Point the Stripe webhook endpoint at
  `POST <public-api-origin>/api/billing/webhook` for `checkout.session.completed`,
  `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed` and `checkout.session.expired`. A
  missing key pair leaves checkout disabled and the webhook returns `503 BILLING_NOT_CONFIGURED`. Checkout is not
  idempotent per buyer; each POST creates a new pending purchase and hosted session.
- **Credits:** `CREDIT_TOKEN_SECRET` is required in production and signs both credit tokens and local CAPTCHA challenges.
  Rotating it invalidates all existing credit tokens and pending local challenges. Do not rotate it without a migration
  plan; credit accounts and balances remain in the store.
- **Email:** set `RESEND_API_KEY` and verify `EMAIL_FROM`; without a key dev/test stores notifications as sent by the
  memory sender and production records them as skipped. Notification failures never fail an audit.
- **Legal pages:** update `packages/legal/data/source.yaml` (and both legal catalogs for changed wording), then run
  `pnpm legal:check` and the legal tests before deploying. Set `LEGAL_OPERATOR_*` for real operator details. The legal HTML
  is served by the API at `/legal` and `/legal/:slug` and proxied by the web app.
- **Locale:** `/locale?lang=tr|en&next=/path` sets the first-party `vfw_lang` cookie. Reports and legal pages also accept
  `?lang=`; reports and billing responses fall back to the audit locale and `Accept-Language`.
- **PDF fonts:** `apps/api/assets/fonts/NotoSans-Regular.ttf` and `NotoSans-Bold.ttf` must be present in any API/worker
  image or deployment (OFL licence in `OFL.txt`). PDF output is deterministic for the same audit, evidence and locale.
- **Database:** Phase 2 adds Drizzle migration `0001_chunky_venus.sql` (credit accounts, purchases, transactions, Stripe
  events, notifications, audit unlocks, captcha challenges and new audit columns). Apply migrations before starting a new
  API/worker build against PostgreSQL.

## Logs and observability

- Logs are single-line JSON: `level`, `time`, `service`, `msg`, and structured fields.
- API request logs: `method`, `route` (route pattern, not the raw URL), `statusCode`, `durationMs`.
- Audit logs: `auditId`, `moduleId`, `findingCount`, `entryCount`, `overallScore`, `durationMs`, `errorName`.
- Do not add client IPs, raw domains in free text, tokens, request bodies or DNS answers to logs.
- Phase 1 has no metrics or tracing endpoint. Add metrics in Phase 9; health checks are `/healthz` and process liveness.

## Routine checks

```bash
pnpm secret-scan && pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm audit && pnpm sbom
```

To check a report: `curl -s http://127.0.0.1:3001/api/verify/<auditId>` or open `/verify?id=<auditId>` in the web app.
A valid sealed report returns `"valid": true`, matching `headHash` and `computedHead`, matching rule versions and an empty
`errors` array.

## Incident playbooks

### API will not start

- Look for the JSON startup record on stderr (`startup failed`, `errorName`, `detail`).
- `ConfigError` names the invalid environment field. Fix the variable; do not print secrets into tickets or chat. For
example, `PORT: Too small` means `PORT` is `0` or invalid in the environment; set `PORT=3001`.
- `DATABASE_URL is required for the PostgreSQL store`, `REDIS_URL is required for the BullMQ queue`, or missing S3 settings
  mean the selected driver lacks configuration. For local dev use `STORE_DRIVER=json`, `QUEUE_DRIVER=memory`,
  `ARTIFACT_DRIVER=local`.
- Database connection or migration errors: check database reachability and credentials. The API runs migrations at startup
  unless `AUTO_MIGRATE=false`. Start the API before the worker in Compose so migrations complete first.
- Port already in use: stop the other process or change `PORT`.

### Audit stays in `awaiting_verification`

This is expected until ownership is proven. Confirm with `GET /api/audits/:id` and check `verification`:

- `tokenExpiresAt` passed: the buyer must call `POST /api/audits/:id/verification-token` and retry. Expired tokens return
  `410 VERIFICATION_TOKEN_EXPIRED`.
- DNS record not visible: TXT record must be at `_vigilforwhat.<domain>` and equal `vigilforwhat-verification=<token>` or
  the raw token. Check DNS propagation from the API's resolver.
- File method: URL must return HTTP 200 over HTTPS with the token; SSRF-blocked or unresolvable targets fail with a safe
  message.
- Too many failures: `429 RATE_LIMITED`, `Retry-After` around 600 seconds. Wait ten minutes or regenerate the token (which
  resets the counter).
- The audit never runs before verification; never edit the stored status by hand to skip this step.

### Audit is `failed`

`GET /api/audits/:id` returns `failureReason`. Common reasons:

| Reason | Meaning | Action |
| --- | --- | --- |
| `The audit job exceeded its time limit.` | Job exceeded `JOB_TIMEOUT_MS` (default 120 s) | Check target reachability and provider logs; retry with a new audit |
| `The rule set changed after this audit was created. Start a new audit.` | Loaded rule version differs from the audit's `ruleVersion` | Start a new audit; expected after a rule release |
| `Ownership verification is missing.` | A queued audit has no `verifiedAt` | Treat as a bug or tampering; inspect events and logs |
| `The audit could not be completed because of an internal error.` | Any other exception; details are intentionally hidden from the report | Find the `auditId` in logs and check `errorName`; do not expose internals to buyers |

Failed audits have no seal and no report. Partial M1 evidence is not appended. Start a new audit.

### Report shows "source unavailable"

This is a limitation, not a clean result. Check the finding `M1-SOURCE-UNAVAILABLE` and the limitations section.

- DNS/DNSSEC/RDAP errors: check network egress and upstream service status. M1 uses Node's DNS resolver, Cloudflare DoH
  JSON and registry RDAP servers. DoH HTTP errors or unexpected payloads are reported as unavailable.
- STARTTLS unavailable on every MX host: many cloud networks block outbound port 25. Check egress. If port 25 is blocked,
  set `ENABLE_SMTP_PROBE=false` so the report clearly says the check was not performed. Do not work around a port-25 block
  with port scanning or other probes.
- Rate limiting or quota errors: increase budgets only after reviewing politeness rules; never disable the SSRF guard.

### Audit appears stuck in `queued` or `running`

- Memory queue mode: the in-process worker only exists while the API process runs. A restart loses queued jobs and audits
  left in `queued` or `running` are not resumed automatically. Re-run with a new audit or use PostgreSQL + BullMQ for
  durable jobs.
- BullMQ mode: check Redis, the API enqueue logs and worker logs. A worker crash while a job is `running` can leave the
  audit in `running`; the runner skips audits that are not `queued`. Phase 1 has no admin requeue endpoint. Inspect the
  audit events (`audit.started` without completion) and reset by creating a new audit; repair the store manually only with a
  written procedure and a backup.
- Check `/healthz` and container health first.

### Blocklist override request

- Only an authorised admin should approve an override. Confirm the legal basis and target category before acting.
- Set `ADMIN_OVERRIDE_TOKEN` to a long random value in the environment; never commit it. Rotate it if exposed.
- Send `POST /api/audits` with `x-admin-override-token` and `x-admin-override-reason`. The reason is stored in the audit
  and event (truncated to 500 characters). Do not put personal data in the reason.
- Overrides do not skip ownership proof. Without a valid token or with a missing reason the API returns
  `403 TARGET_BLOCKED` or `400 OVERRIDE_REASON_REQUIRED`.
- If no override should be possible, leave `ADMIN_OVERRIDE_TOKEN` empty.

### Abuse report or opt-out

- `/opt-out` (HTML or JSON `POST /api/opt-out`) adds the domain to the suppression list; future audit creation returns
  `403 TARGET_OPTED_OUT`. The form does not require identity data.
- For abuse reports sent to `ABUSE_EMAIL`, record the domain and audit ID, suppress the domain if warranted, and investigate
  whether the buyer misrepresented their basis. Ownership verification records and audit events are the evidence.
- Phase 1 has no admin console; suppression is stored in the store. Do not delete evidence unless a legal/retention process
  requires it.

### Public verification returns `"valid": false`

- `sealed: false`: the audit is not complete. Ask the buyer to wait; check audit status.
- `errors` reports a hash, link, count or rule-version mismatch. Treat this as an integrity incident. Do not tell anyone the
  report is valid.
- Compare the stored audit record, seal, evidence entries and events with the audit ID. Restore the database and artefacts
  together from a known-good backup, then verify again. If the stored data is intact but the report copy differs, the
  report was altered.
- Ledger sealing is not externally anchored in Phase 1; a full rewrite of the store would not be detectable without an
  independent copy of the head hash. Record head hashes in tickets or reports where possible.

### Suspected secret exposure or compromise

1. Rotate the affected secret immediately: `ADMIN_OVERRIDE_TOKEN`, database password, Redis password, S3 keys, hosting
   credentials. For suspected verification token exposure, the token expires within 72 hours and can be rotated for an
   unverified audit; completed audits have already cleared it.
2. Search logs for misuse (audit creation with overrides, unexpected `ownership.verified` or `audit.completed` events).
3. Remove the secret from the working tree and from git history if it was committed. A pre-commit scan cannot clean a
   secret that was already pushed.
4. Review `docs/threat-model.md` and update it with what happened.

## Backup and restore

- PostgreSQL: use the provider's point-in-time backups or `pg_dump` on a schedule. Back up the audit store and events.
- Artefacts: back up the S3 bucket (or the local `.data/artifacts` directory in local mode). Artefacts are addressed by
  SHA-256; restoring them together with the database is required to reproduce evidence.
- JSON mode: stop writes, then copy `.data/store.json` and `.data/artifacts` together.
- Restore test: restore into a staging environment, then call `/api/verify/:id` for several completed audits and confirm
  `valid: true`. Confirm report HTML and JSON export regenerate.
- Backups contain evidence data; apply the same access controls and retention limits as production. A DPIA and retention
  policy must be completed before production launch.

## Useful commands

```bash
# Run one package's tests
pnpm --filter @vigil/api test
pnpm --filter @vigil/m1-email-domain test

# Regenerate the PostgreSQL migration after changing the Drizzle schema
pnpm --filter @vigil/api db:generate

# Run the standalone worker (requires QUEUE_DRIVER=bullmq and REDIS_URL)
pnpm --filter @vigil/api worker

# Enable the pre-commit secret scan in a clone
git config core.hooksPath .githooks
```

# VigilForWhat

**Project page:** <https://erdalbirinci.github.io/VigilForWhat/> · **Repository:** <https://github.com/ErdalBirinci/VigilForWhat>

VigilForWhat is a passive, outside-in audit platform. It observes only publicly available information, records every
observation in a hash-chained evidence ledger, and lets anyone verify that a report has not changed since it was sealed.

The product is built in phases. **Phase 0, Phase 1 and Phase 2 are implemented in this repository.** Phase 1 delivers
module M1 (email and domain security) end to end. Phase 2 adds PDF reports, EN/TR output, the free mini scan, Stripe
credits, email delivery and generated legal pages. Later phases are not started.

## Status

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Monorepo, tooling, CI, Docker Compose, database schema, config, SSRF-safe HTTP/DNS client, rule format, evidence ledger | Implemented |
| 1 | M1 email and domain security: input form, ownership verification, job queue, findings, scoring, JSON export, ledger sealing, `/verify`, basic HTML report | Implemented |
| 2 | PDF report, EN/TR i18n, mini scan, Stripe credits, email delivery, legal pages generator | Implemented |
| 3–9 | M2–M9 modules, API keys, webhooks, white-label, hardening | Not started |

## What Phase 1 does

1. The buyer enters a domain, chooses a basis (`owner` or `authorised`) and accepts the passive-only and no-legal-advice
   declarations.
2. The API creates an audit in `awaiting_verification` and returns a challenge: a DNS TXT record at
   `_vigilforwhat.<domain>` or a file at `https://<domain>/.well-known/vigilforwhat-verification.txt`.
3. After the proof is observed, verification is recorded in the ledger and the audit moves to `queued`.
4. The worker runs module M1 with passive providers only, scores the findings with versioned rules, seals the ledger and
   marks the audit `completed` (or `failed` with a safe message).
5. The buyer opens a self-contained HTML report and downloads a JSON export. Anyone can paste the audit ID on the
   `/verify` page to recompute the chain and compare the head hash, entry count and rule version.

## What Phase 2 adds

- **Localized reports:** HTML, PDF, JSON and CSV reports in English and Turkish. The report locale is taken from
  `?lang=`, then the `vfw_lang` cookie, then the audit locale, then `Accept-Language`. HTML reports include a QR code
  that points to `/verify`.
- **PDF and CSV:** deterministic A4 PDF with embedded Noto Sans Regular/Bold fonts (OFL) and the QR image, built with
  `pdf-lib` and `@pdf-lib/fontkit`; CSV export with spreadsheet formula guarding. Same audit, evidence, locale and verify
  URL give the same PDF bytes.
- **Free mini scan (`/mini`):** limited passive check for a domain you own or are authorised to assess. CAPTCHA is
  Cloudflare Turnstile when configured, a signed local arithmetic challenge in dev/test, and the mini scan is disabled in
  production without Turnstile keys. Per-IP, per-target and daily in-process limits apply. Ownership verification is still
  required before any check runs.
- **Mini scan content:** M1 checks plus an informational basic web hygiene module (`M2_BASIC`, rule version
  `M2-BASIC-2026.12.1`). One ordinary HTTPS GET to the homepage checks HSTS, CSP, `X-Content-Type-Options` and
  `Referrer-Policy`. These five weight-0 rules are listed in the report but never change the M1 score.
- **Locked mini reports:** without a credit, the mini status endpoints show only the score, the top three findings and the
  finding count. HTML/PDF/JSON/CSV reports return `402 PAYMENT_REQUIRED` until the report is unlocked with one credit.
  The buyer's notification email is never returned by the API.
- **Credits and Stripe:** packs and prices come from one shared legal source (`packages/legal/data/source.yaml`). `/billing`
  lists packs, requires the withdrawal acknowledgement, creates a hosted Stripe Checkout session and redirects. Signed
  webhooks are verified over the raw body, deduplicated by event ID and grant credits atomically. Credit accounts are keyed
  by the Stripe customer email; signed bearer credit tokens (`vfwc_...`) encode only the account ID and are stored as
  hashes. Unlocking consumes one credit atomically and is idempotent per report.
- **Email delivery:** Resend REST adapter with one retry on 5xx, memory sender in dev/test and a disabled sender in
  production without a key. Optional mini scan email sends one ready notification; successful purchases send the credit
  token once. Notification records store status codes, not tokens or message bodies.
- **Legal pages:** `/legal` and `/legal/:slug` (privacy, cookies, imprint, terms, accessibility, compliance register,
  acceptable use) are generated from one source in EN/TR and linked from the web footer. `pnpm legal:check` fails on
  catalog drift, contradictory facts, missing visible prices/durations, hard-coded prices in app code or undocumented
  cookies. Operator details are placeholders until `LEGAL_OPERATOR_*` variables are set.
- **Language switch and web pages:** `/locale` sets the first-party `vfw_lang` cookie (12 months, strictly necessary).
  The landing page, navigation and footer are localized. New web routes: `/mini`, `/billing`, `/billing/success`.

### Safety rules enforced in code

- **Passive only:** DNS queries, RDAP, a validating DNS-over-HTTPS lookup, SMTP STARTTLS on published MX hosts and a small
  number of ordinary HTTPS GETs. No logins, form submissions, payloads, credential guessing, brute force, fuzzing or port
  scans.
- **Ownership verification first:** M1 and the mini scan require `owner` or `authorised` plus DNS TXT or file proof. The
  timestamp, method, proof hash and token hash are recorded. Third-party due diligence is refused for M1 (including the
  mini scan) under the conservative reading of the consent rules.
- **SSRF guard on every outbound fetch:** private, loopback, link-local, metadata and other non-public addresses are
  refused before connect, the validated IP is pinned for the connection, and every redirect is re-validated. Only ports 443
  and 25 are used.
- **Politeness:** User-Agent contains a contact URL, at most one request per second per host, per-target HTTP/DNS/SMTP
  budgets, timeouts, retries with backoff and a circuit breaker.
- **Sensitive-target blocklist:** government, military, critical-infrastructure and healthcare patterns are refused unless
  an admin supplies the configured override token and a reason. Overrides are logged in the audit record and events.
- **Graceful degradation:** a failed source produces a "source unavailable" finding, never a silent "no findings".
- **Observations, not conclusions:** every finding carries a confidence level and an automated / needs-human-verification
  flag. Reports state what they cannot see. Framework references are reference aids only.
- **Opt-out and abuse:** `/opt-out` suppresses a domain from future audits; abuse contact details are shown on the same page.

## Quick start (local)

Requirements: Node.js 22 or newer and pnpm 9.15.4. In the original development workspace pnpm was installed locally under
`.tools`, so the equivalent commands were `node .tools/node_modules/pnpm/bin/pnpm.cjs <command>`.

```bash
pnpm install
pnpm dev:api                # API on http://127.0.0.1:3001
pnpm dev:web                # web on http://127.0.0.1:3000
```

Open <http://127.0.0.1:3000>. No `.env` file is needed for these defaults. To override settings outside Docker Compose,
export the variables from `.env.example` in your shell (or load them with your process manager); the API and worker do not
read `.env` automatically. If your shell already exports `PORT=0` or an empty `PORT`, run `PORT=3001 pnpm dev:api`.

With the default development settings the API uses:

- JSON store at `.data/store.json`
- in-process queue (the API process also runs the audit worker)
- local artefact store at `.data/artifacts`

Phase 2 local defaults: the mini scan uses the local signed arithmetic CAPTCHA (no Turnstile keys needed in dev/test);
Stripe checkout is disabled (`503 BILLING_NOT_CONFIGURED`) until `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET` are set;
email uses an in-memory sender unless `RESEND_API_KEY` is set; legal pages are served in EN/TR with placeholder operator
details until `LEGAL_OPERATOR_*` variables are set.

Before any real use, change `CONTACT_URL`, `ABUSE_EMAIL` and the `LEGAL_OPERATOR_*` values from their placeholders. The placeholder domain
`vigilforwhat.example` is not a real contact point.

A live audit makes real outbound DNS, RDAP, SMTP and HTTPS requests to the target you enter. Only submit a domain you own
or are authorised to assess.

## Checks

```bash
pnpm legal:check    # generated legal pages vs shared legal/pricing source + app code scan
pnpm secret-scan    # scans for credential patterns; never prints matched values
pnpm lint           # ESLint
pnpm typecheck      # tsc --noEmit for every package
pnpm test           # Vitest: fixtures, fakes and offline adapters only, no live network
pnpm build          # Next.js production build
pnpm audit          # dependency audit; fails on high or critical
pnpm sbom           # writes sbom.json (CycloneDX 1.5)
pnpm check          # legal:check + secret-scan + lint + typecheck + test
```

At the end of Phase 2: 155 tests pass (core 19, net-guard 54, M1 22, i18n 4, legal 13, API 43), `legal:check`,
`secret-scan`, lint, typechecks and the web production build pass, the dependency audit reports 2 moderate findings and no
high or critical findings, and the SBOM is regenerated (525 components). No live network is used by tests. Stripe
Checkout, real webhooks, Resend delivery, Turnstile calls, PostgreSQL/Redis/S3 stores and Docker were not runtime-tested
in this workspace; fake adapters and offline SDK signature checks cover those code paths.

## API overview

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/healthz` | Liveness check (`{status:"ok", service, time}`) |
| POST | `/api/audits` | Create an audit. Body: `domain`, `basis`, `confirmations`, optional `modules:["M1"]` |
| GET | `/api/audits/:id` | Audit state, verification state, findings, score and seal. For a locked mini scan, returns only the sanitized summary. `notifyEmail` is never returned. |
| POST | `/api/audits/:id/verify` | Verify ownership. Body: `{method:"dns_txt"\|"well_known_file"}` |
| POST | `/api/audits/:id/verification-token` | Rotate the verification token while awaiting verification |
| GET | `/api/audits/:id/report.html` | Self-contained HTML report with QR code (completed audits and unlocked mini scans only) |
| GET | `/api/audits/:id/report.pdf` | Deterministic A4 PDF report with QR code (completed audits and unlocked mini scans only) |
| GET | `/api/audits/:id/export.json` | JSON export with audit, findings, score, seal, evidence and verification |
| GET | `/api/audits/:id/export.csv` | CSV export of findings in the selected locale |
| GET | `/api/verify/:auditId` | Public verification: chain result, head hash, entry count and rule version |
| GET | `/api/captcha/challenge` | Mini scan CAPTCHA challenge (Turnstile site key or local signed sum; 503 in production without Turnstile) |
| POST | `/api/mini-scan` | Create a mini scan (owner/authorised only, captcha required, optional `email`, `locale`) |
| GET | `/api/mini-scan/:id` | Mini scan status; sanitized summary while locked, full redacted audit after unlock |
| POST | `/api/mini-scan/:id/unlock` | Unlock a completed mini scan with one credit. Body: `{creditToken}` |
| GET | `/api/billing/packs` | Credit packs and prices from the shared legal source |
| POST | `/api/billing/checkout` | Create a hosted Stripe Checkout session. Body: `packId`, `withdrawalAcknowledged:true`, optional `withdrawalVersion`, `locale` |
| GET | `/api/billing/purchases/:sessionId` | Purchase status for the success page; includes `creditToken` and remaining credits once paid |
| POST | `/api/billing/webhook` | Stripe webhook (raw body, `stripe-signature`; invalid/missing signature → 400) |
| GET | `/legal`, `/legal/:slug` | Generated legal pages and index in the selected locale |
| GET | `/opt-out` | HTML opt-out and abuse page |
| POST | `/api/opt-out` | Suppress a domain (JSON or HTML form) |

Blocklisted targets need the headers `x-admin-override-token` and `x-admin-override-reason` on `POST /api/audits`.
The override is enabled only when `ADMIN_OVERRIDE_TOKEN` is set. Locked mini reports return `402 PAYMENT_REQUIRED` on
`report.html`, `report.pdf`, `export.json` and `export.csv`.

## Repository layout

```
apps/
  api/                 Fastify API, worker, stores, queue adapters, services, rules, fonts and tests
  web/                 Next.js app (landing, /audit, /mini, /billing, /verify, /locale, rewrites to the API)
packages/
  core/                Types, config, rule loaders, scoring, ledger, artifacts, blocklist, logging
  net-guard/           SSRF-safe HTTP client, IP classification, rate limits, retry, cache
  m1-email-domain/     Module M1: rules, parsers, checks, providers and fixtures
  i18n/                EN/TR catalogs, locale resolution, translator and date formatting
  legal/               Shared legal/pricing source, EN/TR legal catalogs, HTML generator and consistency checker
scripts/               secret-scan.mjs, sbom.mjs
docs/                  Architecture, module authoring, data sources, threat model, DPIA template, runbook, deployment
.githooks/             pre-commit hook (enable with: git config core.hooksPath .githooks)
.github/workflows/     CI pipeline
```

## Docker Compose

`docker-compose.yml` defines PostgreSQL, Redis, MinIO (S3), a MinIO bucket initialiser, the API, a BullMQ worker and the
web app:

```bash
docker compose up --build
```

Then open <http://127.0.0.1:3000>. Compose reads `.env` for overrides. The default passwords in the compose file are for
local development only. Docker was not available in the original development environment, so the compose stack,
Dockerfiles, PostgreSQL store, BullMQ queue and S3 artefact store are typechecked but were not run there. See
[docs/deployment.md](docs/deployment.md) and [docs/runbook.md](docs/runbook.md).

## Known limitations in Phase 2

- No accounts/login or magic-link sign-in yet. Credit accounts are keyed by the Stripe customer email; credit tokens are
  bearer capabilities and the audit UUID remains a bearer secret for report access. A leaked token or audit ID grants
  access, so users must keep both private.
- Mini scan basic hygiene covers four response headers from one homepage HTTPS GET. It is informational, has weight 0,
  and is never part of the M1 score. The local arithmetic CAPTCHA is only for dev/test; production requires Turnstile keys
  or the mini scan stays disabled.
- Stripe Checkout, real webhook delivery, Resend delivery and Turnstile calls need external accounts and keys and were not
  exercised live in this workspace. They are covered by fake adapters and offline SDK signature tests. PostgreSQL,
  BullMQ, S3 and Docker Compose are typechecked/generated but not runtime-tested here.
- M1 and the mini scan refuse `third_party_due_diligence`; only owners and authorised assessors can order them.
- DKIM is probed only on common selectors; the report says "not found among common selectors", never "absent". STARTTLS
  depends on port 25 reachability and is reported as "source unavailable" when blocked.
- Rate limiters (audit, mini scan, unlock, checkout) are in-process per API instance; multi-instance deployments need a
  shared limiter or reverse-proxy limits. The memory queue and JSON store are single-instance only.
- No automated retention/deletion job exists yet. Phase 2 stores optional notification emails, purchase records, credit
  ledger entries, notification status records and unlock records. See [docs/dpia-template.md](docs/dpia-template.md) and
  the retention periods in `packages/legal/data/source.yaml`.
- Legal pages are templates generated from placeholders, not legal advice. Operator details in `LEGAL_OPERATOR_*` (and
  the legal source) must be completed, and processor agreements/tax treatment confirmed, before launch.
- PDF reports embed Noto Sans Regular/Bold only (Latin/Turkish coverage); other scripts need another embedded font.
- Lighthouse CI, axe accessibility checks and load tests are still not set up. The UI uses semantic HTML, visible focus
  styles, a skip link, labels, live regions and reduced-motion handling, but automated accessibility runs remain future
  work.

## Documentation

- [Architecture](docs/architecture.md)
- [Module authoring guide](docs/module-authoring.md)
- [Data-source register](docs/data-sources.md)
- [Threat model](docs/threat-model.md)
- [DPIA template](docs/dpia-template.md)
- [Runbook](docs/runbook.md)
- [Deployment guide](docs/deployment.md)
- [Changelog](CHANGELOG.md)

## Next step

Phase 3: accounts and magic-link login with workspaces, durable credit ownership beyond bearer tokens, API keys/webhooks,
and the first additional audit modules (M2 attack surface or the next agreed module) using the same passive, evidence-led
pattern. Before a public launch, set real `LEGAL_OPERATOR_*` values, connect Stripe/Resend/Turnstile, apply the
database migration and run a staging smoke test with real keys.

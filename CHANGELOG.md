# Changelog

All notable changes to VigilForWhat are recorded here.

## [0.2.0] — 2026-12-20

### Phase 2 — Reports, languages, mini scan, credits and legal pages

- New `@vigil/i18n` workspace package with EN/TR catalogs (full key parity), locale resolution, translation and UTC date
  formatting; new `@vigil/legal` package holding one shared legal/pricing source (`data/source.yaml`), EN/TR page catalogs,
  HTML generators for eight legal pages plus an index, a consistency checker and the `legal:check` CLI.
- Legal pages served at `/legal` and `/legal/:slug` from the shared source; footer links in web; operator placeholders can
  be overridden with `LEGAL_OPERATOR_*` environment variables; pricing and withdrawal version come from the same source.
  `legal:check` validates catalog parity, facts, visible prices/durations, cross-page consistency and scans app code for
  hard-coded prices, `priceCents` literals and undocumented cookies. It runs in `pnpm check` and CI.
- Localized HTML report (EN/TR) with QR code to `/verify`; deterministic A4 PDF report with `pdf-lib`, `@pdf-lib/fontkit`,
  embedded Noto Sans Regular/Bold (OFL) and QR PNG; localized CSV export with spreadsheet formula guarding; JSON export
  carries the selected locale. Report locale order: `?lang=`, `vfw_lang` cookie, audit locale, `Accept-Language`.
- Web: `/locale` cookie route (`vfw_lang`, 12 months, strictly necessary), language switch, localized landing, navigation
  and footer, `/mini` mini scan flow, `/billing` credit packs and `/billing/success`; rewrites for `/legal`, `/legal/*`,
  `/report/:id/pdf` and `/report/:id/csv`; CSP allows Cloudflare Turnstile.
- Free mini scan: ownership verification remains mandatory; CAPTCHA is Cloudflare Turnstile when configured, a signed local
  arithmetic challenge in dev/test, and the mini scan is disabled (503) in production without Turnstile. Per-IP, per-target
  and daily in-process limits protect the endpoint. The runner adds M1 plus an informational `M2_BASIC` basic web hygiene
  module fed by one guarded HTTPS GET of the homepage; hygiene rules have weight 0 and are not part of the M1 score.
- Locked mini scan: `GET /api/mini-scan/:id` and `GET /api/audits/:id` return a sanitized summary (score, top three
  findings, finding count; no drivers, quick wins, evidence, seal or email). HTML/PDF/JSON/CSV reports return
  `402 PAYMENT_REQUIRED` until the report is unlocked with one credit. `notifyEmail` is never returned by the API.
- Credits: credit packs come from the legal source. Stripe Checkout uses the official SDK with hosted Checkout and
  `price_data`; the webhook verifies the raw-body signature, deduplicates event IDs and grants credits atomically with
  idempotent purchase completion. Credit accounts are keyed by email; signed bearer credit tokens (`vfwc_...`) encode
  only the account ID and are stored as SHA-256 hashes. Unlock consumes one credit atomically and is idempotent per audit;
  credit ledger and unlock records are persisted.
- Email delivery: Resend REST adapter with one retry on 5xx, memory sender for dev/test, disabled sender in production
  without a key; notifications are stored without tokens or message bodies. Templates cover mini scan ready and credits
  purchased (EN/TR). Optional email on the mini scan sends one ready message after completion.
- Storage: extended memory and PostgreSQL stores plus Drizzle migration `0001_chunky_venus.sql` for credit purchases,
  accounts, transactions, Stripe events, notifications, unlocks and captcha challenges; new audit columns for product,
  locale, notifyEmail, unlock state and hygiene rule version.
- Tests: 18 new API Phase 2 tests cover mini scan flow, captcha replay/expiry/wrong answer, ownership and limits, production
  disablement, credit packs from legal source, checkout, webhook signature and idempotency, email delivery, unlock and no
  credits, rate limits, localized HTML/PDF/CSV/JSON reports, PDF determinism and QR image, legal pages and headers,
  offline Stripe SDK signature verification, Resend adapter, Turnstile verifier and basic hygiene rules. New `@vigil/i18n`
  and `@vigil/legal` package tests cover catalogs and legal consistency.
- Infrastructure: `.env.example`, Dockerfiles and Compose updated for new packages, fonts, legal source and Phase 2
  environment variables; CI runs `legal:check` before the secret scan.

### Tests and checks at release

- `pnpm test`: 155 tests pass (core 19, net-guard 54, M1 22, i18n 4, legal 13, API 43), fixtures and fakes only, no live
  network.
- `pnpm legal:check`, `pnpm secret-scan`, `pnpm lint`, `pnpm typecheck`, web `next build`: pass.

### Known limitations

- No accounts/login; credit tokens are bearer capabilities and the credit account is keyed by the Stripe customer email.
- Stripe Checkout, Stripe webhooks, Resend delivery and Turnstile live calls require external accounts and keys; they were
  tested only with fake adapters and offline SDK signature checks. The Postgres store migration and Docker stack are
  typechecked/generated but not runtime-tested in this workspace.
- Basic web hygiene covers four homepage response headers from one GET; it is informational and never affects the M1
  score. Mini scan lock and credit state are stored in the audit; report access still relies on the unguessable audit ID.
- Legal operator details in `packages/legal/data/source.yaml` are placeholders and must be set with `LEGAL_OPERATOR_*`
  before launch; legal pages are templates, not legal advice.
- PDF reports embed Noto Sans Regular/Bold only (Latin/Turkish coverage); other scripts are not supported yet. Automated
  accessibility and Lighthouse checks are still not configured.

## [0.1.0] — 2026-12-20

### Phase 0 — Foundation

- pnpm monorepo with `packages/core`, `packages/net-guard`, `packages/m1-email-domain`, `apps/api` and `apps/web`.
- Shared TypeScript/ESLint/Prettier configuration and test setup with Vitest.
- Environment configuration validated with Zod; safe local defaults (JSON store, memory queue, local artefacts).
- SSRF-safe HTTP client with DNS resolution checks, pinned-IP connections, redirect validation, port restrictions,
  response size caps, per-host rate limiting, quota tracking, circuit breaker, TTL cache and retry helper.
- IP classification covering private, loopback, link-local, metadata, reserved and documentation ranges.
- Versioned rule-file format (YAML) and scoring configuration loader.
- Hash-chained evidence ledger with canonical JSON digests, content-addressed artefact stores (memory, local filesystem,
  S3-compatible) and chain verification/sealing.
- First-line sensitive-target blocklist covering government, military, critical-infrastructure and healthcare patterns,
  with admin override support in the API.
- Structured logger without personal data.
- Docker Compose stack, Dockerfiles, `.env.example`, pre-commit secret scan, CI workflow and Drizzle schema with generated
  migration.

### Phase 1 — Module M1 end to end

- M1 email and domain security module: 44 versioned rules (`M1-2026.12.1`) and scoring config (`score-2026.12.1`).
- SPF, DMARC, MTA-STS and DNS record parsers with unit tests.
- Checks for SPF, DKIM common selectors, DMARC, MTA-STS, TLS-RPT, BIMI (informational), DNSSEC via validating
  DNS-over-HTTPS, CAA, NS redundancy, MX sanity, STARTTLS certificates, dangling CNAME/NS/MX targets, subdomain takeover
  fingerprints, RDAP expiry/registrar lock, wildcard records and source-unavailable handling.
- Real providers for DNS, guarded HTTP, RDAP (IANA bootstrap + registry endpoints), DNSSEC DoH and SMTP STARTTLS, all
  behind provider interfaces with fixture-based tests.
- Audit API: create audit, ownership challenge (DNS TXT or `/.well-known/vigilforwhat-verification.txt`), verification
  with attempts, token rotation and expiry, per-IP and per-target rate limits, blocklist with admin override, opt-out
  suppression, audit status, report, export, public verification, opt-out page and abuse contact.
- Ownership verification recorded with timestamp, method, proof hash and token hash; plaintext token cleared after use.
- Audit runner: queued-state guard, ownership evidence requirement, rule-version guard, per-job timeout, evidence
  validation, scoring, ledger sealing, chain verification, completion/failure events and safe failure messages.
- Self-contained HTML report with executive summary, scope and method, limitations, findings by severity, framework
  mapping (reference only), remediation roadmap, evidence appendix, rule version and ledger head hash.
- JSON export (`vigilforwhat.report.v1`) and public verification endpoint recomputing the chain.
- Next.js web app: landing page, `/audit` flow with ownership instructions and live status, `/verify` page, rewrites for
  `/api`, `/opt-out` and `/report/:id`, accessible labels, live regions, skip link, light/dark theme and security headers.
- API tests: end-to-end order → verify → audit → report → public verify flow, well-known file verification, token expiry
  and rotation, SSRF/input validation, authorisation bypass attempts, blocklist and admin override, rate limits, opt-out and
  HTML escaping, security headers/CORS, ledger tamper detection, runner guards and JSON store persistence.
- Dependencies refreshed to clear high/critical advisories; audit reports two moderate findings. Lightweight CycloneDX SBOM
  generation added.
- Documentation: README, architecture, module authoring guide, data-source register, threat model, DPIA template, runbook
  and deployment guide.

### Tests and checks at release

- `pnpm test`: 120 tests pass (core 19, net-guard 54, M1 22, API 25), fixtures only, no live network.
- `pnpm typecheck`, `pnpm lint`, `pnpm secret-scan`, `pnpm build`: pass.
- `pnpm audit --audit-level high`: pass (2 moderate findings remain).

### Known limitations

- PDF report, EN/TR i18n, mini scan, payments, email delivery, accounts, API keys, webhooks and legal pages are not
  included (Phase 2 onward).
- PostgreSQL store, BullMQ queue, S3 artefact store and Docker Compose were typechecked/generated but not runtime-tested in
  the development environment.
- M1 refuses third-party due diligence; DKIM is checked only on common selectors; STARTTLS depends on port 25 reachability.
- Rate limits are in-process; report access is bearer-token based on the audit UUID; no retention/deletion job yet.
- Automated accessibility/Lighthouse checks are deferred to Phase 2.

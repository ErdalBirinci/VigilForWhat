# Threat model (Phase 0, Phase 1 and Phase 2)

## Scope and assets

In scope today: the M1 audit flow (order, ownership verification, job execution, evidence ledger, report export, public
verification, opt-out), the Phase 2 mini scan, CAPTCHA, credit purchases, Stripe webhooks, credit tokens, mini report
unlocking, localized reports/PDF/CSV, email notifications, legal pages and the supporting API, web app, worker, stores and
outbound request path.

Assets:

- Integrity of the evidence ledger and sealed reports.
- Target safety: the platform must never attack, scan, overload or access non-public systems.
- Platform availability, outbound reputation and cost budgets.
- Buyer secrets: verification tokens, admin override token, future API keys and payment data.
- Personal data: minimal in Phase 1 (domain, declarations, verification records, transient client IP for rate limiting,
  admin override reason). M4/M9 will process more and need a DPIA update.
- Reputation and legal position: no unlawful targeting, no personal-data overreach, neutral observation wording.

## Phase 2 threat additions

- **Mini scan abuse and CAPTCHA bypass:** the mini scan requires a valid Turnstile token (or a signed, single-use local
  arithmetic challenge in dev/test), verifies ownership before M1/hygiene runs, and enforces per-IP, per-target and daily
  in-process limits. In production without Turnstile keys the feature is disabled with 503. Challenges are HMAC-signed with
  a key derived from `CREDIT_TOKEN_SECRET`, expire after 10 minutes and are consumed once in the store.
- **Locked report bypass:** mini scans store `product: 'mini'`; report/export routes check completion first and then reject
  locked mini scans with `402 PAYMENT_REQUIRED`. The public audit and mini status endpoints return only a sanitized summary
  while locked (score, top three findings, finding count) and never return `notifyEmail`. Unlock uses one atomic store
  operation; repeated unlocks are idempotent and do not consume extra credits.
- **Credit token theft or forgery:** credit tokens are bearer capabilities (`vfwc_<base64url(accountId)>.<hmac>`) signed
  with a key derived from `CREDIT_TOKEN_SECRET`. The server stores only a SHA-256 hash of the token and looks the account up
  by ID with a timing-safe hash comparison. Tokens are not logged and notification records omit message bodies and tokens.
  Anyone who obtains a token can spend the credits; the success page and purchase email warn users to keep it private.
- **Checkout and webhook abuse:** checkout is rate-limited per IP and requires the explicit withdrawal acknowledgement and
  current withdrawal version. Webhooks are verified over the raw JSON body with the Stripe SDK signature check; missing or
  invalid signatures return 400. Event IDs are recorded to deduplicate deliveries, and purchase completion plus credit
  grant runs in one store transaction (memory or PostgreSQL). Prices, credits and pack IDs always come from the legal
  source, never from the request body.
- **Email and personal data:** email addresses supplied on the mini scan are used only for one ready notification and are
  never returned by the API. Purchase emails are sent once per completed purchase. Resend errors are retried once on 5xx;
  failed notifications are recorded with provider/error codes and no tokens or message content.
- **Legal page drift:** `/legal` and `/legal/:slug` are generated from the shared source; `legal:check` runs in CI and
  `pnpm check` and fails on catalog mismatch, inconsistent prices/retention/cookies or hard-coded prices in app code.
  Operator details remain placeholders until `LEGAL_OPERATOR_*` is configured.

## Actors

- Legitimate buyer (owner or authorised assessor).
- Domain owner who wants to opt out or report abuse.
- Opportunistic attacker on the internet (forges requests, probes endpoints, tries SSRF, tampers with reports, abuses
  limits).
- Malicious or careless buyer (targets third parties, tries to bypass verification or blocklist, submits hostile input).
- Compromised or untrusted external source (malicious DNS answer, certificate, redirect, registry response).
- Operator/admin (can set `ADMIN_OVERRIDE_TOKEN`, deploy, access data stores).

## Threats and controls

### 1. SSRF and access to internal or metadata services

**Threat:** crafted target, CNAME, redirect, verification host or MX host causes the API to request loopback, private,
link-local, cloud metadata addresses or non-public ports.

**Controls:**

- Domain input accepts only a bare public domain name or origin URL; IP literals, reserved suffixes, credentials, ports,
  paths and queries are refused by `normalizeDomain`.
- Every HTTP(S) request goes through `safeFetch`: scheme check, URL credential rejection, port allow-list, DNS resolution
  of all addresses with `ipaddr.js` classification, refusal of private/loopback/link-local/metadata/reserved ranges,
  connection pinned to the validated IP via a custom connector lookup, manual redirect handling with re-validation on each
  hop, response size cap and timeout.
- SMTP STARTTLS resolves the MX host, validates the pinned IP and uses port 25 only. Ownership file fetch uses the same
  guarded fetch.
- The SSRF guard has dedicated tests for private v4/v6 ranges, metadata addresses, rebinding, redirects to blocked hosts,
  ports and credentials.

**Residual risk:** DNS resolver itself is trusted infrastructure; a compromised recursive resolver can return false
records, but the pinned IP must still pass public-address classification. The DoH and RDAP endpoints are trusted outbound
destinations; their configuration is not user-controlled.

### 2. Authorisation bypass and unlawful targeting

**Threat:** a buyer audits a domain they do not control, uses a third-party basis to bypass verification, or uses a
blocklisted target.

**Controls:**

- M1 accepts only `owner` or `authorised` and always requires DNS TXT or HTTPS file proof before queuing.
- `third_party_due_diligence` returns `403 OWNERSHIP_REQUIRED` for M1.
- Verification tokens are random (`vfw_` + 24 random bytes), expire after 72 hours, and are checked against the current
  expected host and value. The token is cleared on success; only its hash and proof hash are retained. Request bodies are
  strict; extra fields such as `verifiedAt` or `status` are rejected.
- Failed attempts are recorded per audit and rate-limited (10 per 10 minutes by default). Token regeneration is allowed
  only while awaiting verification and resets attempts.
- The runner independently checks `status === queued`, a recorded `verifiedAt`, matching rule version, supported module
  and a prior `OWNERSHIP` evidence entry. A forged queued row without these checks fails.
- The blocklist is evaluated before audit creation, and override requires the configured admin token (timing-safe compare)
  plus a reason. An override does not skip ownership verification. Overrides are recorded in the audit and event.
- Opt-out suppressions are checked before audit creation.

**Residual risk:** the admin override token is a shared secret; leak would allow targeted overrides (still with ownership
proof and rate limits). There is no admin UI or per-admin identity in Phase 1; audit logs record `actor: "admin"` only.
Rate limits are in-process, so multiple API instances could each allow the configured number of requests. Deploy behind a
shared limiter or reverse-proxy limits in production. IP-based limits rely on correct `TRUST_PROXY` configuration.

### 3. Ledger tampering, report alteration and repudiation

**Threat:** someone changes evidence, findings, rule versions, head hashes or the report and claims it is genuine.

**Controls:**

- Each evidence entry includes request/response digests, artefact hashes and the previous entry hash, and is hashed with
  canonical JSON (sorted keys). Any edit breaks the entry hash and all following links.
- Sealing records the head hash, entry count and rule version. Reports and JSON exports print the rule version, head hash,
  audit ID and verification link.
- Public verification recomputes every hash and link from stored entries and compares head hash, entry count and rule
  versions (entries, seal and audit record). It exposes metadata only.
- The runner verifies the chain before sealing and validates finding evidence IDs.
- Raw artefacts are content-addressed by SHA-256; altering an artefact changes its lookup hash.

**Residual risk:** verification proves consistency with the sealed ledger and rule version, not the truth of the
observation or the security of the server that stores it. An attacker with full database write access could rewrite the
whole chain and replace all seals because sealing in Phase 1 is not anchored to an external timestamp or signature. Phase
9 should add an external trust anchor (for example OpenTimestamps or a signed transparency log) and threat-model it. If the
evidence store is lost, the sealed head cannot be recomputed; back up the database and artefacts together.

### 4. Injection and unsafe rendering

**Threat:** malicious domain, token, header or admin reason injects script/HTML into reports, opt-out page, JSON logs or
SQL.

**Controls:**

- HTML output escapes all dynamic values (`escapeHtml`) and never includes user-supplied markup. The HTML report and
  opt-out page have no scripts and use a strict CSP; API responses set `nosniff`, `no-referrer`, `DENY` framing and
  `no-store`.
- Domains are normalised to lowercase ASCII (punycode) and validated. User input never becomes a filesystem path in the
  artefact store (keys are hashes).
- Logs contain structured fields (route pattern, status, counts, error names), not raw query strings or bodies.
- PostgreSQL access uses Drizzle query builders with parameter binding; route parameters are validated as UUIDs before
  store access, which also avoids malformed UUID database errors.
- The public verify and report endpoints use audit IDs that must match a UUID pattern.

**Residual risk:** report/export access is bearer-token based (audit UUID) because Phase 1 has no accounts. A leaked audit
ID reveals the report and export. The public verify endpoint does not reveal findings. Add accounts and workspace roles in
Phase 2/8 and rate-limit report reads behind auth.

### 5. Abuse of outbound capabilities and resource exhaustion

**Threat:** attacker floods audit creation, verification attempts, opt-out, queue jobs or expensive checks to exhaust
budget or get the service's IPs blocklisted.

**Controls:**

- Per-IP audit creation limit (20/hour default), per-target limit (5/hour default), verification attempt limit, opt-out
  form/IP limit (30/hour), request body limits (64 KiB JSON, 8 KiB form), JSON size caps on external responses.
- Outbound per-host 1 request/second, per-target HTTP quota 30, DNS quota 150, SMTP quota 6, timeouts, retries with
  backoff, circuit breaker, response size cap, redirect cap.
- Job timeout (120 s default). A hanging module is failed at timeout and no partial evidence is appended.
- Per-target HTTP/DNS quotas are per audit.

**Residual risk:** in-memory limiters reset on process restart and are not shared across instances. A distributed
deployment needs Redis-backed or proxy-level limits. There is no CAPTCHA in Phase 1; the mini scan in Phase 2 adds
CAPTCHA and separate limits.

### 6. Secret and token leakage

**Threat:** secrets committed to the repository, printed in logs or reports, or embedded in exports.

**Controls:**

- Secrets come only from the environment; `.env` is gitignored; `.env.example` has placeholders and empty values.
- A pre-commit hook and CI run `scripts/secret-scan.mjs`, which scans staged or working files for high-confidence token
  formats and generic quoted assignments and never prints the matched value.
- Verification tokens are cleared from stored audits after verification; API responses and exports include them only in
  the creation/rotation challenge while awaiting verification. Tests assert tokens are absent after verification.
- Reports and public verification exclude the token; the ownership record stores `tokenHash`, not the token.
- Logs avoid tokens, raw DNS answers, request bodies and contact details.
- Admin override token is never returned in responses or events; tests check the response body does not contain it.

**Residual risk:** during the awaiting-verification window the token is stored in plaintext so the API can show the
challenge on regeneration/refresh; anyone with database read access in that window can see it. Tokens are single-purpose
and expire in 72 hours. Secret scanning is pattern based and cannot prove absence of all secrets; rotate any suspected
credential.

### 7. Untrusted external data (DNS, RDAP, HTTP, certificates)

**Threat:** hostile target responses exploit parsers, cause excessive memory/CPU use, or produce misleading findings.

**Controls:**

- Response body caps, timeouts, circuit breakers, bounded deques and strict parsers for SPF, DMARC, MTA-STS and records.
- Findings with uncertainty are marked `needsHumanVerification`; takeover candidates are explicitly "potential" and
  observed from public fingerprints only. The platform never registers or claims resources.
- DKIM absence is never asserted from common-selector probing.
- Unavailable sources produce `M1-SOURCE-UNAVAILABLE` and a limitations section in the report.
- STARTTLS certificates are validated for trust and hostname; failures are observations with appropriate confidence.

**Residual risk:** a parser bug could process a crafted record; all parsers are unit tested with malformed inputs, but a
formal fuzzing pass is Phase 9 work. RDAP data and DNS answers can be inaccurate or delayed.

### 8. Legal and wording overreach

**Threat:** reports state legal conclusions, mislabel framework mapping as compliance, or include data that should not be
published.

**Controls:**

- Rules and messages use observational wording; remediation text is advice. Reports include a disclaimer, "What this
  report cannot see" and source-status section, and label framework mapping as reference only.
- M1 excludes personal-data modules. Sensitive sectors are blocked by default. Ownership proof is required before any M1
  checks.
- Phase 1 raw artefacts store DNS answers, headers, policy bodies and certificates; they are not shown in public verify.
- Opt-out page and abuse contact are provided; suppressions are honoured at audit creation.

**Residual risk:** the blocklist is a first-line filter, not an exhaustive list of sensitive organisations; an operator must
keep it current and review override requests. Wording of new rules needs review. Rules and data have version metadata but
no legal review workflow yet.

### 9. Supply chain

**Threat:** vulnerable or malicious dependencies, lockfile drift, unreviewed container images.

**Controls:**

- pnpm lockfile committed; CI uses `pnpm install --frozen-lockfile`.
- CI runs `pnpm audit --audit-level high`; SBOM (CycloneDX 1.5) generated from the lockfile and uploaded as an artefact.
- Dependencies were refreshed to clear high/critical advisories; two moderate findings remain in transitive tooling.
- Docker images use official base images and run the API/web processes as the non-root `node` user (API Dockerfile sets
  `USER node`; verify the web image user when Docker is available).

**Residual risk:** Compose images use floating tags (`postgres:16-alpine`, `redis:7-alpine`, `minio/minio:latest`,
`minio/mc:latest`) for local development; pin digests for production. The web Dockerfile currently runs as the default
root user inside the container; harden it before production. No image vulnerability scan is wired yet.

### 10. Third-party provider compromise or unavailability

**Threat:** DoH resolver, RDAP server or DNS resolver is down, slow or returns hostile data.

**Controls:** timeouts, retries, circuit breaker, quotas, per-audit cache, result types, source-unavailable findings.
**Residual risk:** all M1 reliance on Cloudflare DoH for DNSSEC makes that provider a single point of failure; a second
validating resolver adapter is planned.

## Out of scope for Phase 1

Payments, accounts, magic links, API keys, webhooks, white-label workspaces, admin console, PDF rendering, legal pages,
other modules and continuous monitoring. Each needs its own threat-model update when added, including Stripe webhook
verification, session security, SSRF for CT/passive-DNS adapters, secret-handling for M8, and DPIA for M4/M9.

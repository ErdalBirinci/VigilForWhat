# Architecture

## Goals

- Passive, outside-in audits only, with safety rules enforced in code.
- Reproducible findings: versioned rule data plus a hash-chained ledger of observations.
- Public verification of sealed reports.
- Adapters around persistence, queues, object storage and external data sources so providers can be swapped.
- Clear separation between what is verified today and what is planned for later phases.

## High-level components

```
Browser
  |
  v
apps/web (Next.js, React, Tailwind)
  |  rewrites: /api/*, /opt-out, /report/:id
  v
apps/api (Fastify)
  |- AuditService: validation, blocklist, rate limits, ownership challenges
  |- AuditRunner: job lifecycle, M1 run, scoring, sealing
  |- stores: JSON file / memory / PostgreSQL (Drizzle)
  |- queues: memory / BullMQ (Redis)
  |- artefact stores: local / memory / S3
  |
  |  (BullMQ mode) --> apps/api worker process (same image)
  v
packages/m1-email-domain  --->  packages/net-guard (SSRF guard, limits, retry, cache)
        |                                |
        +--> node:dns, RDAP, DoH, SMTP STARTTLS, guarded HTTPS GET
        |
        +--> packages/core (types, config, rules, scoring, ledger, artifacts, blocklist, logging)
```

## Monorepo packages

| Package | Responsibility |
| --- | --- |
| `@vigil/core` | Shared types, Zod config, rule/scoring YAML loaders, scoring engine, evidence ledger and recorder, artefact store implementations, domain normalisation and blocklist, structured JSON logger |
| `@vigil/net-guard` | IP classification, SSRF-safe HTTP fetch with IP pinning and redirect checks, host rate limiter, quota tracker, circuit breaker, sliding-window limiter, TTL cache, retry helper |
| `@vigil/m1-email-domain` | M1 rule set and scoring config, SPF/DMARC/MTA-STS/record parsers, checks, takeover fingerprints, real and fixture providers, finding evidence validation |
| `@vigil/api` | Fastify app, routes, services, repositories, queue adapters, worker entry point, Drizzle schema and migration |
| `@vigil/web` | Next.js App Router UI, Tailwind styling, client forms for audit and verification |

Internal packages export TypeScript source directly (`main: ./src/index.ts`). Tests and the API run them through Vitest or
`tsx`; the Next app does not import them. `tsc --noEmit` checks every package.

## Audit lifecycle

Statuses: `awaiting_verification -> queued -> running -> completed | failed`.

1. **Create** (`POST /api/audits`): validate the body, enforce the IP limiter, normalise the domain, refuse unsupported
   modules, refuse third-party basis for M1, check confirmations, check suppressions, evaluate the blocklist (and optional
   admin override), enforce the per-target limiter, then store the audit and return a challenge.
2. **Verify** (`POST /api/audits/:id/verify`): check token expiry, apply the per-audit attempt limit (10 per 10 minutes by
   default), observe the TXT record or HTTPS file, and on success append an `OWNERSHIP` evidence entry, record an
   ownership-verification row and events, clear the plaintext token, move to `queued` and enqueue the job. Failed attempts
   update the attempt counter and append `ownership.verification_failed`.
3. **Run** (worker): only a `queued` audit with a recorded `verifiedAt`, a matching rule version, a supported module and a
   prior `OWNERSHIP` evidence entry is processed. M1 runs with a job timeout. Its findings are validated against the
   evidence entries, scored with the versioned scoring config, sealed, checked, appended and persisted. Any failure marks
   the audit `failed` with a safe message; partial M1 evidence is not appended.
4. **Report/export**: allowed only for `completed` audits with a seal and score.
5. **Verify**: recompute all entry hashes and links, compare the final entry hash with the sealed head hash and entry count,
   and compare rule versions of entries, seal and audit.

## Evidence ledger

Each evidence entry has:

`id`, `auditId`, `sequence`, `timestamp`, `module`, `ruleVersion`, `source`, `requestDigest`, `responseDigest`,
`artifacts[]`, `previousHash`, `entryHash`.

- `requestDigest` and `responseDigest` are SHA-256 of canonical JSON (sorted object keys).
- Raw artefacts (DNS answers, headers, policy bodies, certificates, verification observations) are stored by SHA-256
  content hash in the configured artefact store.
- `entryHash = SHA-256(canonical JSON of the entry without entryHash)`.
- `previousHash` is the previous entry's `entryHash`; the first entry uses 64 zeros.
- Sealing records `{sealedAt, headHash, entryCount, ruleVersion, algorithm:"sha256"}` where `headHash` is the last entry
  hash. Sealing refuses an invalid chain.
- Verification reports `computedHead` as the last stored entry hash. A changed entry is detected by recomputing its hash;
  a changed head hash, count or rule version is detected by comparing with the seal and audit record.

The HTML report and JSON export are rendered from the audit record and evidence entries, so they can always be reproduced
from stored state.

## Outbound request safety

`packages/net-guard/src/safe-fetch.ts` is the single guarded path for HTTP(S) requests from M1:

- URL scheme must be http or https; credentials in URLs are refused; ports are restricted to 443 (and 80 only for
  explicit redirect validation where configured; M1 uses HTTPS).
- The hostname is resolved and every address is classified with `ipaddr.js`. Private, loopback, link-local, multicast,
  reserved, documentation and cloud metadata ranges are refused.
- The validated address is pinned through a custom undici connector lookup so a second DNS answer cannot rebind the
  connection.
- Redirects are followed manually, each hop re-validated, with a maximum redirect count.
- Response size is capped, decompression is bounded, and each request has a timeout.
- A per-host rate limiter (default 1 request/second), per-target HTTP quota (30), failure circuit breaker and retry helper
  apply.
- DNS queries in the M1 provider have a per-target budget (150) and a small TTL cache / retry policy.
- SMTP STARTTLS on MX hosts resolves the MX host, validates the address as public, connects to the pinned IP on port 25
  with a timeout, performs EHLO/STARTTLS, reads and validates the certificate, and never sends mail or credentials.

## Rules and scoring

- Rules are YAML data in `packages/m1-email-domain/rules/m1.rules.yaml` with `ruleVersion: M1-2026.12.1` and 44 rules.
- Scoring is in `rules/scoring.yaml` with version `score-2026.12.1`. The overall score starts at 100; each triggered rule
  subtracts its weight once. Grade bands: A >= 90, B >= 80, C >= 70, D >= 60, otherwise F.
- Each score includes drivers (what lowered the score), quick wins (top weighted findings with remediation), and
  framework mappings for NIS2, DORA, GDPR, EU AI Act, CRA and ISO/IEC 27001 Annex A references. Framework scores are
  explicitly reference-only and never claim conformance.
- If a rule set's `ruleVersion` differs from the audit's recorded version, the runner fails the audit and asks for a new
  audit rather than mixing rules. Every evidence entry also carries the rule version.

## Persistence and queues

- **JSON store** (`STORE_DRIVER=json`): in-memory maps persisted to a single file with atomic rename. Local development
  only; single instance.
- **Memory store**: tests and memory mode only.
- **PostgreSQL** (`STORE_DRIVER=postgres`): Drizzle schema with 13 tables, including audits, evidence entries, audit events,
  ownership verifications, suppressions, and forward-looking tables for users, workspaces, members, API keys, credits,
  subscriptions, abuse reports and blocklist overrides. SQL migration generated at `apps/api/drizzle/`. The API runs
  migrations at startup unless `AUTO_MIGRATE=false`.
- **Memory queue**: in-process FIFO with error callback. Used for local dev (`QUEUE_DRIVER=memory`) and tests; the API
  starts the runner inside its own process.
- **BullMQ** (`QUEUE_DRIVER=bullmq`, requires `REDIS_URL`): API enqueues jobs; the separate worker entry point
  (`pnpm --filter @vigil/api worker`) processes them. Both share the same image in Compose.

The PostgreSQL store, BullMQ queue and S3 artefact store are typechecked but were not run against real services in the
development environment.

## Web application

- Next.js App Router with Tailwind CSS, light/dark theme via `prefers-color-scheme`, no external fonts or assets.
- Landing page, `/audit` flow and `/verify` result view are the interactive parts; the landing page and opt-out page work
  without JavaScript.
- Next rewrites proxy `/api/:path*`, `/opt-out` and `/report/:id` to the API origin. The origin comes from
  `API_INTERNAL_URL` (default `http://127.0.0.1:3001`; baked into the Docker build as `http://api:3001`).
- API HTML responses are self-contained and served with a strict CSP that allows inline styles only, no scripts and no
  external resources. The API sets `nosniff`, `no-referrer`, `DENY` framing, a permissions policy and `no-store`.
- The Next app sets its own CSP and security headers. Because Next hydration needs inline scripts, the web CSP allows
  inline scripts for the app shell; API-rendered HTML keeps the stricter policy.

## Configuration

All configuration is environment based and validated with Zod in `packages/core/src/config.ts`. Invalid values raise
`ConfigError` and the processes exit with a JSON error record. Defaults are safe for local development. See `.env.example`
for the complete list, including placeholders that must be changed before launch.

## Key decisions

- **M1 and third parties:** the consent rule permits third-party due diligence for modules 3, 4 and 9 only. M1 is treated
  as restricted to owners and authorised assessors, and third-party basis receives `403 OWNERSHIP_REQUIRED`.
- **Report access:** Phase 1 has no accounts, so the audit UUID and verification token act as bearer secrets. The public
  verification API exposes ledger metadata only.
- **Verification idempotency:** verifying an already verified or completed audit returns the current audit if
  `verifiedAt` exists; token regeneration is allowed only while awaiting verification.
- **Verification tokens:** `vfw_` + 24 random bytes, valid for 72 hours. Plaintext is kept only while awaiting verification
  and cleared on success; a SHA-256 hash of the token is stored in the ownership record. Failed attempt counters reset
  after ten minutes or when a new token is generated.
- **Rule immutability per audit:** rule version changes fail queued audits instead of re-scoring with new rules.
- **No invented data sources:** Phase 1 only uses endpoints exercised in development (DNS, Cloudflare DoH JSON, IANA RDAP
  bootstrap and the registry RDAP servers it lists, target HTTPS pages, MX STARTTLS). Other modules and third-party
  datasets get adapter interfaces with mocks and TODOs in later phases.

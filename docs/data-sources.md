# Data-source register

This register lists every external source used by the code that exists today (Phase 0, Phase 1 and Phase 2). Later-phase
sources (CT logs, Shodan, Censys, OSV, CISA KEV, Exodus Privacy, sanctions lists, company registries, news APIs) are **not
implemented** and are not listed as active sources. When they are added, each must have an adapter interface,
caching, retries, quota tracking, graceful degradation and an entry in this register.

The operator must review terms, licences and rate limits before commercial launch. Notes marked "verify" are open items,
not confirmed permissions.

## Active sources (Phase 1, module M1)

| Source | What is read | Endpoint / method | Access and cost | Terms / licence notes | Limits in code |
| --- | --- | --- | --- | --- | --- |
| DNS resolver | TXT, MX, NS, CNAME, A, AAAA, CAA records for the target and related names | Standard DNS queries through `node:dns` `Resolver`; uses the system resolver or `DNS_SERVERS` | Public DNS; no API key | Standard DNS use; no zone transfers, no brute force | 150 DNS queries per audit; cache per audit; 2 retries with backoff; timeouts |
| Cloudflare DNS-over-HTTPS (JSON) | DNSSEC DS and DNSKEY records and the Authenticated Data flag; SERVFAIL means bogus | `https://cloudflare-dns.com/dns-query?name=<domain>&type=DS\|DNSKEY` with `accept: application/dns-json` | Public resolver; no API key | Verify Cloudflare DoH terms and rate limits for commercial use before launch. The endpoint is currently a constant; move it to provider configuration when a second provider is added. | 2 requests per audit (plus retries); goes through the guarded fetch (1 request/second/host, per-target HTTP quota, circuit breaker, timeout) |
| IANA RDAP bootstrap | Mapping of TLDs to registry RDAP base URLs | `https://data.iana.org/rdap/dns.json` | Public; no API key | IANA publishes the bootstrap file for RDAP clients; verify redistribution/usage notes | Cached in memory for 24 hours per process; guarded fetch; JSON size cap |
| Registry RDAP servers | Domain registration, expiry, last change, statuses and registrar for the target | Base URL selected from the IANA bootstrap, then `<base>/domain/<domain>` with `accept: application/rdap+json, application/json` | Public registry endpoints; no API key | Each registry has its own terms and rate limits; verify the registries you use in production | Uses the per-target HTTP quota (30) and 1 request/second/host limiter; 404 is treated as "not found"; other errors as "source unavailable" |
| Target HTTPS pages (MTA-STS, takeover fingerprints, ownership file) | MTA-STS policy body and headers; homepage content of a small set of takeover-fingerprint candidate hosts; verification file for ownership | `https://mta-sts.<domain>/.well-known/mta-sts.txt`; `https://<candidate>/` for configured takeover fingerprint hosts derived from observed CNAMEs; `https://<domain>/.well-known/vigilforwhat-verification.txt` | Public web pages; no login | Only ordinary GET requests; respect site terms. Phase 1 has no crawler and does not fetch `robots.txt` for these fixed single-resource requests. A crawler (for example M6) must implement robots.txt handling before it is added. | Guarded fetch: SSRF guard, pinned IP, redirect re-validation, 443 only for these HTTPS calls, 1 request/second/host, 30 HTTP requests per audit, 512 KiB response cap, 8 s timeout, circuit breaker |
| MX hosts (SMTP STARTTLS) | Reachability, EHLO capabilities, STARTTLS, TLS certificate chain and hostname validation | Direct TCP connect to the MX host on port 25 after resolving and validating the IP; EHLO, STARTTLS, TLS handshake, QUIT | Public mail servers; no credentials; no mail sent | Normal SMTP client behaviour. The EHLO name is the hostname of `CONTACT_URL`. Some hosts or networks block port 25; that is reported as "source unavailable". | At most 6 MX probes per audit; 5 s timeout per probe; SSRF-validated pinned IP; can be disabled with `ENABLE_SMTP_PROBE=false` |

### Ownership verification

- DNS TXT: TXT lookup at `_vigilforwhat.<domain>` for `vigilforwhat-verification=vfw_<token>` (or the bare token).
- File: guarded HTTPS GET of `https://<domain>/.well-known/vigilforwhat-verification.txt`; HTTP 200 and matching content
  (surrounding whitespace ignored).
- The observed response is recorded as an evidence entry (`OWNERSHIP` module). Only a SHA-256 hash of the token is kept in
  the ownership verification record. The plaintext token is cleared from the audit on success.

### Built-in reference data (not external services)

| File | Content | Versioning |
| --- | --- | --- |
| `packages/core/data/sensitive-targets.yaml` | First-line blocklist of government, military, critical-infrastructure and healthcare patterns | `sensitive-targets-2026-12-01` |
| `packages/m1-email-domain/rules/m1.rules.yaml` | 44 M1 rule definitions | `M1-2026.12.1` |
| `packages/m1-email-domain/rules/scoring.yaml` | Scoring weights, grade bands, quick-win count, disclaimer, framework notes | `score-2026.12.1` |
| `packages/m1-email-domain/data/takeover-fingerprints.yaml` | Known third-party "unclaimed resource" fingerprints | Data file with version metadata; never register or claim any resource |

## Phase 2 additions

| Source / processor | What is read or sent | Endpoint / method | Access, cost and limits | Terms / licence notes |
| --- | --- | --- | --- | --- |
| Target homepage (mini scan basic hygiene) | Four response headers (`strict-transport-security`, `content-security-policy`, `x-content-type-options`, `referrer-policy`) and a SHA-256 of the body from one HTTPS GET of `https://<domain>/` | Guarded GET through the M1 HTTP provider; same SSRF, port 443, timeout, per-host limiter and per-target quota as other HTTPS reads | Public page; no login; one GET per mini scan | Ordinary GET only; reported as informational `M2_BASIC` findings with weight 0. No crawler and no `robots.txt` handling in Phase 2. |
| Cloudflare Turnstile (optional CAPTCHA) | Server-side siteverify call for the mini scan token | `https://challenges.cloudflare.com/turnstile/v0/siteverify` (POST form) | Requires `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY`; 5 s timeout; no retry; single attempt per submitted token | Processor entry `cloudflare` in the legal source. Without keys: local signed arithmetic challenge in dev/test; mini scan disabled in production. Verify Cloudflare terms and data-processing agreement before launch. |
| Stripe Checkout and webhooks | Creates hosted Checkout Sessions (`price_data`); receives signed webhook events; stores purchase, customer email, payment/checkout IDs and credit ledger | Official `stripe` Node SDK for Checkout; raw-body signature verification for webhooks | Requires `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET`; webhook events are deduplicated by event ID; no card data touches the API | Processor entry `stripe` in the legal source. Prices and withdrawal version come from `packages/legal/data/source.yaml`. Verify Stripe terms, tax settings and data-processing agreement before launch. |
| Resend (optional email delivery) | Sends mini-scan-ready and credits-purchased emails | `https://api.resend.com/emails` (POST JSON) | Requires `RESEND_API_KEY` and `EMAIL_FROM`; 8 s timeout; one retry on 5xx; no email/token values logged | Processor entry `resend` in the legal source. Without a key: memory sender in dev/test, disabled sender in production. Most recent purchase emails include the bearer credit token; keep them transactional only. Verify Resend terms and data-processing agreement before launch. |

Built-in Phase 2 data: `apps/api/rules/basic-hygiene.rules.yaml` (`M2_BASIC`, rule version `M2-BASIC-2026.12.1`, five
weight-0 rules) and `packages/legal/data/source.yaml` (legal/pricing source, version `legal-2026.12.1`). Noto Sans
Regular/Bold font files are embedded in PDF reports under the SIL Open Font License (`apps/api/assets/fonts/OFL.txt`).

## Verification status

- Cloudflare DoH JSON and the IANA RDAP bootstrap were checked with live HTTP requests during development (for example,
  the DoH response carried `AD: true` for DS and DNSKEY on tested domains; the bootstrap file parsed into usable services).
- M1's real providers are covered by unit tests with recorded fixtures and transport seams. The full live M1 path was not
  exercised against a real domain during the final automated test run; CI uses fixtures only and never touches the live
  network.
- RDAP coverage and response shape vary by registry. Unknown TLDs and missing RDAP objects are reported as "source
  unavailable" or "not found" findings, never as clean results.

## Graceful degradation rule

Every provider returns a result type that distinguishes `{ok:true, data}` from `{ok:false, code, message}`. When a source
is unavailable, the module records a `M1-SOURCE-UNAVAILABLE` finding listing the checks that could not be completed. The
report prints those limitations. An unavailable source is never treated as "no findings".

## Not implemented (do not assume these exist)

- Certificate Transparency logs, passive DNS, Shodan, Censys (M2, Phase 3).
- OSV.dev, retire.js database, CISA KEV, public GitHub organisation scanning (M8, Phase 6).
- Exodus Privacy (M5, Phase 6).
- SBTi dashboard, CDP, EU Ecolabel, CSRD/ESRS reports (M6, Phase 7).
- Company registries (PRH/YTJ, Companies House, OpenCorporates), GLEIF, VIES, EU/OFAC/UN/UK sanctions lists, news APIs
  (M4, Phase 5).
- Stripe, Resend, magic-link auth, Turnstile/CAPTCHA (Phase 2 and later).

For each of these, add an adapter interface and a mock first. Do not invent endpoints or licences; verify them and record
the result in this register before shipping.

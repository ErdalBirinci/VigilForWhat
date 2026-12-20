# Data Protection Impact Assessment (DPIA) template

This is a template, not legal advice. Complete it before launching a new processing activity, especially before modules
that touch natural persons (M4 KYB beneficial owners, M9 monitoring, adverse media). Phase 1 data processing is described
below to start the record.

## 1. Processing activity

| Field | Entry |
| --- | --- |
| Activity | Passive email and domain security audit (module M1) |
| Controller | VigilForWhat operator (legal entity, address to be completed before launch) |
| Contact / DPO | To be completed before launch |
| Date / version | Template v0.1, aligned with Phase 1 (December 2026) |
| Review trigger | Before public launch, before adding accounts/payments, before any module touching natural persons |

## 2. Necessity and proportionality

- Purpose: provide the buyer with passive observations about a domain's public email and DNS configuration, with a
  tamper-evident report.
- Legal basis: to be confirmed by the operator (for example contract performance for the buyer, legitimate interests for
  security observations, consent where required). Not a legal determination.
- Data minimisation: only domain, basis declarations, verification proof and public technical observations are stored.
  No mailbox contents, no login-protected data, no personal profiles.
- Safeguards: ownership proof before checks, sensitive-target blocklist, opt-out, no exploitation, observation-only wording.

## 3. Categories of data subjects and personal data

| Category | Data | Source | Storage | Retention |
| --- | --- | --- | --- | --- |
| Buyer / requester | Domain, basis declaration, verification records (method, timestamp, proof hash, token hash), admin override reason if any | Buyer, DNS/HTTPS proof | Audit store, evidence ledger, events | Open: no automatic retention job in Phase 1. Production must set a retention period and deletion process before launch. |
| Domain owner / technical contacts | Domain registration data from RDAP (registrar name, dates, statuses), published DNS records, certificate subject/issuer | Public registries and target DNS | Evidence digests and raw artefacts in object storage | Open: same as above |
| Client IP address | Used transiently for in-memory rate limiting; not written to the audit store by Phase 1 code | HTTP request | Process memory only | Seconds to one hour, lost on restart |
| Admin | Actor label `admin`, override reason | Operator | Audit record and event | Same as audit |
| Natural persons (future M4/M9) | Beneficial owners, sanctions matches, adverse media headlines | Public official sources/APIs only | Not implemented | Must be defined before implementation |

Phase 1 does not intentionally store natural-person data from public sources. RDAP responses may contain registrar
contact details; phase 1 parser extracts only expiry, registration, last-change, statuses and registrar name. Review the
stored raw RDAP artefacts before launch and minimise or redact personal data if the registry includes it.

### Phase 2 processing additions

| Activity | Data | Recipients / processors | Retention in legal source |
| --- | --- | --- | --- |
| Free mini scan | Domain, basis declarations, ownership verification, optional notification email, homepage headers and body hash, M1 and `M2_BASIC` findings, CAPTCHA challenge ID/expiry (local dev/test) or Turnstile verification (production) | Cloudflare Turnstile (if configured), Resend (if email supplied and configured), hosting provider | Audit records 24 months; email delivery 6 months; technical logs 7 days; captcha challenges short-lived |
| Credit purchase | Pack, amount, currency, withdrawal acknowledgement and version, Stripe Checkout session / payment intent / customer / invoice IDs, Stripe customer email, credit account token hash, ledger entries, unlock records | Stripe, Resend if configured, hosting provider | Billing records 10 years; audit records 24 months; email delivery 6 months |
| Language preference | `vfw_lang` first-party strictly necessary cookie (`en` or `tr`, 12 months) | None | Cookie expires after 12 months |
| Legal/regulatory pages | No personal data beyond operator contact details and processor list | Hosting provider | Published from shared legal source; versioned |

Credit tokens are bearer capabilities and are stored only as hashes. The operator must replace all placeholder operator
details (`LEGAL_OPERATOR_*`) and confirm the legal basis, tax treatment, withdrawal flow and processor agreements before
launch. This template is not legal advice.

## 4. Data flows

1. Buyer submits domain and declarations over HTTPS to the API.
2. API performs DNS or HTTPS proof lookup and records the observation.
3. Worker queries DNS, DoH, RDAP, target HTTPS pages and MX hosts. Responses create evidence digests and raw artefacts.
4. Findings and reports are generated from evidence. Public verification exposes ledger metadata only (audit ID, domain,
   hashes, counts, rule versions, timestamps, errors).
5. Domain owners can request suppression on `/opt-out`; abuse reports go to `ABUSE_EMAIL`.

Processors and sub-processors (to be completed before launch):

| Processor | Service | Location | Safeguards |
| --- | --- | --- | --- |
| Hosting provider | API, worker, database, object storage | EU region intended (e.g. Fly.io EU and a managed Postgres/S3) | DPA, region pinning, access control |
| DNS/DoH/RDAP providers | Public lookup services | Global | No account, no personal data sent beyond queried domain; review terms |

## 5. Risk assessment

| Risk | Likelihood | Impact | Mitigations | Residual |
| --- | --- | --- | --- | --- |
| Unlawful audit of a non-consenting or sensitive target | Medium | High | Ownership proof, third-party refusal for M1, blocklist, opt-out, audit IDs unguessable | Operator must review override requests and abuse reports |
| Leak of audit ID or verification token | Medium | Medium | Random values, expiry, token cleared after use, token hash stored, no findings on public verify | No accounts in Phase 1; add auth and access control |
| Personal data in RDAP artefacts or logs | Low | Medium | Parser extracts only registration metadata; logs exclude payloads; retention to be defined | Review raw artefacts and set retention before launch |
| Outbound requests reaching internal systems | Low | High | SSRF guard, pinned IPs, redirect validation, port allow-list, blocklist | Covered by tests; monitor outbound logs |
| Report tampering or repudiation | Low | High | Hash chain, seal, public verify, rule version printed | No external trust anchor yet; backup store and artefacts |
| Excessive retention | Medium | Medium | None automated in Phase 1 | Add retention schedule, deletion endpoint and backup expiry before launch |

## 6. Data subject rights

- Access, rectification, erasure: provide a contact point (to be completed) and a documented procedure. Opt-out suppresses
  future audits; a deletion endpoint and retention job must be added before production. Deletion must cover audit store,
  evidence entries, artefacts, events and backups, and must keep a suppression record if needed to honour opt-out.
- Objection: domain owners can use `/opt-out` and the abuse mailbox.
- Public verification metadata and sealed reports: consider what can be removed without invalidating existing seals; document
  the policy before launch.

## 7. Retention schedule (to be completed before launch)

| Data | Proposed period | Owner | Deletion mechanism |
| --- | --- | --- | --- |
| Audit records, findings and reports | To be decided (for example 12 months) | Operator | Not implemented in Phase 1 |
| Evidence digests and raw artefacts | Same as audit, or longer if needed to verify sealed reports | Operator | Not implemented in Phase 1 |
| Ownership verification records | Same as audit | Operator | Not implemented in Phase 1 |
| Suppression list | Until the domain owner withdraws the opt-out | Operator | Manual process in Phase 1 |
| Application logs | Short (for example 30 days) | Operator | Deployment configuration |
| Backups | Defined backup retention | Operator | Backup policy |

## 8. Sign-off

| Role | Name | Date | Decision |
| --- | --- | --- | --- |
| Product owner | | | |
| Security lead | | | |
| Data protection adviser | | | |

## 9. Open items carried from Phase 1

- [ ] Set legal entity, contact and DPO details.
- [ ] Confirm legal bases, privacy notice, cookie policy, terms and acceptable-use policy (Phase 2 legal pages generator).
- [ ] Define and implement retention, deletion endpoint and backup expiry.
- [ ] Review raw RDAP artefacts for personal data and minimise.
- [ ] Add accounts/access control before handling buyer-specific reports at scale.
- [ ] Complete a DPIA for M4 (KYB, sanctions, adverse media) and M9 (monitoring, takedown evidence) before Phase 5/4.
- [ ] Confirm processor agreements and EU region hosting before launch.

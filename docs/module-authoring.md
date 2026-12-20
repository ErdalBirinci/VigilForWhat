# Module authoring guide

This guide explains how to add a rule to an existing module and how to add a new module (M2–M9) in later phases.

## Module contract

Every module implements `AuditModule<TContext>` from `@vigil/core`:

```ts
export interface AuditModule<TContext> {
  id: string;                 // e.g. "M1"
  version: string;            // module code version, printed on reports
  requiredInputs: string[];   // e.g. ["domain"]
  rules: RuleSet;             // loaded versioned rule data
  run(context: TContext): Promise<Finding[]>;
}
```

M1's implementation is in `packages/m1-email-domain/src/module.ts`. `run` builds a run context, runs the checks in a fixed
order, records evidence through `context.recordEvidence`, converts fired rules into `Finding` objects and finalises the
run (including a source-unavailable finding when needed).

### Findings are observations

Write every finding message as an observation, for example:

> We observed that the domain publishes no DMARC record at `_dmarc.example.com` at 2026-12-20 10:00 UTC from the public
> DNS resolver.

Never write "the company violates law Y" or "the company is non-compliant". Each finding carries:

- `ruleId`, `title`, `severity`, `confidence` (`high` | `medium` | `low`)
- `automated: true`
- `needsHumanVerification` (takeover candidates, certificate issues and other items that need a person to confirm)
- `asset`, `observedAt`, `source`, `evidenceIds`, `message`, `remediation`, `references`

References are to framework topics only (NIS2, DORA, GDPR, EU AI Act, CRA, ISO 27001 Annex A reference only). They are not
legal conclusions or certifications.

## Rule data format

Rules are data, not code. M1 lives in `packages/m1-email-domain/rules/m1.rules.yaml`:

```yaml
schemaVersion: 1
moduleId: M1
moduleVersion: "1.0.0"
title: Email and domain security
ruleVersion: M1-2026.12.1
rules:
  - id: M1-DMARC-MISSING
    title: No DMARC record was found
    description: Checks for a DMARC TXT record at _dmarc.<domain>.
    severity: high
    weight: 12
    confidence: high
    needsHumanVerification: false
    remediation: Publish a DMARC record at _dmarc.<domain> starting with p=none and a reporting address, then move to quarantine or reject.
    references:
      - framework: NIS2
        clause: Art. 21(2)(d)
      - framework: DORA
        clause: Art. 28
    tags: [email, dmarc]
```

Guidelines:

- Rule ids are uppercase with hyphens, for example `M1-DKIM-MISSING`.
- Weights are numbers from 0 to 100. Scoring subtracts a rule's weight once, no matter how many findings it produces.
- Severity must be `critical`, `high`, `medium`, `low` or `info`.
- Every rule needs at least one reference.
- Quote scalars that contain `: ` so YAML stays valid.
- Keep wording neutral and observational. Say "not found among common selectors", never "absent", when coverage is partial.
- When a source is unavailable, emit the module's source-unavailable rule (M1 uses `M1-SOURCE-UNAVAILABLE`) with a reason;
  do not emit "no issue found".

### Changing rules and versioning

- To add or change a rule, edit the YAML and bump `ruleVersion` (and `moduleVersion` when module code changes).
- Update the scoring config version in `rules/scoring.yaml` when weights or grading change.
- Every report and evidence entry prints the rule version. A queued audit whose rule version no longer matches the loaded
  rule set fails with "The rule set changed after this audit was created. Start a new audit."
- Run the module and API tests after any rule change; fixture-based expected counts and scores may need updating.

## Adding a rule to a module

1. Add the rule definition to the module's rules YAML. Bump `ruleVersion`.
2. Add or update the check in `packages/<module>/src/checks/`.
3. Record evidence for the observation with `run.recordEvidence({source, request, response, artifacts})` and pass the
   returned entry id into the finding draft's `evidenceIds`.
4. Use the shared rate limiter, quota, retry, cache and SSRF guard adapters for every outbound call. Do not call
   `fetch`, `node:dns`, `net` or `tls` directly from a check.
5. Add a fixture to `test/fixtures/` that reproduces the observation. Fixtures must not require live network access.
6. Add unit tests for the parser/check, and update the module fixture test for the new expected finding count and score.
7. Run `pnpm typecheck` and `pnpm test` for the affected packages.

## Adding a new module (M2–M9 outline)

Later phases add one workspace package per module, for example `packages/m2-attack-surface`, with this layout:

```
packages/m2-attack-surface/
  package.json
  rules/m2.rules.yaml
  rules/scoring.yaml          (if the module has its own scoring; otherwise reuse the shared scoring)
  data/                       (fingerprints, reference data with "as of" dates)
  src/
    types.ts                  (context, provider interfaces, source results)
    providers/real.ts         (live adapters behind interfaces)
    providers/mock.ts         (or fixtures in test/)
    checks/
    parsers/
    module.ts                 (createM2Module)
    index.ts
  test/
    fixtures/
    parsers.test.ts
    module.test.ts
```

Steps:

1. **Define the provider interfaces** for each external source. Return a discriminated result such as
   `{ok:true, data} | {ok:false, code, message}` so unavailable sources cannot be confused with empty results.
2. **Implement adapters** with caching, retry with backoff, quota tracking and graceful degradation. Use `@vigil/net-guard`
   for HTTP and IP safety. Never invent or hard-code an endpoint that has not been verified; use a mock and a TODO with
   the real source name when access or terms are unconfirmed. Register the source in `docs/data-sources.md`.
3. **Write the rule YAML** with rule version metadata and references, and get it validated by `parseRuleSet`.
4. **Implement `run(context)`** with a fixed order of checks, evidence recording, finding validation and source-unavailable
   handling. Use the module id consistently: M1 uses `M1`, and ownership entries use `OWNERSHIP`.
5. **Add an isolated worker**: in production each module runs in an isolated worker service with per-job timeouts, memory
   limits and egress allow-listing. In Phase 1 M1 runs inside the single worker process with a job timeout; Phase 3+
   should add a per-module worker entry point and queue selection.
6. **Wire the API**: extend the module allow-list in validation, make the runner able to select modules and scoring configs,
   and enforce the consent model. Modules 3, 4 and 9 may be allowed for third-party due diligence; module 8 and module 2
   checks that touch the buyer's own assets need verified ownership. Document the decision before implementing.
7. **Extend stores if needed**: add Drizzle schema changes, generate a migration with
   `pnpm --filter @vigil/api db:generate`, and update both memory and PostgreSQL stores.
8. **Tests to add**: parser tests, rule tests, scoring tests, fixture module tests without live network, API integration
   tests, and security tests for any new outbound path (SSRF, redirect, rate limit).
9. **Documentation**: update the data-source register, architecture, threat model, DPIA template if personal data is
   involved, and CHANGELOG.

## Testing without live network

- `packages/m1-email-domain/test/helpers/fixture-providers.ts` builds deterministic providers from JSON fixtures.
- `apps/api/test/helpers.ts` loads the same fixtures and injects fixture-based verification providers into `buildApp`.
- API tests use a fixed clock, memory store, memory artefact store and memory queue, so they never touch the network or the
  local `.data` directory.
- Integration tests must always use fixtures. Live checks are manual and never part of CI.

## Personal data and secret handling

- Never store full secrets. If a future module finds a credential-like string in a public repository, record only the
  repository, path, commit, secret type and a masked fingerprint (first 4 and last 2 characters at most). Never use or test
  it. Show a rotate/notify recommendation. This is module M8 (Phase 6) and has no implementation yet.
- Modules touching natural persons (M4 KYB, M9 monitoring, adverse media) must minimise data, define retention, and expose a
  deletion path. Update the DPIA template before shipping them.
- Logs must not contain personal data, raw secrets, tokens or full URLs with query strings. Use structured fields such as
  `auditId`, `moduleId`, `findingCount`, `durationMs`, `errorName` only.

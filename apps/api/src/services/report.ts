import { createTranslator, formatDateTime, resolveLocale } from '@vigil/i18n';
import type { AuditRecord, EvidenceEntry, Finding, Severity } from '@vigil/core';
import { escapeHtml } from '../lib/security';

export interface ReportOptions {
  verifyUrl: string;
  locale?: string | null;
  qrDataUrl?: string;
}

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const REPORT_CSS = `
:root { color-scheme: light; --bg:#f4f8ff; --card:rgba(255,255,255,.9); --ink:#0b1b2b; --muted:#53657a; --line:rgba(203,213,225,.75); --brand:#0f766e; --badge-ink:#ffffff; --critical:#9f1239; --high:#c2410c; --medium:#b45309; --low:#0369a1; --info:#475569; --soft:rgba(241,247,255,.85); --shadow: 0 28px 58px -38px rgba(20,57,102,.36), 0 10px 24px -20px rgba(20,57,102,.2); }
* { box-sizing: border-box; }
body { margin:0; color:var(--ink); line-height:1.6; -webkit-print-color-adjust: exact; print-color-adjust: exact; font-family: 'Segoe UI Variable Display', 'Segoe UI', system-ui, -apple-system, Roboto, Arial, sans-serif; background: radial-gradient(900px 520px at 88% -10%, rgba(125,211,252,.36), transparent 62%), radial-gradient(800px 520px at -6% 12%, rgba(167,243,208,.4), transparent 60%), linear-gradient(180deg,#f9fcff 0%,#f2f7ff 48%,#f8fbff 100%); background-attachment: fixed; }
main { max-width: 1080px; margin: 0 auto; padding: 34px 20px 64px; }
a { color: var(--brand); font-weight:600; text-underline-offset:3px; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.86em; word-break: break-word; }
h1, h2, h3, h4 { line-height:1.25; color:#0b1b2b; }
h1 { font-size: clamp(2rem, 4.6vw, 2.7rem); margin: 12px 0 6px; letter-spacing:-.035em; font-weight:850; }
h2 { font-size: 1.35rem; margin: 0 0 12px; letter-spacing:-.02em; font-weight:800; }
h3 { font-size: 1.08rem; margin: 0 0 8px; display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
h4 { font-size: 0.93rem; margin: 14px 0 4px; }
header { position:relative; border-radius: 26px; padding: 28px 30px; margin-bottom: 18px; background: linear-gradient(150deg, rgba(255,255,255,.96), rgba(240,249,255,.88)); border:1px solid rgba(255,255,255,.95); box-shadow: inset 0 1px 0 #fff, var(--shadow); }
section { position:relative; background: linear-gradient(150deg, rgba(255,255,255,.94), rgba(255,255,255,.72)); border:1px solid rgba(255,255,255,.92); border-radius: 24px; padding: 24px 26px; margin-top: 18px; box-shadow: inset 0 1px 0 rgba(255,255,255,.95), var(--shadow); }
.eyebrow { display:inline-flex; align-items:center; margin:0; padding:6px 12px; border-radius:999px; border:1px solid rgba(16,185,129,.26); background:linear-gradient(135deg,#ecfdf5,#f0f9ff); color:#047857; text-transform: uppercase; letter-spacing: .11em; font-size: .68rem; font-weight:800; line-height:1.2; box-shadow: inset 0 1px 0 #fff, 0 8px 18px -12px rgba(5,150,105,.5); }
.domain { font-size: 1.2rem; font-weight: 700; margin: 2px 0 0; color:#0f766e; }
.meta { color: var(--muted); margin: 6px 0 0; font-size: .88rem; }
.cards { display:grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
.card { background: linear-gradient(160deg,#ffffff,#f3f8ff); border:1px solid rgba(255,255,255,.95); border-radius: 16px; padding: 16px; box-shadow: inset 0 1px 0 #fff, 0 18px 32px -26px rgba(20,57,102,.38); }
.score-card { background: linear-gradient(150deg,#ecfdf5,#eff6ff); border-color: rgba(110,231,183,.8); }
.card-label { margin:0; color: var(--muted); font-size:.72rem; text-transform:uppercase; letter-spacing:.08em; font-weight:800; }
.card-value { margin:5px 0 0; font-size:1.9rem; font-weight:850; letter-spacing:-.03em; }
.card-value.small { font-size:1.1rem; padding-top:8px; letter-spacing:0; }
.card-note { margin:5px 0 0; font-size:.83rem; color: var(--muted); }
.score { margin: 2px 0 0; }
.score-value { font-size: 2.4rem; font-weight: 850; letter-spacing:-.04em; color:#0f766e; }
.score-max { color: var(--muted); font-size: 1rem; }
.grade { margin: 0; font-weight: 750; }
.badge { display:inline-block; border-radius: 999px; padding: 2px 9px; font-size:.7rem; text-transform:uppercase; letter-spacing:.05em; font-weight:800; color: var(--badge-ink); background: var(--info); box-shadow: inset 0 1px 0 rgba(255,255,255,.35); }
.badge-critical { background: var(--critical); } .badge-high { background: var(--high); } .badge-medium { background: var(--medium); } .badge-low { background: var(--low); } .badge-info { background: var(--info); }
.finding { border:1px solid rgba(203,213,225,.7); border-left: 5px solid var(--info); border-radius: 16px; padding: 18px 20px; margin-top: 14px; background: linear-gradient(150deg,#ffffff,#f9fbff); box-shadow: inset 0 1px 0 #fff, 0 16px 30px -26px rgba(20,57,102,.35); }
.finding.sev-critical { border-left-color: var(--critical); } .finding.sev-high { border-left-color: var(--high); } .finding.sev-medium { border-left-color: var(--medium); } .finding.sev-low { border-left-color: var(--low); }
.message { margin: 0 0 10px; }
.facts { display:grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px 16px; margin: 0 0 8px; }
.finding .facts { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.facts div { min-width:0; } .facts dt { font-size:.7rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); font-weight:800; } .facts dd { margin:0; overflow-wrap:anywhere; }
.refs { margin: 4px 0 8px; padding-left: 20px; }
.evidence { color: var(--muted); font-size:.84rem; margin: 8px 0 0; overflow-wrap:anywhere; }
.muted { color: var(--muted); }
.drivers, .quick-wins { padding-left: 20px; margin: 8px 0 0; } .drivers li, .quick-wins li { margin-top: 6px; }
.penalty { font-weight: 800; color: var(--high); }
p { margin: 9px 0; }
ul.plain { margin: 6px 0 0; padding-left: 20px; } ul.plain li { margin-top: 5px; }
.table-wrap { overflow-x: auto; margin-top: 10px; border:1px solid rgba(203,213,225,.6); border-radius: 14px; background: rgba(255,255,255,.7); }
table { width:100%; border-collapse: collapse; font-size: .86rem; }
caption { text-align:left; color: var(--muted); padding: 10px 12px 6px; }
th, td { text-align:left; vertical-align: top; padding: 9px 11px; border-bottom: 1px solid rgba(203,213,225,.55); }
tbody tr:last-child td, tbody tr:last-child th { border-bottom: 0; }
thead th { font-size:.7rem; text-transform:uppercase; letter-spacing:.06em; color: var(--muted); background: rgba(241,247,255,.8); }
tbody th { font-weight: 650; }
.empty { padding: 8px 0; }
.hash { overflow-wrap:anywhere; word-break: break-all; font-size: .85rem; background: linear-gradient(180deg,#f8fafc,#eff6ff); border:1px solid rgba(203,213,225,.7); border-radius: 14px; padding: 12px 14px; box-shadow: inset 0 1px 3px rgba(15,23,42,.05); }
.disclaimer { border:1px solid rgba(110,231,183,.6); border-left: 4px solid var(--brand); padding: 10px 14px; background: linear-gradient(145deg,#ecfdf5,#f0f9ff); border-radius: 4px 14px 14px 4px; }
.verify { background: linear-gradient(150deg,#ecfdf5,#eff6ff); border-color: rgba(110,231,183,.7); }
.qr { margin: 14px 0 0; padding: 12px; border-radius: 14px; background: #fff; border: 1px solid rgba(203,213,225,.7); display: inline-flex; flex-direction: column; align-items: center; gap: 6px; }
.qr img { display: block; width: 168px; height: 168px; }
.qr figcaption { font-size: .8rem; color: var(--muted); }
footer { margin-top: 24px; color: var(--muted); font-size: .82rem; text-align:center; padding: 0 12px; }
footer p { overflow-wrap: anywhere; }
@media (max-width: 800px) and (min-width: 521px) { .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 600px) { main { padding: 22px 14px 48px; } header { padding: 22px 20px; border-radius: 22px; } section { padding: 20px; border-radius: 20px; } .facts, .finding .facts { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@page { size: A4; margin: 12mm; }
@media print {
  :root { --card:#fff; --soft:#fff; --shadow:none; --muted:#475569; }
  html, body { background: #fff !important; color: #000; }
  main { max-width: none; padding: 0; }
  a { color: #000; }
  header, section { box-shadow:none; background:#fff; border-color:#cbd5e1; border-radius: 14px; padding: 18px 20px; margin-top: 14px; break-inside: auto; }
  header { margin-bottom: 0; }
  h1 { font-size: 1.9rem; }
  h2 { font-size: 1.2rem; margin-bottom: 8px; }
  h3 { font-size: 1rem; }
  h4 { font-size: .84rem; }
  h2, h3, h4 { break-after: avoid-page; }
  .eyebrow, .card, .disclaimer, .hash, .qr, .finding, .table-wrap { box-shadow:none; }
  .eyebrow { background:#fff; border-color:#a7f3d0; }
  .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .card { background:#fff; border-color:#cbd5e1; break-inside: avoid; padding: 12px 14px; }
  .score-card { background:#fff; border-color:#6ee7b7; }
  .facts { grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px 12px; }
  .finding .facts { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .disclaimer { background:#fff; border-color:#a7f3d0; }
  .finding { background:#fff; border-color:#cbd5e1; break-inside: avoid-page; padding: 14px 16px; margin-top: 10px; }
  .table-wrap { overflow: visible; background:#fff; border-color:#cbd5e1; }
  table { font-size: .72rem; }
  caption { padding: 8px 8px 4px; }
  th, td { padding: 6px 7px; }
  thead { display: table-header-group; }
  thead th { background:#f1f5f9; color:#000; }
  section[aria-labelledby="evidence-heading"] td code { white-space: nowrap; }
  tr { break-inside: avoid-page; }
  .verify { background:#fff; border-color:#a7f3d0; }
  .hash { background:#f8fafc; border-color:#cbd5e1; }
  .qr { background:#fff; border-color:#cbd5e1; break-inside: avoid; }
  footer { margin-top: 16px; }
}
`;

/** Self-contained HTML report in the selected locale. It has no scripts and no external assets. */
export function renderReportHtml(audit: AuditRecord, entries: EvidenceEntry[], options: ReportOptions): string {
  if (audit.status !== 'completed' || !audit.seal || !audit.score) {
    throw new Error('A report can only be rendered for a completed, sealed audit');
  }
  const locale = resolveLocale(options.locale ?? audit.locale);
  const t = createTranslator(locale).t;
  const seal = audit.seal;
  const score = audit.score;
  const findings = audit.findings ?? [];
  const sortedFindings = [...findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.ruleId.localeCompare(b.ruleId),
  );
  const sortedEntries = [...entries].sort((a, b) => a.sequence - b.sequence);
  const counts = Object.fromEntries(
    SEVERITY_ORDER.map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length]),
  ) as Record<Severity, number>;
  const sources = [...new Set(sortedEntries.map((entry) => entry.source))].sort();
  const limitationFinding = findings.find((finding) => finding.ruleId === 'M1-SOURCE-UNAVAILABLE');
  const limitations =
    (limitationFinding?.details?.limitations as Array<{ check: string; reason: string }> | undefined) ??
    (limitationFinding ? [{ check: 'Source unavailable', reason: limitationFinding.message }] : []);
  const verification = audit.verification;
  const verifyUrl = options.verifyUrl;

  const severityLabels: Record<Severity, string> = {
    critical: t('report.severityCritical'),
    high: t('report.severityHigh'),
    medium: t('report.severityMedium'),
    low: t('report.severityLow'),
    info: t('report.severityInfo'),
  };
  const confidenceLabels: Record<string, string> = {
    high: t('report.confidenceHigh'),
    medium: t('report.confidenceMedium'),
    low: t('report.confidenceLow'),
  };
  const basisLabel =
    audit.basis === 'owner'
      ? t('report.basisOwner')
      : audit.basis === 'authorised'
        ? t('report.basisAuthorised')
        : t('report.basisThirdParty');
  const methodLabel =
    verification.method === 'dns_txt'
      ? t('report.methodDns')
      : verification.method === 'well_known_file'
        ? t('report.methodFile')
        : (verification.method ?? t('report.notRecorded'));
  const dateLabel = (value: string | undefined): string =>
    value ? formatDateTime(value, locale) : t('report.notRecorded');

  const renderFinding = (finding: Finding): string => {
    const severity = severityLabels[finding.severity];
    const references = finding.references
      .map(
        (reference) =>
          `<li><strong>${escapeHtml(reference.framework)}</strong> ${escapeHtml(reference.clause)}${reference.note ? ` — ${escapeHtml(reference.note)}` : ''}</li>`,
      )
      .join('');
    const evidenceIds = finding.evidenceIds.map((id) => `<code>${escapeHtml(id)}</code>`).join(', ');
    return `
    <article class="finding sev-${finding.severity}" aria-label="${escapeHtml(finding.title)}">
      <h3><span class="badge badge-${finding.severity}">${escapeHtml(severity)}</span> ${escapeHtml(finding.title)}</h3>
      <p class="message">${escapeHtml(finding.message)}</p>
      <dl class="facts">
        <div><dt>${escapeHtml(t('report.rule'))}</dt><dd><code>${escapeHtml(finding.ruleId)}</code></dd></div>
        <div><dt>${escapeHtml(t('report.asset'))}</dt><dd>${escapeHtml(finding.asset)}</dd></div>
        <div><dt>${escapeHtml(t('report.source'))}</dt><dd>${escapeHtml(finding.source)}</dd></div>
        <div><dt>${escapeHtml(t('report.observedAt'))}</dt><dd>${escapeHtml(dateLabel(finding.observedAt))}</dd></div>
        <div><dt>${escapeHtml(t('report.confidence'))}</dt><dd>${escapeHtml(confidenceLabels[finding.confidence] ?? finding.confidence)}</dd></div>
        <div><dt>${escapeHtml(t('report.reviewStatus'))}</dt><dd>${escapeHtml(
          finding.needsHumanVerification ? t('report.needsHumanVerification') : t('report.automatedObservation'),
        )}</dd></div>
      </dl>
      <h4>${escapeHtml(t('report.remediation'))}</h4>
      <p>${escapeHtml(finding.remediation)}</p>
      <h4>${escapeHtml(t('report.referencesHeading'))}</h4>
      <ul class="refs">${references}</ul>
      <p class="evidence">${escapeHtml(t('report.evidenceEntriesLabel'))}: ${evidenceIds || escapeHtml(t('report.none'))}</p>
    </article>`;
  };

  const renderEvidenceRow = (entry: EvidenceEntry): string => {
    const artifacts =
      entry.artifacts.length === 0
        ? '—'
        : entry.artifacts
            .map(
              (artifact) =>
                `${escapeHtml(artifact.name)}<br><code title="${escapeHtml(artifact.hash)}">${escapeHtml(artifact.hash.slice(0, 12))}${artifact.hash.length > 12 ? '…' : ''}</code>`,
            )
            .join('<br>');
    const short = (value: string) => `${escapeHtml(value.slice(0, 12))}${value.length > 12 ? '…' : ''}`;
    return `
      <tr>
        <td>${entry.sequence}</td>
        <td>${escapeHtml(dateLabel(entry.timestamp))}</td>
        <td>${escapeHtml(entry.module)}</td>
        <td>${escapeHtml(entry.source)}</td>
        <td><code title="${escapeHtml(entry.requestDigest)}">${short(entry.requestDigest)}</code></td>
        <td><code title="${escapeHtml(entry.responseDigest)}">${short(entry.responseDigest)}</code></td>
        <td>${artifacts}</td>
        <td><code title="${escapeHtml(entry.previousHash)}">${short(entry.previousHash)}</code></td>
        <td><code title="${escapeHtml(entry.entryHash)}">${short(entry.entryHash)}</code></td>
      </tr>`;
  };

  const summaryCards = `
    <div class="cards">
      <div class="card score-card">
        <p class="card-label">${escapeHtml(t('report.overallScore'))}</p>
        <p class="score"><span class="score-value">${score.overall}</span><span class="score-max">/100</span></p>
        <p class="grade">${escapeHtml(t('report.grade', { grade: score.grade }))}</p>
      </div>
      <div class="card"><p class="card-label">${escapeHtml(t('report.findings'))}</p><p class="card-value">${findings.length}</p><p class="card-note">${escapeHtml(
        t('report.findingsBreakdown', counts as unknown as Record<string, number>),
      )}</p></div>
      <div class="card"><p class="card-label">${escapeHtml(t('report.evidenceEntries'))}</p><p class="card-value">${sortedEntries.length}</p><p class="card-note">${escapeHtml(
        t('report.hashChainedAndSealed'),
      )}</p></div>
      <div class="card"><p class="card-label">${escapeHtml(t('report.ruleVersion'))}</p><p class="card-value small">${escapeHtml(seal.ruleVersion)}</p><p class="card-note">${escapeHtml(
        t('report.scoring', { version: score.scoringVersion }),
      )}</p></div>
    </div>`;

  const drivers =
    score.drivers.length === 0
      ? `<p>${escapeHtml(t('report.noFindingsSummary'))}</p>`
      : `<ul class="drivers">${score.drivers
          .map(
            (driver) =>
              `<li>${escapeHtml(
                t('report.driverLine', {
                  ruleId: driver.ruleId,
                  title: driver.title,
                  penalty: driver.penalty,
                  findingCount: driver.findingCount,
                }),
              )}</li>`,
          )
          .join('')}</ul>`;

  const quickWins =
    score.quickWins.length === 0
      ? `<p>${escapeHtml(t('report.noWeightedFindings'))}</p>`
      : `<ol class="quick-wins">${score.quickWins
          .map(
            (win) =>
              `<li>${escapeHtml(
                t('report.quickWinLine', {
                  ruleId: win.ruleId,
                  title: win.title,
                  penalty: win.penalty,
                  remediation: win.remediation,
                }),
              )}</li>`,
          )
          .join('')}</ol>`;

  const frameworkRows = score.frameworks
    .map(
      (framework) =>
        `<tr><th scope="row">${escapeHtml(framework.label)}</th><td>${framework.score}</td><td>${framework.penalty}</td><td>${framework.mappedRuleCount}</td><td>${framework.findingCount}</td><td>${escapeHtml(framework.note)}</td></tr>`,
    )
    .join('');

  const findingSections =
    sortedFindings.length === 0
      ? `<p class="empty">${escapeHtml(t('report.noFindingsObserved'))}</p>`
      : sortedFindings.map(renderFinding).join('\n');

  const limitationItems = limitations
    .map((item) => `<li><strong>${escapeHtml(item.check)}</strong>: ${escapeHtml(item.reason)}</li>`)
    .join('');

  const qrHtml = options.qrDataUrl
    ? `<figure class="qr"><img src="${escapeHtml(options.qrDataUrl)}" width="168" height="168" alt="${escapeHtml(t('report.qrCaption'))}"><figcaption>${escapeHtml(t('report.qrCaption'))}</figcaption></figure>`
    : '';

  return `<!doctype html>
<html lang="${locale}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>${escapeHtml(t('report.htmlTitle'))} — ${escapeHtml(audit.domain)}</title>
  <style>${REPORT_CSS}</style>
</head>
<body>
<main id="main">
  <header>
    <p class="eyebrow">${escapeHtml(t('report.eyebrow'))}</p>
    <h1>${escapeHtml(t('report.htmlTitle'))}</h1>
    <p class="domain">${escapeHtml(audit.domain)}</p>
    <p class="meta">${escapeHtml(t('report.auditId'))} <code>${escapeHtml(audit.id)}</code> · ${escapeHtml(t('report.sealedAt'))} ${escapeHtml(
      dateLabel(seal.sealedAt),
    )} · ${escapeHtml(t('report.moduleVersion'))} ${escapeHtml(audit.moduleVersion ?? '')}</p>
  </header>

  <section aria-labelledby="summary-heading">
    <h2 id="summary-heading">${escapeHtml(t('report.executiveSummary'))}</h2>
    ${summaryCards}
    <p class="disclaimer">${escapeHtml(score.disclaimer)}</p>
    ${audit.product === 'mini' ? `<p class="muted">${escapeHtml(t('report.hygieneNote'))}</p>` : ''}
    <h3>${escapeHtml(t('report.whatLowered'))}</h3>
    ${drivers}
    <h3>${escapeHtml(t('report.quickestWins'))}</h3>
    ${quickWins}
  </section>

  <section aria-labelledby="scope-heading">
    <h2 id="scope-heading">${escapeHtml(t('report.scopeAndMethod'))}</h2>
    <dl class="facts">
      <div><dt>${escapeHtml(t('report.target'))}</dt><dd>${escapeHtml(audit.domain)}</dd></div>
      <div><dt>${escapeHtml(t('report.basisDeclared'))}</dt><dd>${escapeHtml(basisLabel)}</dd></div>
      <div><dt>${escapeHtml(t('report.ownershipVerification'))}</dt><dd>${escapeHtml(methodLabel)}</dd></div>
      <div><dt>${escapeHtml(t('report.verifiedAt'))}</dt><dd>${escapeHtml(dateLabel(verification.verifiedAt))}</dd></div>
      <div><dt>${escapeHtml(t('report.module'))}</dt><dd>${escapeHtml(t('report.moduleLine', { version: audit.moduleVersion ?? 'unknown' }))}</dd></div>
      <div><dt>${escapeHtml(t('report.ruleVersion'))}</dt><dd><code>${escapeHtml(seal.ruleVersion)}</code></dd></div>
      ${
        audit.hygieneRuleVersion
          ? `<div><dt>${escapeHtml(t('report.hygieneRuleVersion'))}</dt><dd><code>${escapeHtml(audit.hygieneRuleVersion)}</code></dd></div>`
          : ''
      }
      <div><dt>${escapeHtml(t('report.scoringVersion'))}</dt><dd><code>${escapeHtml(score.scoringVersion)}</code></dd></div>
      <div><dt>${escapeHtml(t('report.completedAt'))}</dt><dd>${escapeHtml(dateLabel(audit.completedAt))}</dd></div>
    </dl>
    ${
      audit.override
        ? `<p class="disclaimer">${escapeHtml(t('report.overrideApplied', { reason: audit.override.reason, at: dateLabel(audit.override.at) }))}</p>`
        : ''
    }
    <p>${escapeHtml(t('report.scopeParagraph'))}</p>
    <p><strong>${escapeHtml(t('report.sourcesObserved'))}</strong> ${escapeHtml(sources.join(', ') || t('report.none'))}.</p>
  </section>

  <section aria-labelledby="limits-heading">
    <h2 id="limits-heading">${escapeHtml(t('report.limitationsHeading'))}</h2>
    <ul class="plain">
      <li>${escapeHtml(t('report.limit1'))}</li>
      <li>${escapeHtml(t('report.limit2'))}</li>
      <li>${escapeHtml(t('report.limit3'))}</li>
      <li>${escapeHtml(t('report.limit4'))}</li>
      <li>${escapeHtml(t('report.limit5'))}</li>
      <li>${escapeHtml(t('report.limit6'))}</li>
      <li>${escapeHtml(t('report.limit7'))}</li>
    </ul>
    ${
      limitations.length > 0
        ? `<h3>${escapeHtml(t('report.unfinishedHeading'))}</h3><ul class="plain">${limitationItems}</ul>`
        : `<p><strong>${escapeHtml(t('report.allSourcesOk'))}</strong></p>`
    }
  </section>

  <section aria-labelledby="findings-heading">
    <h2 id="findings-heading">${escapeHtml(t('report.findingsBySeverity'))}</h2>
    <p class="muted">${escapeHtml(t('report.rulesInEnglishNote'))}</p>
    ${findingSections}
  </section>

  <section aria-labelledby="frameworks-heading">
    <h2 id="frameworks-heading">${escapeHtml(t('report.frameworkHeading'))}</h2>
    <p>${escapeHtml(t('report.frameworkIntro'))}</p>
    <div class="table-wrap">
      <table>
        <caption>${escapeHtml(t('report.frameworkCaption'))}</caption>
        <thead><tr><th scope="col">${escapeHtml(t('report.framework'))}</th><th scope="col">${escapeHtml(
          t('report.mappingScore'),
        )}</th><th scope="col">${escapeHtml(t('report.penalty'))}</th><th scope="col">${escapeHtml(
          t('report.mappedRules'),
        )}</th><th scope="col">${escapeHtml(t('report.findingsCol'))}</th><th scope="col">${escapeHtml(t('report.note'))}</th></tr></thead>
        <tbody>${frameworkRows || `<tr><td colspan="6">${escapeHtml(t('report.noFrameworkMappings'))}</td></tr>`}</tbody>
      </table>
    </div>
  </section>

  <section aria-labelledby="roadmap-heading">
    <h2 id="roadmap-heading">${escapeHtml(t('report.roadmapHeading'))}</h2>
    <p>${escapeHtml(t('report.roadmapIntro'))}</p>
    ${quickWins}
    ${sortedFindings.length > 0 ? `<p class="muted">${escapeHtml(t('report.roadmapDetailedNote'))}</p>` : ''}
  </section>

  <section aria-labelledby="evidence-heading">
    <h2 id="evidence-heading">${escapeHtml(t('report.evidenceHeading'))}</h2>
    <p>${escapeHtml(t('report.evidenceIntro'))}</p>
    <div class="table-wrap">
      <table>
        <caption>${escapeHtml(t('report.evidenceCaption', { count: sortedEntries.length }))}</caption>
        <thead><tr><th scope="col">${escapeHtml(t('report.sequence'))}</th><th scope="col">${escapeHtml(
          t('report.timeUtc'),
        )}</th><th scope="col">${escapeHtml(t('report.colModule'))}</th><th scope="col">${escapeHtml(
          t('report.colSource'),
        )}</th><th scope="col">${escapeHtml(t('report.requestDigest'))}</th><th scope="col">${escapeHtml(
          t('report.responseDigest'),
        )}</th><th scope="col">${escapeHtml(t('report.artefacts'))}</th><th scope="col">${escapeHtml(
          t('report.previousHash'),
        )}</th><th scope="col">${escapeHtml(t('report.entryHash'))}</th></tr></thead>
        <tbody>${sortedEntries.map(renderEvidenceRow).join('')}</tbody>
      </table>
    </div>
  </section>

  <section class="verify" aria-labelledby="verify-heading">
    <h2 id="verify-heading">${escapeHtml(t('report.verifyHeading'))}</h2>
    <p>${escapeHtml(t('report.headHashLabel'))}</p>
    <p class="hash"><code>${escapeHtml(seal.headHash)}</code></p>
    <p>${escapeHtml(t('report.ruleVersionSealed', { version: seal.ruleVersion }))}</p>
    <p>${escapeHtml(t('report.verifyInstructionsBefore'))} <code>${escapeHtml(audit.id)}</code> — <a href="${escapeHtml(verifyUrl)}">${escapeHtml(
      verifyUrl,
    )}</a>. ${escapeHtml(t('report.verifyInstructionsAfter'))}</p>
    ${qrHtml}
  </section>

  <footer>
    <p>${escapeHtml(t('report.footerLine'))}</p>
    <p>${escapeHtml(t('report.footerMeta', { ruleVersion: seal.ruleVersion, scoringVersion: score.scoringVersion, headHash: seal.headHash }))}</p>
  </footer>
</main>
</body>
</html>`;
}

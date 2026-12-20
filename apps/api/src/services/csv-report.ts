import { createTranslator, formatDateTime, resolveLocale } from '@vigil/i18n';
import type { AuditRecord, Finding, Severity } from '@vigil/core';

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function csvCell(value: string): string {
  const guarded = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${guarded.replace(/"/g, '""')}"`;
}

export interface ReportCsvOptions {
  locale?: string | null;
}

/** CSV export in the selected locale. Findings stay sorted by severity, then rule id. */
export function renderReportCsv(audit: AuditRecord, options: ReportCsvOptions = {}): string {
  if (audit.status !== 'completed' || !audit.seal || !audit.score) {
    throw new Error('A CSV export can only be rendered for a completed, sealed audit');
  }
  const locale = resolveLocale(options.locale);
  const t = createTranslator(locale).t;
  const findings = [...(audit.findings ?? [])].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.ruleId.localeCompare(b.ruleId),
  );
  const severityKeys: Record<Severity, string> = {
    critical: 'report.severityCritical',
    high: 'report.severityHigh',
    medium: 'report.severityMedium',
    low: 'report.severityLow',
    info: 'report.severityInfo',
  };
  const headers = [
    t('report.csvHeaderSeverity'),
    t('report.csvHeaderRuleId'),
    t('report.csvHeaderTitle'),
    t('report.csvHeaderConfidence'),
    t('report.csvHeaderReview'),
    t('report.csvHeaderAsset'),
    t('report.csvHeaderSource'),
    t('report.csvHeaderObservedAt'),
    t('report.csvHeaderMessage'),
    t('report.csvHeaderRemediation'),
    t('report.csvHeaderFrameworks'),
  ];
  const lines: string[] = [headers.map(csvCell).join(',')];
  for (const finding of findings as Finding[]) {
    const row = [
      t(severityKeys[finding.severity]),
      finding.ruleId,
      finding.title,
      finding.confidence,
      finding.needsHumanVerification ? t('report.yes') : t('report.no'),
      finding.asset,
      finding.source,
      formatDateTime(finding.observedAt, locale),
      finding.message,
      finding.remediation,
      finding.references.map((reference) => `${reference.framework} ${reference.clause}`).join('; '),
    ];
    lines.push(row.map(csvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

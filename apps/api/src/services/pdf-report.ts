import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import fontkit from '@pdf-lib/fontkit';
import { PDFDocument, rgb, type PDFFont, type PDFImage, type PDFPage } from 'pdf-lib';
import QRCode from 'qrcode';
import { createTranslator, formatDateTime, resolveLocale, type ActiveLocale } from '@vigil/i18n';
import type { AuditRecord, EvidenceEntry, Finding, Severity } from '@vigil/core';

const PAGE_WIDTH = 595.28;
const PAGE_HEIGHT = 841.89;
const MARGIN = 46;
const CONTENT_WIDTH = PAGE_WIDTH - MARGIN * 2;
const FOOTER_RESERVE = 36;

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const COLORS = {
  ink: rgb(0.06, 0.11, 0.17),
  muted: rgb(0.28, 0.33, 0.41),
  brand: rgb(0.31, 0.27, 0.9),
  brandDark: rgb(0.22, 0.19, 0.64),
  soft: rgb(0.93, 0.95, 1),
  panel: rgb(0.97, 0.98, 1),
  border: rgb(0.85, 0.88, 0.92),
  white: rgb(1, 1, 1),
  critical: rgb(0.62, 0.07, 0.22),
  high: rgb(0.76, 0.25, 0.05),
  medium: rgb(0.71, 0.33, 0.04),
  low: rgb(0.01, 0.41, 0.63),
  info: rgb(0.28, 0.33, 0.41),
};

const SEVERITY_COLORS: Record<Severity, ReturnType<typeof rgb>> = {
  critical: COLORS.critical,
  high: COLORS.high,
  medium: COLORS.medium,
  low: COLORS.low,
  info: COLORS.info,
};

let fontCache: Promise<[Uint8Array, Uint8Array]> | undefined;

function loadFonts(): Promise<[Uint8Array, Uint8Array]> {
  if (!fontCache) {
    const regularPath = fileURLToPath(new URL('../../assets/fonts/NotoSans-Regular.ttf', import.meta.url));
    const boldPath = fileURLToPath(new URL('../../assets/fonts/NotoSans-Bold.ttf', import.meta.url));
    fontCache = Promise.all([readFile(regularPath), readFile(boldPath)]).then(([regular, bold]) => [
      new Uint8Array(regular),
      new Uint8Array(bold),
    ]);
  }
  return fontCache;
}

function stripControlCharacters(value: string): string {
  let result = '';
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code < 32 && code !== 9 && code !== 10) continue;
    result += char;
  }
  return result;
}

function sanitize(value: string): string {
  return stripControlCharacters(value.replace(/\r\n?/g, '\n'))
    .replace(/[\u00a0\u202f]/g, ' ')
    .replace(/→/g, '->')
    .replace(/[−–]/g, '-')
    .replace(/•/g, '-')
    .replace(/\t/g, '  ');
}

interface TextOptions {
  font?: 'regular' | 'bold';
  size?: number;
  color?: ReturnType<typeof rgb>;
  lineHeight?: number;
  x?: number;
  maxWidth?: number;
  gapAfter?: number;
}

class PdfLayout {
  private page!: PDFPage;
  y = 0;
  private readonly pages: PDFPage[] = [];

  constructor(
    private readonly doc: PDFDocument,
    private readonly fonts: { regular: PDFFont; bold: PDFFont },
    private readonly locale: ActiveLocale,
  ) {
    this.addPage();
  }

  get currentPage(): PDFPage {
    return this.page;
  }

  get allPages(): PDFPage[] {
    return this.pages;
  }

  get cursor(): number {
    return this.y;
  }

  set cursor(value: number) {
    this.y = value;
  }

  addPage(): void {
    this.page = this.doc.addPage([PAGE_WIDTH, PAGE_HEIGHT]);
    this.pages.push(this.page);
    this.y = PAGE_HEIGHT - MARGIN;
  }

  ensure(height: number): void {
    if (this.y - height < MARGIN + FOOTER_RESERVE) this.addPage();
  }

  private wrap(text: string, font: PDFFont, size: number, maxWidth: number): string[] {
    const lines: string[] = [];
    for (const paragraph of sanitize(text).split('\n')) {
      if (!paragraph.trim()) {
        lines.push('');
        continue;
      }
      const words = paragraph.trim().split(/\s+/);
      let current = '';
      for (const word of words) {
        const candidate = current ? `${current} ${word}` : word;
        if (font.widthOfTextAtSize(candidate, size) <= maxWidth) {
          current = candidate;
          continue;
        }
        if (current) lines.push(current);
        if (font.widthOfTextAtSize(word, size) <= maxWidth) {
          current = word;
        } else {
          let chunk = '';
          for (const char of word) {
            const next = chunk + char;
            if (font.widthOfTextAtSize(next, size) > maxWidth && chunk) {
              lines.push(chunk);
              chunk = char;
            } else {
              chunk = next;
            }
          }
          current = chunk;
        }
      }
      if (current) lines.push(current);
    }
    return lines;
  }

  drawText(text: string, options: TextOptions = {}): void {
    const fontName = options.font ?? 'regular';
    const font = fontName === 'bold' ? this.fonts.bold : this.fonts.regular;
    const size = options.size ?? 9.5;
    const color = options.color ?? COLORS.ink;
    const lineHeight = options.lineHeight ?? 1.42;
    const x = options.x ?? MARGIN;
    const maxWidth = options.maxWidth ?? CONTENT_WIDTH - (x - MARGIN);
    const lines = this.wrap(text, font, size, maxWidth);
    for (const line of lines) {
      const step = size * lineHeight;
      this.ensure(step);
      if (line) this.page.drawText(line, { x, y: this.y - size, size, font, color });
      this.y -= step;
    }
    if (options.gapAfter) this.y -= options.gapAfter;
  }

  drawBox(x: number, top: number, width: number, height: number, fill: ReturnType<typeof rgb>, border?: ReturnType<typeof rgb>): void {
    this.page.drawRectangle({
      x,
      y: top - height,
      width,
      height,
      color: fill,
      ...(border ? { borderColor: border, borderWidth: 0.6 } : {}),
    });
  }

  drawLabel(text: string, x: number, top: number, width: number, size = 7.2): void {
    const font = this.fonts.bold;
    let label = sanitize(text).toUpperCase();
    while (label.length > 1 && font.widthOfTextAtSize(label, size) > width) label = label.slice(0, -1);
    this.page.drawText(label, { x, y: top - size, size, font, color: COLORS.muted });
  }

  drawValue(text: string, x: number, top: number, width: number, options: { size?: number; color?: ReturnType<typeof rgb>; bold?: boolean } = {}): void {
    const font = options.bold ? this.fonts.bold : this.fonts.regular;
    const size = options.size ?? 13;
    let value = sanitize(text);
    while (value.length > 1 && font.widthOfTextAtSize(value, size) > width) value = value.slice(0, -1);
    this.page.drawText(value, { x, y: top - size - 2, size, font, color: options.color ?? COLORS.ink });
  }

  horizontalRule(gap = 6): void {
    this.ensure(gap + 4);
    this.y -= gap;
    this.page.drawLine({
      start: { x: MARGIN, y: this.y },
      end: { x: PAGE_WIDTH - MARGIN, y: this.y },
      thickness: 0.6,
      color: COLORS.border,
    });
    this.y -= gap;
  }

  sectionHeading(text: string): void {
    this.ensure(34);
    this.y -= 10;
    const size = 12.5;
    const font = this.fonts.bold;
    const label = sanitize(text);
    this.page.drawText(label, { x: MARGIN, y: this.y - size, size, font, color: COLORS.ink });
    this.y -= size + 7;
    this.page.drawLine({
      start: { x: MARGIN, y: this.y + 2 },
      end: { x: MARGIN + 42, y: this.y + 2 },
      thickness: 2.2,
      color: COLORS.brand,
    });
    this.y -= 8;
  }

  subHeading(text: string): void {
    this.ensure(22);
    this.y -= 4;
    this.drawText(text, { font: 'bold', size: 9.8, color: COLORS.ink, lineHeight: 1.3 });
    this.y -= 2;
  }

  drawImage(image: PDFImage, x: number, top: number, width: number, height: number): void {
    this.page.drawImage(image, { x, y: top - height, width, height });
  }

  private clipText(text: string, font: PDFFont, size: number, maxWidth: number): string {
    let value = sanitize(text);
    while (value.length > 1 && font.widthOfTextAtSize(value, size) > maxWidth) value = value.slice(0, -1);
    return value;
  }

  private tableHeader: { headers: string[]; widths: number[] } | undefined;

  drawTableHeader(headers: string[], widths: number[]): void {
    this.ensure(28);
    this.tableHeader = { headers, widths };
    const top = this.y;
    const height = 19;
    this.page.drawRectangle({ x: MARGIN, y: top - height, width: CONTENT_WIDTH, height, color: COLORS.soft });
    let x = MARGIN;
    headers.forEach((header, index) => {
      const width = widths[index] ?? 0;
      const label = this.clipText(header, this.fonts.bold, 6.8, width - 8).toUpperCase();
      this.page.drawText(label, { x: x + 4, y: top - 12.5, size: 6.8, font: this.fonts.bold, color: COLORS.muted });
      x += width;
    });
    this.page.drawLine({
      start: { x: MARGIN, y: top - height },
      end: { x: PAGE_WIDTH - MARGIN, y: top - height },
      thickness: 0.6,
      color: COLORS.border,
    });
    this.y = top - height;
  }

  drawTableRow(cells: string[], widths: number[], sizes: number[]): void {
    const padding = 4;
    const wrapped = cells.map((cell, index) => {
      const size = sizes[index] ?? 8;
      const width = (widths[index] ?? 0) - padding * 2;
      return this.wrap(cell, this.fonts.regular, size, Math.max(8, width));
    });
    const lineCount = Math.max(1, ...wrapped.map((lines) => lines.length));
    const maxSize = Math.max(...sizes);
    const rowHeight = lineCount * maxSize * 1.32 + 8;
    if (this.y - rowHeight < MARGIN + FOOTER_RESERVE) {
      this.addPage();
      if (this.tableHeader) this.drawTableHeader(this.tableHeader.headers, this.tableHeader.widths);
    }
    const top = this.y;
    let x = MARGIN;
    wrapped.forEach((lines, index) => {
      const size = sizes[index] ?? 8;
      let lineTop = top - 4;
      for (const line of lines) {
        if (line) {
          this.page.drawText(line, {
            x: x + padding,
            y: lineTop - size,
            size,
            font: this.fonts.regular,
            color: COLORS.ink,
          });
        }
        lineTop -= size * 1.32;
      }
      x += widths[index] ?? 0;
    });
    this.page.drawLine({
      start: { x: MARGIN, y: top - rowHeight },
      end: { x: PAGE_WIDTH - MARGIN, y: top - rowHeight },
      thickness: 0.5,
      color: COLORS.border,
    });
    this.y = top - rowHeight;
  }

  drawFinding(
    finding: Finding,
    t: ReturnType<typeof createTranslator>['t'],
    severityLabels: Record<Severity, string>,
    confidenceLabels: Record<string, string>,
    dateLabel: (value: string | undefined) => string,
  ): void {
    this.ensure(86);
    this.y -= 8;
    this.drawText(`${severityLabels[finding.severity].toUpperCase()}  |  ${finding.title}`, {
      font: 'bold',
      size: 10.2,
      color: SEVERITY_COLORS[finding.severity],
      lineHeight: 1.3,
    });
    this.y -= 2;
    this.drawText(finding.message, { size: 9, lineHeight: 1.4 });
    this.y -= 2;
    this.drawText(`${t('report.rule')}: ${finding.ruleId}  |  ${t('report.asset')}: ${finding.asset}`, {
      size: 8.1,
      color: COLORS.muted,
      lineHeight: 1.38,
    });
    this.drawText(`${t('report.source')}: ${finding.source}  |  ${t('report.observedAt')}: ${dateLabel(finding.observedAt)}`, {
      size: 8.1,
      color: COLORS.muted,
      lineHeight: 1.38,
    });
    this.drawText(
      `${t('report.confidence')}: ${confidenceLabels[finding.confidence] ?? finding.confidence}  |  ${t('report.reviewStatus')}: ${
        finding.needsHumanVerification ? t('report.needsHumanVerification') : t('report.automatedObservation')
      }`,
      { size: 8.1, color: COLORS.muted, lineHeight: 1.38 },
    );
    this.y -= 3;
    this.drawText(`${t('report.remediation')}: ${finding.remediation}`, { size: 8.8, lineHeight: 1.4 });
    const references = finding.references
      .map((reference) => `${reference.framework} ${reference.clause}${reference.note ? ` (${reference.note})` : ''}`)
      .join('; ');
    this.drawText(`${t('report.referencesHeading')}: ${references}`, { size: 8, color: COLORS.muted, lineHeight: 1.38 });
    this.drawText(`${t('report.evidenceEntriesLabel')}: ${finding.evidenceIds.join(', ') || t('report.none')}`, {
      size: 8,
      color: COLORS.muted,
      lineHeight: 1.38,
    });
    this.horizontalRule(4);
  }
}

export interface PdfReportOptions {
  verifyUrl: string;
  locale?: string | null;
}

/**
 * Deterministic A4 PDF report with embedded Noto Sans fonts and a QR code that points to /verify.
 * The same audit, evidence and options always produce the same bytes.
 */
export async function renderReportPdf(
  audit: AuditRecord,
  entries: EvidenceEntry[],
  options: PdfReportOptions,
): Promise<Uint8Array> {
  if (audit.status !== 'completed' || !audit.seal || !audit.score) {
    throw new Error('A PDF report can only be rendered for a completed, sealed audit');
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
    audit.verification.method === 'dns_txt'
      ? t('report.methodDns')
      : audit.verification.method === 'well_known_file'
        ? t('report.methodFile')
        : (audit.verification.method ?? t('report.notRecorded'));
  const dateLabel = (value: string | undefined): string =>
    value ? formatDateTime(value, locale) : t('report.notRecorded');

  const [regularBytes, boldBytes] = await loadFonts();
  const doc = await PDFDocument.create();
  doc.registerFontkit(fontkit);
  const regular = await doc.embedFont(regularBytes, { subset: true });
  const bold = await doc.embedFont(boldBytes, { subset: true });
  const sealedDate = new Date(seal.sealedAt);
  const fixedDate = Number.isFinite(sealedDate.getTime()) ? sealedDate : new Date(0);
  doc.setCreationDate(fixedDate);
  doc.setModificationDate(fixedDate);
  doc.setTitle(`${sanitize(t('report.htmlTitle'))} - ${sanitize(audit.domain)}`);
  doc.setAuthor('VigilForWhat');
  doc.setSubject('Passive outside-in audit report');
  doc.setCreator('VigilForWhat');
  doc.setProducer('VigilForWhat');

  const layout = new PdfLayout(doc, { regular, bold }, locale);
  const page = layout.currentPage;

  // ---- Cover and executive summary ----
  const brandTop = layout.cursor;
  layout.drawBox(MARGIN, brandTop, 24, 24, COLORS.brand);
  page.drawText('V', { x: MARGIN + 7.6, y: brandTop - 17, size: 13, font: bold, color: COLORS.white });
  page.drawText('VigilForWhat', { x: MARGIN + 32, y: brandTop - 16, size: 12.5, font: bold, color: COLORS.ink });
  layout.cursor = brandTop - 36;

  layout.drawText(t('report.eyebrow'), { font: 'bold', size: 8, color: COLORS.brandDark, gapAfter: 3 });
  layout.drawText(t('report.htmlTitle'), { font: 'bold', size: 22, lineHeight: 1.2 });
  layout.drawText(audit.domain, { font: 'bold', size: 13, color: COLORS.brandDark, gapAfter: 1 });
  layout.drawText(
    `${t('report.auditId')}: ${audit.id}  |  ${t('report.sealedAt')}: ${dateLabel(seal.sealedAt)}  |  ${t('report.moduleVersion')} ${audit.moduleVersion ?? ''}`,
    { size: 8, color: COLORS.muted },
  );
  layout.y -= 10;

  // Metric cards row
  const cardsTop = layout.cursor;
  const cardHeight = 58;
  layout.ensure(cardHeight + 12);
  const gap = 8;
  const cardWidth = (CONTENT_WIDTH - gap * 3) / 4;
  const cards = [
    { label: t('report.overallScore'), value: `${score.overall}/100 (${score.grade})`, color: COLORS.brandDark },
    { label: t('report.findings'), value: String(findings.length), color: COLORS.ink },
    { label: t('report.evidenceEntries'), value: String(sortedEntries.length), color: COLORS.ink },
    { label: t('report.ruleVersion'), value: seal.ruleVersion, color: COLORS.ink },
  ];
  const cardTop = layout.cursor;
  cards.forEach((card, index) => {
    const x = MARGIN + index * (cardWidth + gap);
    layout.drawBox(x, cardTop, cardWidth, cardHeight, index === 0 ? COLORS.soft : COLORS.panel, COLORS.border);
    layout.drawLabel(card.label, x + 8, cardTop - 8, cardWidth - 16);
    layout.drawValue(card.value, x + 8, cardTop - 27, cardWidth - 16, { size: index === 3 ? 8.6 : 13.5, color: card.color, bold: true });
  });
  layout.cursor = cardsTop - cardHeight - 12;

  layout.drawText(t('report.findingsBreakdown', counts as unknown as Record<string, number>), { size: 8.4, color: COLORS.muted });
  layout.drawText(t('report.scoring', { version: score.scoringVersion }), { size: 8.4, color: COLORS.muted });
  layout.y -= 4;
  layout.drawText(score.disclaimer, { size: 8.8, color: COLORS.ink, lineHeight: 1.4 });
  if (audit.product === 'mini') layout.drawText(t('report.hygieneNote'), { size: 8.4, color: COLORS.muted });

  layout.sectionHeading(t('report.whatLowered'));
  if (score.drivers.length === 0) layout.drawText(t('report.noFindingsSummary'));
  else {
    for (const driver of score.drivers) {
      layout.drawText(
        `- ${t('report.driverLine', {
          ruleId: driver.ruleId,
          title: driver.title,
          penalty: driver.penalty,
          findingCount: driver.findingCount,
        })}`,
        { size: 9 },
      );
    }
  }

  // ---- Scope and method ----
  layout.sectionHeading(t('report.scopeAndMethod'));
  const scopeRows: Array<[string, string]> = [
    [t('report.target'), audit.domain],
    [t('report.basisDeclared'), basisLabel],
    [t('report.ownershipVerification'), methodLabel],
    [t('report.verifiedAt'), dateLabel(audit.verification.verifiedAt)],
    [t('report.module'), t('report.moduleLine', { version: audit.moduleVersion ?? 'unknown' })],
    [t('report.ruleVersion'), seal.ruleVersion],
    ...(audit.hygieneRuleVersion ? ([[t('report.hygieneRuleVersion'), audit.hygieneRuleVersion]] as Array<[string, string]>) : []),
    [t('report.scoringVersion'), score.scoringVersion],
    [t('report.completedAt'), dateLabel(audit.completedAt)],
  ];
  for (const [label, value] of scopeRows) {
    layout.drawText(`${label}: ${value}`, { size: 8.8, lineHeight: 1.35 });
  }
  if (audit.override) {
    layout.drawText(t('report.overrideApplied', { reason: audit.override.reason, at: dateLabel(audit.override.at) }), { size: 8.8 });
  }
  layout.y -= 3;
  layout.drawText(t('report.scopeParagraph'), { size: 9 });
  layout.drawText(`${t('report.sourcesObserved')} ${sources.join(', ') || t('report.none')}.`, { size: 9 });
  if (audit.product === 'mini') {
    layout.drawText(t('report.hygieneNote'), { size: 8.8, color: COLORS.muted });
  }

  // ---- Limitations ----
  layout.sectionHeading(t('report.limitationsHeading'));
  for (let index = 1; index <= 7; index += 1) {
    layout.drawText(`- ${t(`report.limit${index}` as `report.limit1`)}`, { size: 8.7, lineHeight: 1.38 });
  }
  layout.y -= 4;
  if (limitations.length > 0) {
    layout.subHeading(t('report.unfinishedHeading'));
    for (const item of limitations) layout.drawText(`- ${item.check}: ${item.reason}`, { size: 8.7 });
  } else {
    layout.drawText(t('report.allSourcesOk'), { font: 'bold', size: 8.8 });
  }

  // ---- Quick wins / roadmap ----
  layout.sectionHeading(t('report.roadmapHeading'));
  layout.drawText(t('report.roadmapIntro'), { size: 9 });
  if (score.quickWins.length === 0) layout.drawText(t('report.noWeightedFindings'), { size: 9 });
  else {
    score.quickWins.forEach((win, index) => {
      layout.drawText(
        `${index + 1}. ${t('report.quickWinLine', {
          ruleId: win.ruleId,
          title: win.title,
          penalty: win.penalty,
          remediation: win.remediation,
        })}`,
        { size: 9 },
      );
    });
  }

  // ---- Findings ----
  layout.addPage();
  layout.sectionHeading(t('report.findingsBySeverity'));
  layout.drawText(t('report.rulesInEnglishNote'), { size: 8.2, color: COLORS.muted });
  if (sortedFindings.length === 0) layout.drawText(t('report.noFindingsObserved'), { size: 9.2 });
  for (const finding of sortedFindings) layout.drawFinding(finding, t, severityLabels, confidenceLabels, dateLabel);

  // ---- Framework mapping table ----
  layout.sectionHeading(t('report.frameworkHeading'));
  layout.drawText(t('report.frameworkIntro'), { size: 8.8 });
  if (score.frameworks.length === 0) {
    layout.drawText(t('report.noFrameworkMappings'), { size: 9 });
  } else {
    const columns = [
      { key: 'framework', width: 136 },
      { key: 'mappingScore', width: 42 },
      { key: 'penalty', width: 40 },
      { key: 'mappedRules', width: 44 },
      { key: 'findingsCol', width: 44 },
      { key: 'note', width: CONTENT_WIDTH - 136 - 42 - 40 - 44 - 44 },
    ];
    layout.drawTableHeader(columns.map((column) => t(`report.${column.key}` as `report.framework`)), columns.map((column) => column.width));
    for (const framework of score.frameworks) {
      layout.drawTableRow(
        [framework.label, String(framework.score), String(framework.penalty), String(framework.mappedRuleCount), String(framework.findingCount), framework.note],
        columns.map((column) => column.width),
        [8.2, 8.2, 8.2, 8.2, 8.2, 8.2],
      );
    }
  }

  // ---- Evidence appendix ----
  layout.sectionHeading(t('report.evidenceHeading'));
  layout.drawText(t('report.evidenceIntro'), { size: 8.5 });
  layout.drawText(t('report.evidenceCaption', { count: sortedEntries.length }), { size: 8.2, color: COLORS.muted });
  const evidenceColumns = [24, 92, 58, 105, CONTENT_WIDTH - 24 - 92 - 58 - 105];
  layout.drawTableHeader(
    [t('report.sequence'), t('report.timeUtc'), t('report.colModule'), t('report.colSource'), t('report.entryHash')],
    evidenceColumns,
  );
  for (const entry of sortedEntries) {
    layout.drawTableRow(
      [
        String(entry.sequence),
        dateLabel(entry.timestamp),
        entry.module,
        entry.source,
        `${entry.entryHash.slice(0, 26)}...`,
      ],
      evidenceColumns,
      [7.2, 7.2, 7.2, 7.2, 7.2],
    );
  }

  // ---- Verification ----
  layout.sectionHeading(t('report.verifyHeading'));
  layout.drawText(t('report.headHashLabel'), { font: 'bold', size: 8.6 });
  layout.drawText(seal.headHash, { size: 8.3 });
  layout.drawText(t('report.ruleVersionSealed', { version: seal.ruleVersion }), { size: 8.8 });
  layout.drawText(`${t('report.verifyInstructionsBefore')} ${audit.id}. ${t('report.verifyInstructionsAfter')}`, { size: 8.8 });
  layout.drawText(options.verifyUrl, { size: 8.4, color: COLORS.brandDark });
  const qrPng = await QRCode.toBuffer(options.verifyUrl, {
    type: 'png',
    margin: 1,
    width: 360,
    errorCorrectionLevel: 'M',
    color: { dark: '#0f172aff', light: '#ffffffff' },
  });
  const qrImage = await doc.embedPng(new Uint8Array(qrPng));
  layout.ensure(130);
  const qrTop = layout.cursor - 6;
  layout.drawBox(MARGIN, qrTop, 116, 116, COLORS.white, COLORS.border);
  layout.drawImage(qrImage, MARGIN + 8, qrTop - 8, 100, 100);
  layout.drawText(t('report.qrCaption'), { x: MARGIN + 128, size: 8.6, color: COLORS.muted });
  layout.drawText(options.verifyUrl, { x: MARGIN + 128, size: 8.2, color: COLORS.brandDark });
  layout.cursor = Math.min(layout.cursor, qrTop - 124);

  // ---- Footers on every page ----
  const total = layout.allPages.length;
  layout.allPages.forEach((footerPage, index) => {
    footerPage.drawLine({
      start: { x: MARGIN, y: 30 + FOOTER_RESERVE - 10 },
      end: { x: PAGE_WIDTH - MARGIN, y: 30 + FOOTER_RESERVE - 10 },
      thickness: 0.5,
      color: COLORS.border,
    });
    footerPage.drawText(sanitize(`${t('report.pdfLogo')} - ${audit.domain}`), {
      x: MARGIN,
      y: 24 + FOOTER_RESERVE - 10,
      size: 7.2,
      font: regular,
      color: COLORS.muted,
    });
    const pageLabel = sanitize(t('report.pdfPage', { page: index + 1, total }));
    const labelWidth = regular.widthOfTextAtSize(pageLabel, 7.2);
    footerPage.drawText(pageLabel, {
      x: PAGE_WIDTH - MARGIN - labelWidth,
      y: 24 + FOOTER_RESERVE - 10,
      size: 7.2,
      font: regular,
      color: COLORS.muted,
    });
  });

  return doc.save({ useObjectStreams: false });
}


export {
  LEGAL_PAGE_SLUGS,
  LEGAL_SOURCE_PATH,
  formatPrice,
  legalSourceSchema,
  loadLegalSource,
  retentionAmount,
  type LegalCookie,
  type LegalPack,
  type LegalPageSlug,
  type LegalProcessor,
  type LegalRetention,
  type LegalSource,
} from './source';
export { createLegalCatalog, flattenCatalog, legalCatalogs, type LegalCatalog } from './catalog';
export {
  generateLegalDocuments,
  renderLegalIndex,
  renderLegalPage,
  type LegalDocument,
  type LegalDocumentSlug,
  type PageFacts,
} from './generator';
export { checkLegalConsistency, validateLegalDocuments, type LegalCheckOptions, type LegalCheckResult } from './checker';

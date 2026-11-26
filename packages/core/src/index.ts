/**
 * @geo-audit/core v2 Entry Point
 * Exports all v2 AI Search & Bot Accessibility Audit modules (<8ms CPU budget).
 */

export * from './robots-ai-check.ts';
export * from './cloudflare-waf-probe.ts';
export * from './ssr-parity-check.ts';
export * from './citation-readiness.ts';
export { auditPage, auditUrl, computeGrade, probeLlmsFull } from '../../../core/analyzer.mjs';
export {
  validateTargetUrl,
  normalizeInputUrl,
  safeFetch,
  SsrfError,
  FetchError,
} from '../../../core/ssrf.mjs';
export { validateLlmsTxt, generateLlmsTxt, generateLlmsFullTxt } from '../../../core/llms_generator.mjs';

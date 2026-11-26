/**
 * SSR Parity & Raw HTML Readability Checker (TypeScript Core Module — GEO-Audit v2).
 * Measures text-to-script byte ratio, CSR-only empty SPA shells, H1/Meta/Canonical & semantic landmarks.
 */

import { checkSsrParity } from '../../../core/ssr_parity.mjs';

export interface SsrParityReport {
  wordCount: number;
  htmlBytes: number;
  visibleTextBytes: number;
  scriptBytes: number;
  scriptCount: number;
  textToHtmlRatio: number;
  textToScriptRatio: number;
  scriptSharePct: number;
  csrOnlyDetected: boolean;
  parityGrade: 'HIGH_PARITY' | 'MODERATE_SSR_PARITY' | 'LOW_SSR_PARITY' | 'CSR_ONLY_SHELL';
  spaMountPoints: string[];
  spaReasons: string[];
  hasSingleH1: boolean;
  h1Count: number;
  h2Count: number;
  hasSemanticMainOrArticle: boolean;
  hasTitle: boolean;
  hasMetaDescription: boolean;
  hasCanonical: boolean;
}

export { checkSsrParity };

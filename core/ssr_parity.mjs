/**
 * SSR Parity & Raw HTML Readability Checker (GEO-Audit v2).
 * Analyzes raw HTML without executing JavaScript to measure text-to-script byte ratio,
 * CSR-only empty SPA shells, H1/Meta/Canonical presence, and semantic landmarks.
 * Pure Web-Standard ESM — zero Node-only imports.
 */

import { analyzeHtml } from './html_parser.mjs';

/**
 * Evaluates raw HTML SSR parity for non-JS AI search crawlers.
 *
 * @param {string} html
 * @param {string} [pageUrl='https://example.com/']
 * @param {{ xRobotsTag?: string }} [options]
 */
export function checkSsrParity(html, pageUrl = 'https://example.com/', options = {}) {
  const rawHtml = typeof html === 'string' ? html : '';
  const analysis = options.htmlAnalysis || analyzeHtml(rawHtml, pageUrl, options);

  // Measure total <script> byte weight vs visible text byte weight
  const scriptMatches = rawHtml.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) || [];
  let scriptBytes = 0;
  for (const tag of scriptMatches) {
    scriptBytes += tag.length;
  }

  const visibleTextBytes = analysis.visibleText.length;
  const totalBytes = Math.max(1, rawHtml.length);
  const textToScriptRatio =
    scriptBytes > 0
      ? Number((visibleTextBytes / scriptBytes).toFixed(4))
      : visibleTextBytes > 0
        ? 10
        : 0;
  const scriptSharePct = Number(((scriptBytes / totalBytes) * 100).toFixed(1));

  const csrOnlyDetected =
    analysis.spaShell.detected ||
    (analysis.wordCount < 45 && analysis.spaShell.scriptCount >= 2);

  let parityGrade = 'HIGH_PARITY';
  if (csrOnlyDetected) {
    parityGrade = 'CSR_ONLY_SHELL';
  } else if (analysis.wordCount < 100 || textToScriptRatio < 0.08) {
    parityGrade = 'LOW_SSR_PARITY';
  } else if (analysis.wordCount < 200) {
    parityGrade = 'MODERATE_SSR_PARITY';
  }

  return {
    wordCount: analysis.wordCount,
    htmlBytes: analysis.htmlBytes,
    visibleTextBytes,
    scriptBytes,
    scriptCount: analysis.spaShell.scriptCount,
    textToHtmlRatio: analysis.textToHtmlRatio,
    textToScriptRatio,
    scriptSharePct,
    csrOnlyDetected,
    parityGrade,
    spaMountPoints: analysis.spaShell.mountPoints,
    spaReasons: analysis.spaShell.reasons,
    hasSingleH1: analysis.headings.h1.length === 1,
    h1Count: analysis.headings.h1.length,
    h2Count: analysis.headings.h2.length,
    hasSemanticMainOrArticle:
      analysis.landmarks.main > 0 || analysis.landmarks.article > 0,
    hasTitle: Boolean(analysis.title),
    hasMetaDescription: Boolean(analysis.metaDescription),
    hasCanonical: Boolean(analysis.canonical),
  };
}

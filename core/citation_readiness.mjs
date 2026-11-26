/**
 * Citation Readiness & First-100-Words Answer Density Evaluator (GEO-Audit v2).
 * Evaluates:
 * 1. Quality of the first 100 visible words (direct answer structure, entity definition, numeric/factual signals).
 * 2. Schema.org JSON-LD entity validation (Organization, SoftwareApplication, FAQPage, Article, Product).
 * 3. Secondary llms.txt diagnostic (including Soft-404 HTML trap & robots.txt contradiction check).
 * Pure Web-Standard ESM — zero Node-only imports.
 */

import { analyzeHtml } from './html_parser.mjs';
import { validateLlmsTxt } from './llms_generator.mjs';
import { evaluateAiBots } from './robots.mjs';

const CORE_CITATION_SCHEMAS = [
  'Organization',
  'SoftwareApplication',
  'FAQPage',
  'Article',
  'Product',
  'WebSite',
];

const DIRECT_ANSWER_VERBS = /\b(is|provides|enables|automates|helps|audits|validates|delivers|offers|measures|connects|generates|supports)\b/i;
const FACTUAL_SIGNAL_RE = /(\b\d+(?:\.\d+)?%|\$\d+|\b\d+\s*(?:ms|seconds|minutes|hours|days|pages|users|points|pts|GB|MB|KB)\b|\bRFC\s*\d+|\bISO\s*\d+|\bv\d+\.\d+)/i;

/**
 * Evaluates the first 100 words of visible server-rendered copy for AI answer-engine citability.
 *
 * @param {string} visibleText
 * @param {string} [title='']
 */
export function evaluateFirst100Words(visibleText, title = '') {
  const words = (typeof visibleText === 'string' ? visibleText : '')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const first100 = words.slice(0, 100);
  const snippet = first100.join(' ');

  const hasEnoughOpeningWords = first100.length >= 40;
  const hasDirectAnswerVerb = DIRECT_ANSWER_VERBS.test(snippet);
  const hasFactualOrNumericSignal = FACTUAL_SIGNAL_RE.test(snippet);

  let brandTokenPresent = false;
  if (title) {
    const firstTitleWord = title
      .split(/[\s—–|-]+/)
      .map((w) => w.trim())
      .find((w) => w.length >= 3);
    if (firstTitleWord && snippet.toLowerCase().includes(firstTitleWord.toLowerCase())) {
      brandTokenPresent = true;
    }
  } else if (first100.length >= 10) {
    brandTokenPresent = true;
  }

  let score = 0;
  if (hasEnoughOpeningWords) score += 35;
  else if (first100.length >= 15) score += 15;
  if (hasDirectAnswerVerb) score += 25;
  if (hasFactualOrNumericSignal) score += 20;
  if (brandTokenPresent) score += 20;

  return {
    wordCountEvaluated: first100.length,
    openingSnippet: snippet.slice(0, 320),
    hasEnoughOpeningWords,
    hasDirectAnswerVerb,
    hasFactualOrNumericSignal,
    brandTokenPresent,
    score: Math.min(100, score),
  };
}

/**
 * Evaluates full Citation Readiness across First-100-Words, JSON-LD entities,
 * and secondary llms.txt + robots.txt contradiction diagnostics.
 */
export function evaluateCitationReadiness(input = {}) {
  const {
    url = 'https://example.com/',
    html = '',
    robotsTxt = '',
    robotsStatus = 200,
    robotsContentType = '',
    llmsTxt = '',
    llmsStatus = 404,
    llmsContentType = '',
    htmlAnalysis: preHtmlAnalysis = null,
    botReport: preBotReport = null,
    llmsReport: preLlmsReport = null,
  } = input;

  const htmlAnalysis = preHtmlAnalysis || analyzeHtml(html, url);
  const first100 = evaluateFirst100Words(htmlAnalysis.visibleText, htmlAnalysis.title);

  const detectedTypesLower = new Set(
    (htmlAnalysis.jsonLd.types || []).map((t) => String(t).toLowerCase())
  );
  const matchedCoreSchemas = CORE_CITATION_SCHEMAS.filter((schema) =>
    detectedTypesLower.has(schema.toLowerCase())
  );

  const llmsReport = preLlmsReport || validateLlmsTxt(llmsTxt, llmsStatus, llmsContentType);
  const botReport = preBotReport || evaluateAiBots(robotsTxt, '/', robotsStatus, robotsContentType);

  // Detect contradiction: site publishes a valid /llms.txt while blocking live AI search crawlers in /robots.txt
  const robotsLlmsContradiction =
    llmsReport.exists &&
    !llmsReport.isHtmlFallback &&
    botReport.blockedSearchCount > 0;

  let jsonLdScore = 0;
  if (htmlAnalysis.jsonLd.validCount > 0 && htmlAnalysis.jsonLd.invalidCount === 0) {
    jsonLdScore = matchedCoreSchemas.length >= 2 ? 100 : 75;
  } else if (htmlAnalysis.jsonLd.validCount > 0) {
    jsonLdScore = 50;
  }

  const overallCitationScore = Math.round(
    first100.score * 0.5 +
      jsonLdScore * 0.35 +
      (llmsReport.valid && !robotsLlmsContradiction ? 15 : llmsReport.isHtmlFallback ? 0 : 8)
  );

  return {
    overallCitationScore: Math.max(0, Math.min(100, overallCitationScore)),
    first100Words: first100,
    jsonLd: {
      validCount: htmlAnalysis.jsonLd.validCount,
      invalidCount: htmlAnalysis.jsonLd.invalidCount,
      detectedTypes: htmlAnalysis.jsonLd.types,
      matchedCoreSchemas,
      score: jsonLdScore,
    },
    secondaryLlmsCheck: {
      status: llmsStatus,
      exists: llmsReport.exists,
      valid: llmsReport.valid,
      soft404HtmlTrap: llmsReport.isHtmlFallback,
      robotsLlmsContradiction,
      contradictionDetail: robotsLlmsContradiction
        ? `Site serves /llms.txt but blocks ${botReport.blockedSearchCount} live AI search bot(s) in /robots.txt.`
        : null,
      linkCount: llmsReport.linkCount,
      issues: llmsReport.issues,
    },
  };
}

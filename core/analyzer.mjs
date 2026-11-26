/**
 * Main GEO-Audit scoring and remediation engine.
 * Pure Web-Standard ESM (zero Node-only imports).
 */

import { evaluateAiBots, looksLikeHtmlDocument } from './robots.mjs';
import { evaluateAiBotsV2 } from './robots_v2.mjs';
import { analyzeHtml } from './html_parser.mjs';
import { validateLlmsTxt, generateLlmsTxt } from './llms_generator.mjs';
import { safeFetch, validateTargetUrl, SsrfError, FetchError } from './ssrf.mjs';
import { probeCloudflareAndWaf } from './waf_probe.mjs';
import { checkSsrParity } from './ssr_parity.mjs';
import { evaluateCitationReadiness } from './citation_readiness.mjs';

const KEY_ENTITY_TYPES = new Set([
  'organization',
  'softwareapplication',
  'product',
  'article',
  'newsarticle',
  'blogposting',
  'faqpage',
  'website',
  'webpage',
  'howto',
  'person',
  'localbusiness',
  'course',
  'dataset',
  'techarticle',
  'service',
]);

const SEVERITY_RANK = {
  critical: 0,
  warning: 1,
  info: 2,
};

export function computeGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

function isValidUrlString(val, baseUrl) {
  if (!val || typeof val !== 'string') return false;
  try {
    const parsed = new URL(val, baseUrl);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function escapeHtmlSnippet(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildJsonLdSnippet(url, title, description) {
  let origin = 'https://example.com';
  let name = title || 'Your Brand';
  try {
    const u = new URL(url);
    origin = u.origin;
    if (!title) name = u.hostname.replace(/^www\./, '');
  } catch {
    // keep default
  }
  const payload = {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'Organization',
        name,
        url: origin,
        description: description || `Official website for ${name}.`,
      },
      {
        '@type': 'WebSite',
        name,
        url: origin,
      },
    ],
  };
  const safeJson = JSON.stringify(payload, null, 2).replace(/</g, '\\u003c');
  return `<script type="application/ld+json">\n${safeJson}\n</script>`;
}

/**
 * Audits a single page and its accompanying robots.txt / llms.txt / llms-full.txt signals.
 *
 * @param {{
 *   url: string,
 *   html: string,
 *   htmlStatus?: number,
 *   contentType?: string,
 *   robotsTxt?: string,
 *   robotsStatus?: number,
 *   robotsContentType?: string,
 *   llmsTxt?: string,
 *   llmsStatus?: number,
 *   llmsContentType?: string,
 *   llmsFullStatus?: number,
 *   llmsFullContentType?: string,
 *   xRobotsTag?: string,
 * }} input
 */
export function auditPage(input) {
  const startPerf = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const {
    url,
    html = '',
    htmlStatus = 200,
    contentType = 'text/html',
    responseHeaders = null,
    robotsTxt = '',
    robotsStatus = 404,
    robotsContentType = '',
    llmsTxt = '',
    llmsStatus = 404,
    llmsContentType = '',
    llmsFullStatus = 404,
    llmsFullContentType = '',
    llmsFullText = '',
    xRobotsTag = '',
    apifyAffiliateRef = '',
  } = input || {};

  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    parsedUrl = new URL('https://example.com/');
  }

  const pagePath = `${parsedUrl.pathname || '/'}${parsedUrl.search || ''}`;
  const htmlAnalysis = analyzeHtml(html, parsedUrl.href, { xRobotsTag });
  const botReport = evaluateAiBots(robotsTxt, pagePath, robotsStatus, robotsContentType);
  const llmsReport = validateLlmsTxt(llmsTxt, llmsStatus, llmsContentType);

  const llmsFullAvailable =
    llmsFullStatus >= 200 &&
    llmsFullStatus < 300 &&
    !looksLikeHtmlDocument(llmsFullText, llmsFullContentType);

  const generatedLlmsTxt = generateLlmsTxt({
    siteUrl: parsedUrl.href,
    siteTitle: htmlAnalysis.title || htmlAnalysis.headings.h1[0] || parsedUrl.hostname,
    siteDescription:
      htmlAnalysis.metaDescription ||
      htmlAnalysis.openGraph.description ||
      htmlAnalysis.visibleText.slice(0, 180),
    links: htmlAnalysis.sameOriginLinks,
  });

  const fixes = [];

  // ---------------------------------------------------------------------------
  // Pillar 1: AI Bot Access (25 pts)
  // Scored on the 4 live search/citation bots (5 pts each = 20 pts) + page directives (5 pts).
  // Blocking optional model-training bots (GPTBot, Google-Extended, Applebot-Extended) is
  // treated as an intentional training opt-out (info) with zero score penalty.
  // ---------------------------------------------------------------------------
  const searchBotPoints = botReport.allowedSearchCount * 5; // 4 live search bots * 5 = 20 pts
  const directivePoints = htmlAnalysis.directives.blocksAiOrIndexing ? 0 : 5;
  let aiBotScore = searchBotPoints + directivePoints;
  if (htmlAnalysis.directives.noindex || htmlAnalysis.directives.noai) {
    aiBotScore = Math.max(0, aiBotScore - 8);
  }
  aiBotScore = Math.max(0, Math.min(25, aiBotScore));

  if (botReport.unreachable) {
    fixes.push({
      id: 'robots-unreachable',
      pillar: 'aiBotAccess',
      severity: 'critical',
      impact: 20,
      title: 'Fix /robots.txt server error (HTTP 5xx)',
      description:
        'RFC 9309 instructs crawlers to assume full disallow when /robots.txt returns a 5xx server error.',
      snippet: `User-agent: *\nAllow: /\n\nSitemap: ${parsedUrl.origin}/sitemap.xml`,
    });
  } else {
    const blockedSearchBots = botReport.bots.filter(
      (b) => b.role === 'search' && !b.allowed
    );
    const blockedTrainingBots = botReport.bots.filter(
      (b) => b.role === 'training' && !b.allowed
    );

    if (blockedSearchBots.length > 0) {
      const blockedNames = blockedSearchBots.map((b) => b.name);
      const snippetLines = blockedNames.map((name) => `User-agent: ${name}\nAllow: /`);
      fixes.push({
        id: 'blocked-ai-bots',
        pillar: 'aiBotAccess',
        severity: 'critical',
        impact: blockedSearchBots.length * 5,
        title: `Unblock ${blockedSearchBots.length} live AI search crawler${blockedSearchBots.length === 1 ? '' : 's'} in /robots.txt`,
        description: `Blocked search/citation bot(s): ${blockedNames.join(', ')}. Blocking live search bots prevents ChatGPT Search, Claude, or Perplexity from citing your pages. (You can still keep training-only bots like GPTBot blocked without penalty.)`,
        snippet: snippetLines.join('\n\n'),
      });
    }

    if (blockedTrainingBots.length > 0) {
      const blockedTrainingNames = blockedTrainingBots.map((b) => b.name);
      fixes.push({
        id: 'training-bots-opted-out',
        pillar: 'aiBotAccess',
        severity: 'info',
        impact: 0,
        title: `Model training opt-out detected (${blockedTrainingNames.join(', ')})`,
        description:
          'Blocking optional model-training crawlers is an intentional policy choice and does not reduce your GEO score as long as live search/citation bots (OAI-SearchBot, ChatGPT-User, ClaudeBot, PerplexityBot) remain allowed.',
        snippet: `# Recommended pattern: allow live AI search citations while keeping training opted out\nUser-agent: OAI-SearchBot\nAllow: /\n\nUser-agent: ChatGPT-User\nAllow: /\n\nUser-agent: ClaudeBot\nAllow: /\n\nUser-agent: PerplexityBot\nAllow: /`,
      });
    }
  }

  if (botReport.isHtmlFallback) {
    fixes.push({
      id: 'robots-html-fallback',
      pillar: 'aiBotAccess',
      severity: 'warning',
      impact: 3,
      title: 'Serve plain text at /robots.txt instead of an HTML fallback',
      description:
        '/robots.txt returned HTML instead of text/plain. Serve an explicit plain-text robots.txt file.',
      snippet: `User-agent: *\nAllow: /\n\nSitemap: ${parsedUrl.origin}/sitemap.xml`,
    });
  }

  if (htmlAnalysis.directives.blocksAiOrIndexing) {
    const activeFlags = [];
    if (htmlAnalysis.directives.noindex) activeFlags.push('noindex');
    if (htmlAnalysis.directives.noai) activeFlags.push('noai');
    if (htmlAnalysis.directives.noimageai) activeFlags.push('noimageai');
    fixes.push({
      id: 'blocking-meta-robots',
      pillar: 'aiBotAccess',
      severity: 'critical',
      impact: 13,
      title: `Remove blocking page directive(s): ${activeFlags.join(', ')}`,
      description:
        'A <meta name="robots"> tag or X-Robots-Tag HTTP header is instructing search engines and AI systems not to index or ground answers on this page.',
      snippet: '<meta name="robots" content="index, follow">',
    });
  }

  // ---------------------------------------------------------------------------
  // Pillar 2: llms.txt Readiness (25 pts)
  // ---------------------------------------------------------------------------
  let llmsScore = 0;
  if (llmsReport.exists && !llmsReport.isHtmlFallback) {
    llmsScore += 8;
    if (llmsReport.hasH1) llmsScore += 4;
    if (llmsReport.hasBlockquote) llmsScore += 4;
    if (llmsReport.linkCount >= 2 && llmsReport.hasSections) {
      llmsScore += 6;
    } else if (llmsReport.linkCount >= 1) {
      llmsScore += 4;
    }
  }
  if (llmsFullAvailable) {
    llmsScore += 3;
  }
  llmsScore = Math.max(0, Math.min(25, llmsScore));

  if (llmsReport.isHtmlFallback) {
    fixes.push({
      id: 'llms-html-fallback',
      pillar: 'llmsTxt',
      severity: 'critical',
      impact: 22,
      title: 'Fix /llms.txt returning an HTML SPA fallback page',
      description:
        '/llms.txt returned HTTP 200 with HTML content (typically a catch-all SPA router fallback). Place a static text/plain or text/markdown llms.txt file in your public directory.',
      snippet: generatedLlmsTxt.trim(),
    });
  } else if (!llmsReport.exists) {
    fixes.push({
      id: 'missing-llms-txt',
      pillar: 'llmsTxt',
      severity: 'critical',
      impact: 22,
      title: 'Publish a spec-compliant /llms.txt index at your site root',
      description:
        'No valid /llms.txt was found. Adding /llms.txt gives AI agents and coding assistants a clean, curated index of your authoritative pages.',
      snippet: generatedLlmsTxt.trim(),
    });
  } else if (!llmsReport.valid || !llmsReport.hasSections || llmsReport.linkCount < 2) {
    fixes.push({
      id: 'incomplete-llms-txt',
      pillar: 'llmsTxt',
      severity: 'warning',
      impact: Math.max(2, 22 - (llmsScore - (llmsFullAvailable ? 3 : 0))),
      title: 'Complete /llms.txt formatting per llmstxt.org specification',
      description: llmsReport.issues.join(' ') || 'Add ## Section headings and at least 2 Markdown links.',
      snippet: generatedLlmsTxt.trim(),
    });
  }

  if (!llmsFullAvailable) {
    fixes.push({
      id: 'missing-llms-full-txt',
      pillar: 'llmsTxt',
      severity: 'info',
      impact: 3,
      title: 'Publish /llms-full.txt for full-context AI ingestion',
      description:
        'An optional /llms-full.txt Markdown digest lets LLMs ingest your full product & docs context in a single HTTP request without crawling dozens of HTML templates.',
      snippet: `# ${htmlAnalysis.title || parsedUrl.hostname} — Full Context\n\n> Concise summary of your site.\n\n## Overview\nPaste clean Markdown content for your core pages here.`,
    });
  }

  // ---------------------------------------------------------------------------
  // Pillar 3: SSR & Raw HTML Readability (20 pts)
  // ---------------------------------------------------------------------------
  let ssrScore = 0;
  if (!htmlAnalysis.spaShell.detected) {
    ssrScore += 6;
  }

  if (htmlAnalysis.wordCount >= 150) {
    ssrScore += 6;
  } else if (htmlAnalysis.wordCount >= 60) {
    ssrScore += 4;
  } else if (htmlAnalysis.wordCount >= 25) {
    ssrScore += 2;
  }

  if (htmlAnalysis.headings.h1.length === 1) {
    ssrScore += 4;
  } else if (htmlAnalysis.headings.h1.length > 1) {
    ssrScore += 2;
  }

  if (htmlAnalysis.landmarks.main > 0 || htmlAnalysis.landmarks.article > 0) {
    ssrScore += 4;
  } else if (htmlAnalysis.landmarks.section > 0 || htmlAnalysis.landmarks.nav > 0) {
    ssrScore += 2;
  }

  if (htmlAnalysis.spaShell.detected) {
    ssrScore = Math.min(ssrScore, 4);
    fixes.push({
      id: 'spa-shell-trap',
      pillar: 'ssrReadability',
      severity: 'critical',
      impact: 16,
      title: 'Fix JS-only SPA shell invisible to AI crawlers',
      description: `${htmlAnalysis.spaShell.reasons.join(' ')} Most AI retrieval bots (OAI-SearchBot, ClaudeBot, PerplexityBot) do not execute client-side JavaScript bundles.`,
      snippet:
        '<!-- Enable SSR / SSG (Next.js App Router, Astro, Remix, or static prerendering)\n     so primary content renders inside raw HTML <main> before JS hydrates. -->\n<main>\n  <h1>Your Primary Value Proposition</h1>\n  <p>Core product explanation rendered directly in initial HTML.</p>\n</main>',
    });
  } else if (htmlAnalysis.wordCount < 60) {
    fixes.push({
      id: 'thin-raw-html-content',
      pillar: 'ssrReadability',
      severity: 'warning',
      impact: 6 - (htmlAnalysis.wordCount >= 25 ? 2 : 0),
      title: `Increase visible server-rendered copy (currently ${htmlAnalysis.wordCount} words)`,
      description:
        'Pages with fewer than 60 words in raw HTML give LLMs almost no factual context to summarize or cite.',
      snippet:
        '<main>\n  <article>\n    <h1>Clear Topic Title</h1>\n    <p>Add 150+ words of clear, factual, server-rendered prose answering who it is for and how it works.</p>\n  </article>\n</main>',
    });
  }

  if (htmlAnalysis.headings.h1.length === 0) {
    fixes.push({
      id: 'missing-h1',
      pillar: 'ssrReadability',
      severity: 'warning',
      impact: 4,
      title: 'Add a single descriptive <h1> heading',
      description:
        'No <h1> tag was found in the raw HTML. AI extractors rely on <h1> to identify the primary subject of a page.',
      snippet: `<h1>${escapeHtmlSnippet(htmlAnalysis.title || 'Clear Page Headline')}</h1>`,
    });
  } else if (htmlAnalysis.headings.h1.length > 1) {
    fixes.push({
      id: 'multiple-h1',
      pillar: 'ssrReadability',
      severity: 'info',
      impact: 2,
      title: `Use a single <h1> heading (found ${htmlAnalysis.headings.h1.length})`,
      description:
        'Multiple <h1> tags dilute topical hierarchy. Keep one primary <h1> and demote secondary section headers to <h2>.',
      snippet: '<h1>Primary Page Title</h1>\n<h2>Secondary Section Heading</h2>',
    });
  }

  if (htmlAnalysis.landmarks.main === 0 && htmlAnalysis.landmarks.article === 0) {
    fixes.push({
      id: 'missing-semantic-landmarks',
      pillar: 'ssrReadability',
      severity: 'info',
      impact: htmlAnalysis.landmarks.section > 0 || htmlAnalysis.landmarks.nav > 0 ? 2 : 4,
      title: 'Wrap core page content in <main> or <article>',
      description:
        'Semantic HTML5 landmarks help AI content extractors isolate primary copy from navigation menus and footer boilerplate.',
      snippet: '<main>\n  <article>\n    <!-- Primary page content -->\n  </article>\n</main>',
    });
  }

  // ---------------------------------------------------------------------------
  // Pillar 4: Structured Data / JSON-LD (15 pts)
  // ---------------------------------------------------------------------------
  const matchedEntityTypes = htmlAnalysis.jsonLd.types.filter((t) =>
    KEY_ENTITY_TYPES.has(t.toLowerCase())
  );

  let structuredDataScore = 0;
  if (htmlAnalysis.jsonLd.validCount > 0) {
    structuredDataScore += 7;
    if (htmlAnalysis.jsonLd.invalidCount === 0) {
      structuredDataScore += 3;
    }
    if (matchedEntityTypes.length >= 2) {
      structuredDataScore += 5;
    } else if (matchedEntityTypes.length === 1) {
      structuredDataScore += 3;
    }
  }
  structuredDataScore = Math.max(0, Math.min(15, structuredDataScore));

  if (htmlAnalysis.jsonLd.invalidCount > 0) {
    const firstErr =
      htmlAnalysis.jsonLd.blocks.find((b) => !b.valid)?.error || 'Invalid JSON syntax';
    fixes.push({
      id: 'invalid-json-ld',
      pillar: 'structuredData',
      severity: 'warning',
      impact: htmlAnalysis.jsonLd.validCount === 0 ? 15 : 3,
      title: `Fix ${htmlAnalysis.jsonLd.invalidCount} malformed JSON-LD block${htmlAnalysis.jsonLd.invalidCount === 1 ? '' : 's'}`,
      description: `Schema parser error: ${firstErr}. Malformed JSON-LD is silently discarded by AI knowledge graphs.`,
      snippet: buildJsonLdSnippet(parsedUrl.href, htmlAnalysis.title, htmlAnalysis.metaDescription),
    });
  } else if (htmlAnalysis.jsonLd.validCount === 0) {
    fixes.push({
      id: 'missing-json-ld',
      pillar: 'structuredData',
      severity: 'warning',
      impact: 15,
      title: 'Add Schema.org JSON-LD structured data',
      description:
        'No <script type="application/ld+json"> block detected. Structured entities (Organization, SoftwareApplication, Product, FAQPage) improve citation accuracy and brand disambiguation.',
      snippet: buildJsonLdSnippet(parsedUrl.href, htmlAnalysis.title, htmlAnalysis.metaDescription),
    });
  } else if (matchedEntityTypes.length < 2) {
    fixes.push({
      id: 'expand-json-ld-entities',
      pillar: 'structuredData',
      severity: 'info',
      impact: 5 - (matchedEntityTypes.length === 1 ? 3 : 0),
      title: 'Enrich JSON-LD with core entity types (e.g. Organization + SoftwareApplication/FAQPage)',
      description: `Detected types: ${htmlAnalysis.jsonLd.types.join(', ') || 'none'}. Adding complementary entities strengthens entity graph linking.`,
      snippet: buildJsonLdSnippet(parsedUrl.href, htmlAnalysis.title, htmlAnalysis.metaDescription),
    });
  }

  // ---------------------------------------------------------------------------
  // Pillar 5: Citability & Metadata (15 pts)
  // ---------------------------------------------------------------------------
  let citabilityScore = 0;

  if (htmlAnalysis.title.length >= 10 && htmlAnalysis.title.length <= 70) {
    citabilityScore += 3;
  } else if (htmlAnalysis.title.length > 0) {
    citabilityScore += 2;
  }

  if (
    htmlAnalysis.metaDescription.length >= 50 &&
    htmlAnalysis.metaDescription.length <= 165
  ) {
    citabilityScore += 4;
  } else if (htmlAnalysis.metaDescription.length > 0) {
    citabilityScore += 2;
  }

  const hasValidCanonical = isValidUrlString(htmlAnalysis.canonical, parsedUrl.href);
  if (hasValidCanonical) {
    citabilityScore += 3;
  }

  const hasOgTitle = Boolean(htmlAnalysis.openGraph.title);
  const hasOgDesc = Boolean(htmlAnalysis.openGraph.description);
  if (hasOgTitle && hasOgDesc) {
    citabilityScore += 3;
  } else if (hasOgTitle || hasOgDesc) {
    citabilityScore += 1;
  }

  const hasHierarchy =
    htmlAnalysis.headings.h1.length >= 1 && htmlAnalysis.headings.h2.length >= 1;
  if (hasHierarchy) {
    citabilityScore += 2;
  }

  citabilityScore = Math.max(0, Math.min(15, citabilityScore));

  if (!htmlAnalysis.title) {
    fixes.push({
      id: 'missing-title',
      pillar: 'citability',
      severity: 'warning',
      impact: 3,
      title: 'Add a descriptive <title> tag (10–70 characters)',
      description: 'Search engines and AI citation cards display the page <title> as the primary source label.',
      snippet: `<title>${escapeHtmlSnippet(parsedUrl.hostname)} — Clear Product Summary</title>`,
    });
  }

  if (!htmlAnalysis.metaDescription) {
    fixes.push({
      id: 'missing-meta-description',
      pillar: 'citability',
      severity: 'warning',
      impact: 4,
      title: 'Add a concise <meta name="description"> (50–165 characters)',
      description: 'AI retrieval pipelines frequently use meta descriptions as snippet context when selecting sources to cite.',
      snippet: `<meta name="description" content="Concise 120-155 character summary of what this page offers.">`,
    });
  }

  if (!hasValidCanonical) {
    fixes.push({
      id: 'missing-canonical',
      pillar: 'citability',
      severity: 'info',
      impact: 3,
      title: 'Add a <link rel="canonical"> tag',
      description: 'Canonical URLs prevent duplicate query-string or trailing-slash URLs from splitting citation authority.',
      snippet: `<link rel="canonical" href="${escapeHtmlSnippet(`${parsedUrl.origin}${parsedUrl.pathname}`)}">`,
    });
  }

  if (!hasOgTitle || !hasOgDesc) {
    fixes.push({
      id: 'missing-opengraph',
      pillar: 'citability',
      severity: 'info',
      impact: hasOgTitle || hasOgDesc ? 2 : 3,
      title: 'Add OpenGraph og:title and og:description tags',
      description: 'OpenGraph metadata standardizes how AI browsers and citation cards preview your page.',
      snippet: `<meta property="og:title" content="${escapeHtmlSnippet(htmlAnalysis.title || parsedUrl.hostname)}">\n<meta property="og:description" content="${escapeHtmlSnippet(htmlAnalysis.metaDescription || 'Concise summary of this page.')}">`,
    });
  }

  if (!hasHierarchy) {
    fixes.push({
      id: 'weak-heading-hierarchy',
      pillar: 'citability',
      severity: 'info',
      impact: 2,
      title: 'Structure sections with <h2> subheadings under your <h1>',
      description: 'Clear H1 -> H2 -> H3 hierarchy enables AI retrieval systems to chunk and cite exact passages accurately.',
      snippet: '<h1>Main Topic</h1>\n<h2>Key Capabilities</h2>\n<h2>Frequently Asked Questions</h2>',
    });
  }

  // Sort fixes by severity then impact descending
  fixes.sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    return (b.impact || 0) - (a.impact || 0);
  });

  const totalScore = Math.max(
    0,
    Math.min(100, aiBotScore + llmsScore + ssrScore + structuredDataScore + citabilityScore)
  );
  const grade = computeGrade(totalScore);

  const trainingOptOutNote =
    botReport.blockedTrainingCount > 0
      ? ` (${botReport.blockedTrainingCount} training opt-out${botReport.blockedTrainingCount === 1 ? '' : 's'})`
      : '';
  const directiveNote = htmlAnalysis.directives.blocksAiOrIndexing
    ? ' · blocking page directive detected'
    : '';

  const pillars = {
    aiBotAccess: {
      label: 'AI Bot Access',
      score: aiBotScore,
      max: 25,
      summary: `${botReport.allowedSearchCount}/${botReport.searchTotal} live search bots allowed${trainingOptOutNote}${directiveNote}`,
    },
    llmsTxt: {
      label: 'llms.txt Readiness',
      score: llmsScore,
      max: 25,
      summary: llmsReport.isHtmlFallback
        ? 'HTML 404 fallback returned at /llms.txt'
        : llmsReport.valid
          ? `Valid /llms.txt (${llmsReport.linkCount} links)${llmsFullAvailable ? ' + /llms-full.txt' : ''}`
          : llmsReport.exists
            ? 'Incomplete /llms.txt formatting'
            : 'Missing /llms.txt',
    },
    ssrReadability: {
      label: 'SSR & Raw HTML',
      score: ssrScore,
      max: 20,
      summary: htmlAnalysis.spaShell.detected
        ? `SPA shell trap (${htmlAnalysis.wordCount} raw words)`
        : `${htmlAnalysis.wordCount} visible words, ${htmlAnalysis.headings.h1.length} H1`,
    },
    structuredData: {
      label: 'Structured Data',
      score: structuredDataScore,
      max: 15,
      summary:
        htmlAnalysis.jsonLd.validCount > 0
          ? `${htmlAnalysis.jsonLd.validCount} valid JSON-LD (${matchedEntityTypes.slice(0, 3).join(', ') || 'custom'})`
          : htmlAnalysis.jsonLd.invalidCount > 0
            ? `${htmlAnalysis.jsonLd.invalidCount} malformed JSON-LD block(s)`
            : 'No JSON-LD detected',
    },
    citability: {
      label: 'Citability & Meta',
      score: citabilityScore,
      max: 15,
      summary: `${htmlAnalysis.title ? 'Title' : 'No title'}, ${htmlAnalysis.metaDescription ? 'Meta desc' : 'No desc'}, ${hasValidCanonical ? 'Canonical' : 'No canonical'}`,
    },
  };

  const wafProbe = probeCloudflareAndWaf({
    status: htmlStatus,
    headers: responseHeaders || (xRobotsTag ? { 'x-robots-tag': xRobotsTag } : {}),
    html,
  });
  const robotsAiCheck = evaluateAiBotsV2(robotsTxt, pagePath, robotsStatus, robotsContentType);
  const ssrParity = checkSsrParity(html, parsedUrl.href, { xRobotsTag, htmlAnalysis });
  const citationReadiness = evaluateCitationReadiness({
    url: parsedUrl.href,
    html,
    robotsTxt,
    robotsStatus,
    robotsContentType,
    llmsTxt,
    llmsStatus,
    llmsContentType,
    htmlAnalysis,
    botReport,
    llmsReport,
  });
  const endPerf = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const cpuMs = Number(Math.max(0.05, endPerf - startPerf).toFixed(3));
  const refParam = apifyAffiliateRef ? `?fpr=${encodeURIComponent(apifyAffiliateRef)}` : '';

  return {
    url: parsedUrl.href,
    origin: parsedUrl.origin,
    auditedAt: new Date().toISOString(),
    httpStatus: htmlStatus,
    contentType,
    score: totalScore,
    grade,
    pillars,
    bots: botReport.bots,
    robots: {
      status: botReport.status,
      exists: botReport.exists,
      isHtmlFallback: botReport.isHtmlFallback,
      sitemaps: botReport.sitemaps,
      allowedCount: botReport.allowedCount,
      blockedCount: botReport.blockedCount,
      searchTotal: botReport.searchTotal,
      allowedSearchCount: botReport.allowedSearchCount,
      blockedSearchCount: botReport.blockedSearchCount,
      trainingTotal: botReport.trainingTotal,
      allowedTrainingCount: botReport.allowedTrainingCount,
      blockedTrainingCount: botReport.blockedTrainingCount,
    },
    llms: {
      status: llmsStatus,
      ...llmsReport,
      llmsFullAvailable,
      llmsFullStatus,
    },
    html: {
      title: htmlAnalysis.title,
      metaDescription: htmlAnalysis.metaDescription,
      canonical: htmlAnalysis.canonical,
      openGraph: htmlAnalysis.openGraph,
      directives: htmlAnalysis.directives,
      wordCount: htmlAnalysis.wordCount,
      htmlBytes: htmlAnalysis.htmlBytes,
      textToHtmlRatio: htmlAnalysis.textToHtmlRatio,
      headings: {
        h1Count: htmlAnalysis.headings.h1.length,
        h2Count: htmlAnalysis.headings.h2.length,
        h3Count: htmlAnalysis.headings.h3.length,
        h1: htmlAnalysis.headings.h1.slice(0, 3),
      },
      landmarks: htmlAnalysis.landmarks,
      jsonLd: {
        validCount: htmlAnalysis.jsonLd.validCount,
        invalidCount: htmlAnalysis.jsonLd.invalidCount,
        types: htmlAnalysis.jsonLd.types,
      },
      spaShell: htmlAnalysis.spaShell,
      sameOriginLinksCount: htmlAnalysis.sameOriginLinks.length,
    },
    fixes,
    generatedLlmsTxt,
    v2: {
      version: '2.0.0',
      cpuMs,
      wafProbe,
      robotsAiCheck,
      ssrParity,
      citationReadiness,
      apifyBulkCta: {
        actorName: 'guyamos99/ai-search-geo-auditor',
        url: `https://apify.com/guyamos99/ai-search-geo-auditor${refParam}`,
        pricingSummary: '$0.008 per URL audited (Pay-Per-Event, 1,000+ URLs with rendered Playwright DOM vs Raw HTML parity)',
      },
    },
    // Internal helper payload (stripped or retained by callers as needed)
    _extracted: {
      sameOriginLinks: htmlAnalysis.sameOriginLinks,
      markdownContent: htmlAnalysis.markdownContent,
      visibleText: htmlAnalysis.visibleText,
    },
  };
}

/**
 * Probes `${origin}/llms-full.txt` using HEAD, falling back to a capped GET (4096 bytes)
 * when HEAD returns 405/501 or omits Content-Type on a 2xx response.
 */
export async function probeLlmsFull(origin, fetchOpts = {}) {
  const url = `${origin}/llms-full.txt`;
  let headRes = null;
  try {
    headRes = await safeFetch(url, { ...fetchOpts, method: 'HEAD' });
  } catch {
    headRes = null;
  }

  const needsGetFallback =
    !headRes ||
    headRes.status === 405 ||
    headRes.status === 501 ||
    (headRes.status >= 200 &&
      headRes.status < 300 &&
      !String(headRes.contentType || '').trim());

  if (needsGetFallback) {
    try {
      const getRes = await safeFetch(url, {
        ...fetchOpts,
        method: 'GET',
        maxBytes: 4096,
      });
      return {
        status: getRes.status,
        contentType: getRes.contentType,
        text: getRes.text || '',
      };
    } catch {
      // Fall back to HEAD result if GET also fails
    }
  }

  return headRes
    ? { status: headRes.status, contentType: headRes.contentType, text: headRes.text || '' }
    : { status: 0, contentType: '', text: '' };
}

/**
 * Fetches a target URL + /robots.txt + /llms.txt + /llms-full.txt (HEAD with capped GET fallback)
 * in parallel using SSRF-hardened safeFetch, and runs auditPage().
 */
export async function auditUrl(rawUrl, options = {}) {
  const {
    allowPrivate = false,
    timeoutMs = 8000,
    maxBytes = 1_572_864,
    fetchImpl = globalThis.fetch,
    includeExtracted = false,
    apifyAffiliateRef = '',
  } = options;

  const check = validateTargetUrl(rawUrl, { allowPrivate });
  if (!check.valid) {
    throw new SsrfError(check.error, check.code, 400);
  }

  const targetUrl = check.href;
  const origin = check.url.origin;
  const fetchOpts = { allowPrivate, timeoutMs, maxBytes, fetchImpl };

  const [htmlRes, robotsRes, llmsRes, llmsFullRes] = await Promise.allSettled([
    safeFetch(targetUrl, { ...fetchOpts, method: 'GET' }),
    safeFetch(`${origin}/robots.txt`, { ...fetchOpts, method: 'GET', maxBytes: 262_144 }),
    safeFetch(`${origin}/llms.txt`, { ...fetchOpts, method: 'GET', maxBytes: 524_288 }),
    probeLlmsFull(origin, fetchOpts),
  ]);

  if (htmlRes.status === 'rejected') {
    const err = htmlRes.reason;
    if (err instanceof SsrfError || err instanceof FetchError) {
      throw err;
    }
    throw new FetchError(err?.message || 'Failed to fetch target URL.', 'FETCH_FAILED', 502);
  }

  const page = htmlRes.value;
  const robots = robotsRes.status === 'fulfilled' ? robotsRes.value : null;
  const llms = llmsRes.status === 'fulfilled' ? llmsRes.value : null;
  const llmsFull = llmsFullRes.status === 'fulfilled' ? llmsFullRes.value : null;

  const result = auditPage({
    url: page.url || targetUrl,
    html: page.text,
    htmlStatus: page.status,
    contentType: page.contentType,
    responseHeaders: page.headers,
    robotsTxt: robots ? robots.text : '',
    robotsStatus: robots ? robots.status : 0,
    robotsContentType: robots ? robots.contentType : '',
    llmsTxt: llms ? llms.text : '',
    llmsStatus: llms ? llms.status : 0,
    llmsContentType: llms ? llms.contentType : '',
    llmsFullStatus: llmsFull ? llmsFull.status : 0,
    llmsFullContentType: llmsFull ? llmsFull.contentType : '',
    llmsFullText: llmsFull ? llmsFull.text : '',
    xRobotsTag: page.headers?.get?.('x-robots-tag') || '',
    apifyAffiliateRef,
  });

  if (!includeExtracted) {
    delete result._extracted;
  }

  return result;
}

/**
 * llms.txt & llms-full.txt validator and generator following the llmstxt.org specification.
 * Pure Web-Standard ESM with zero external dependencies.
 */

import { looksLikeHtmlDocument } from './robots.mjs';

/**
 * Approximates LLM token count (~4 characters per token for English/Markdown).
 */
export function estimateTokens(text) {
  if (typeof text !== 'string' || !text) return 0;
  return Math.ceil(text.length / 4);
}

/**
 * Validates an existing /llms.txt response against llmstxt.org conventions.
 * Explicitly rejects SPA HTML 404 fallbacks returned with HTTP 200.
 */
export function validateLlmsTxt(text, status = 200, contentType = '') {
  const exists = status >= 200 && status < 300;
  if (!exists) {
    return {
      exists: false,
      valid: false,
      isHtmlFallback: false,
      hasH1: false,
      hasBlockquote: false,
      hasSections: false,
      linkCount: 0,
      issues: [`/llms.txt returned HTTP ${status || 'unreachable'}.`],
    };
  }

  const raw = typeof text === 'string' ? text.replace(/^\uFEFF/, '') : '';
  const isHtmlFallback = looksLikeHtmlDocument(raw, contentType);
  if (isHtmlFallback) {
    return {
      exists: false,
      valid: false,
      isHtmlFallback: true,
      hasH1: false,
      hasBlockquote: false,
      hasSections: false,
      linkCount: 0,
      issues: [
        '/llms.txt returned an HTML document (likely an SPA 404 fallback) instead of plain text or Markdown.',
      ],
    };
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      exists: true,
      valid: false,
      isHtmlFallback: false,
      hasH1: false,
      hasBlockquote: false,
      hasSections: false,
      linkCount: 0,
      issues: ['/llms.txt is empty.'],
    };
  }

  const hasH1 = /^#\s+\S+/m.test(trimmed);
  const hasBlockquote = /^>\s+\S+/m.test(trimmed);
  const hasSections = /^##\s+\S+/m.test(trimmed);

  // Count markdown links [Label](url) linearly without nested backtracking
  const linkMatches = trimmed.match(/\[[^\]\n]{1,200}\]\([^)\s\n]{1,500}\)/g) || [];
  const linkCount = linkMatches.length;

  const issues = [];
  if (!hasH1) issues.push('Missing top-level "# Site Name" H1 header.');
  if (!hasBlockquote) issues.push('Missing "> Concise site summary" blockquote.');
  if (!hasSections) issues.push('Missing "## Section" groupings for links.');
  if (linkCount === 0) issues.push('No Markdown links ([Title](https://...)) found.');

  return {
    exists: true,
    valid: hasH1 && hasBlockquote && linkCount > 0,
    isHtmlFallback: false,
    hasH1,
    hasBlockquote,
    hasSections,
    linkCount,
    issues,
  };
}

function classifySection(pathname) {
  const lower = (pathname || '/').toLowerCase();
  if (
    lower.startsWith('/docs') ||
    lower.startsWith('/documentation') ||
    lower.startsWith('/guide') ||
    lower.startsWith('/guides') ||
    lower.startsWith('/api') ||
    lower.startsWith('/reference')
  ) {
    return 'Documentation';
  }
  if (
    lower.startsWith('/blog') ||
    lower.startsWith('/articles') ||
    lower.startsWith('/news') ||
    lower.startsWith('/resources') ||
    lower.startsWith('/changelog')
  ) {
    return 'Blog & Resources';
  }
  if (
    lower.startsWith('/pricing') ||
    lower.startsWith('/product') ||
    lower.startsWith('/features') ||
    lower.startsWith('/solutions') ||
    lower.startsWith('/integrations')
  ) {
    return 'Product & Pricing';
  }
  if (
    lower.startsWith('/about') ||
    lower.startsWith('/company') ||
    lower.startsWith('/contact') ||
    lower.startsWith('/security') ||
    lower.startsWith('/privacy') ||
    lower.startsWith('/terms')
  ) {
    return 'Company & Legal';
  }
  return 'Key Pages';
}

function labelFromPathname(pathname) {
  if (!pathname || pathname === '/') return 'Home';
  const segments = pathname.split('/').filter(Boolean);
  const last = segments[segments.length - 1] || 'Home';
  return last
    .replace(/\.html?$/i, '')
    .replace(/[-_]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function cleanSingleLine(str, maxLen = 160) {
  if (!str) return '';
  const collapsed = String(str).replace(/[\r\n]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (collapsed.length <= maxLen) return collapsed;
  return `${collapsed.slice(0, maxLen - 1).trimEnd()}…`;
}

/**
 * Generates a valid llmstxt.org spec `llms.txt` from either a single audited page
 * or a list of crawled multi-page entries.
 *
 * @param {{
 *   siteUrl: string,
 *   siteTitle?: string,
 *   siteDescription?: string,
 *   pages?: Array<{ url: string, title?: string, description?: string, pathname?: string }>,
 *   links?: Array<{ url: string, pathname?: string, text?: string }>,
 * }} input
 */
export function generateLlmsTxt(input) {
  let origin = 'https://example.com';
  let host = 'example.com';
  try {
    const parsed = new URL(input.siteUrl);
    origin = parsed.origin;
    host = parsed.hostname.replace(/^www\./, '');
  } catch {
    // fallback defaults
  }

  const title = cleanSingleLine(input.siteTitle || host, 90);
  const summary = cleanSingleLine(
    input.siteDescription ||
      `Official documentation, product information, and core pages for ${title}.`,
    220
  );

  const entries = [];
  const seen = new Set();

  if (Array.isArray(input.pages) && input.pages.length > 0) {
    for (const page of input.pages) {
      if (!page || !page.url || seen.has(page.url)) continue;
      seen.add(page.url);
      let pathname = page.pathname || '/';
      try {
        pathname = new URL(page.url).pathname;
      } catch {
        // keep default
      }
      entries.push({
        url: page.url,
        pathname,
        label: cleanSingleLine(page.title || labelFromPathname(pathname), 90),
        description: cleanSingleLine(page.description || '', 140),
      });
    }
  } else {
    // Single-page draft mode: seed home/target URL + same-origin links
    const normalizedSeed = input.siteUrl || `${origin}/`;
    let seedPath = '/';
    try {
      seedPath = new URL(normalizedSeed).pathname;
    } catch {
      seedPath = '/';
    }
    seen.add(normalizedSeed);
    entries.push({
      url: normalizedSeed,
      pathname: seedPath,
      label: cleanSingleLine(input.siteTitle || labelFromPathname(seedPath), 90),
      description: cleanSingleLine(
        input.siteDescription || 'Primary landing page and overview.',
        140
      ),
    });

    for (const link of input.links || []) {
      if (!link || !link.url || seen.has(link.url)) continue;
      if (entries.length >= 25) break;
      seen.add(link.url);
      let pathname = link.pathname || '/';
      try {
        pathname = new URL(link.url).pathname;
      } catch {
        // keep default
      }
      entries.push({
        url: link.url,
        pathname,
        label: cleanSingleLine(link.text || labelFromPathname(pathname), 80),
        description: '',
      });
    }
  }

  const sectionOrder = [
    'Key Pages',
    'Documentation',
    'Product & Pricing',
    'Blog & Resources',
    'Company & Legal',
  ];
  const grouped = new Map(sectionOrder.map((s) => [s, []]));

  for (const entry of entries) {
    const section = classifySection(entry.pathname);
    grouped.get(section).push(entry);
  }

  const lines = [`# ${title}`, '', `> ${summary}`, ''];

  for (const section of sectionOrder) {
    const items = grouped.get(section);
    if (!items || items.length === 0) continue;
    lines.push(`## ${section}`);
    for (const item of items) {
      const safeLabel = item.label.replace(/[\[\]]/g, '');
      const line = item.description
        ? `- [${safeLabel}](${item.url}): ${item.description}`
        : `- [${safeLabel}](${item.url})`;
      lines.push(line);
    }
    lines.push('');
  }

  return `${lines.join('\n').trimEnd()}\n`;
}

/**
 * Generates a consolidated `llms-full.txt` Markdown digest with estimated token metadata.
 *
 * @param {{
 *   siteUrl: string,
 *   siteTitle?: string,
 *   siteDescription?: string,
 *   pages: Array<{
 *     url: string,
 *     title?: string,
 *     description?: string,
 *     markdownContent?: string,
 *     visibleText?: string,
 *   }>,
 * }} input
 */
export function generateLlmsFullTxt(input) {
  let host = 'example.com';
  try {
    host = new URL(input.siteUrl).hostname.replace(/^www\./, '');
  } catch {
    // fallback
  }

  const title = cleanSingleLine(input.siteTitle || host, 90);
  const summary = cleanSingleLine(
    input.siteDescription || `Consolidated AI-readable content digest for ${title}.`,
    220
  );
  const pages = Array.isArray(input.pages) ? input.pages : [];

  const bodySections = [];
  for (const page of pages) {
    const pageTitle = cleanSingleLine(page.title || page.url, 100);
    const pageDesc = cleanSingleLine(page.description || '', 200);
    const content = (page.markdownContent || page.visibleText || '').trim();
    const cappedContent =
      content.length > 12000 ? `${content.slice(0, 12000).trimEnd()}\n\n[Truncated]` : content;

    const sectionParts = [`## ${pageTitle}`, `URL: ${page.url}`];
    if (pageDesc) sectionParts.push(`Summary: ${pageDesc}`);
    if (cappedContent) {
      sectionParts.push('', cappedContent);
    }
    bodySections.push(sectionParts.join('\n'));
  }

  const bodyText = bodySections.join('\n\n---\n\n');
  const draftWithoutHeader = `# ${title} — Full Context\n\n> ${summary}\n\n${bodyText}\n`;
  const estimatedTokens = estimateTokens(draftWithoutHeader);

  const finalDoc = [
    `# ${title} — Full Context`,
    '',
    `> ${summary}`,
    '',
    `- Source: ${input.siteUrl}`,
    `- Pages Indexed: ${pages.length}`,
    `- Estimated Tokens: ~${estimatedTokens.toLocaleString('en-US')}`,
    '',
    '---',
    '',
    bodyText,
    '',
  ].join('\n');

  return {
    content: finalDoc,
    estimatedTokens: estimateTokens(finalDoc),
    pageCount: pages.length,
  };
}

/**
 * Linear-time, ReDoS-free HTML parser and GEO content analyzer.
 * Pure Web-Standard ESM with zero external dependencies.
 */

const NAMED_ENTITIES = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ndash: '–',
  mdash: '—',
  copy: '©',
  reg: '®',
  trade: '™',
  hellip: '…',
  lsquo: '‘',
  rsquo: '’',
  ldquo: '“',
  rdquo: '”',
};

const NON_HTML_ASSET_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.svg',
  '.webp',
  '.avif',
  '.ico',
  '.css',
  '.js',
  '.mjs',
  '.cjs',
  '.map',
  '.json',
  '.xml',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.mp4',
  '.webm',
  '.mp3',
  '.wav',
  '.ogg',
]);

const SPA_MOUNT_IDS = new Set(['root', 'app', '__next', '__nuxt', 'react-root', 'vue-app']);

const RAW_SKIP_TAGS = new Set(['script', 'style', 'noscript', 'svg', 'template', 'iframe']);

export function decodeHtmlEntities(str) {
  if (typeof str !== 'string' || !str.includes('&')) return str || '';
  return str.replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]{2,10});/g, (full, entity) => {
    if (entity.startsWith('#x') || entity.startsWith('#X')) {
      const cp = parseInt(entity.slice(2), 16);
      if (Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff) {
        try {
          return String.fromCodePoint(cp);
        } catch {
          return full;
        }
      }
      return full;
    }
    if (entity.startsWith('#')) {
      const cp = parseInt(entity.slice(1), 10);
      if (Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff) {
        try {
          return String.fromCodePoint(cp);
        } catch {
          return full;
        }
      }
      return full;
    }
    const mapped = NAMED_ENTITIES[entity.toLowerCase()];
    return mapped !== undefined ? mapped : full;
  });
}

export function normalizeWhitespace(text) {
  if (!text) return '';
  return text.replace(/\s+/g, ' ').trim();
}

/**
 * Strips HTML comments linearly without regex backtracking.
 */
export function stripHtmlComments(html) {
  if (typeof html !== 'string' || !html.includes('<!--')) return html || '';
  let out = '';
  let pos = 0;
  while (pos < html.length) {
    const start = html.indexOf('<!--', pos);
    if (start === -1) {
      out += html.slice(pos);
      break;
    }
    out += html.slice(pos, start);
    const end = html.indexOf('-->', start + 4);
    if (end === -1) break;
    pos = end + 3;
  }
  return out;
}

/**
 * Finds the closing '>' of an HTML opening tag starting at index of '<',
 * safely respecting single- and double-quoted attribute values.
 */
function findTagEnd(html, startIdx) {
  let quote = '';
  for (let i = startIdx + 1; i < html.length; i++) {
    const ch = html[i];
    if (quote) {
      if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '>') {
      return i;
    }
  }
  return -1;
}

/**
 * Parses attributes from an opening tag's inner string linearly.
 */
function parseAttributes(attrText) {
  const attrs = Object.create(null);
  let i = 0;
  const len = attrText.length;

  while (i < len) {
    while (i < len && /[\s/]/.test(attrText[i])) i += 1;
    if (i >= len) break;

    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(attrText[i])) i += 1;
    const name = attrText.slice(nameStart, i).toLowerCase();
    if (!name) {
      i += 1;
      continue;
    }

    while (i < len && /\s/.test(attrText[i])) i += 1;

    if (i < len && attrText[i] === '=') {
      i += 1;
      while (i < len && /\s/.test(attrText[i])) i += 1;
      let value = '';
      if (i < len && (attrText[i] === '"' || attrText[i] === "'")) {
        const quote = attrText[i];
        i += 1;
        const valStart = i;
        while (i < len && attrText[i] !== quote) i += 1;
        value = attrText.slice(valStart, i);
        if (i < len && attrText[i] === quote) i += 1;
      } else {
        const valStart = i;
        while (i < len && !/[\s>]/.test(attrText[i])) i += 1;
        value = attrText.slice(valStart, i);
      }
      attrs[name] = decodeHtmlEntities(value);
    } else {
      attrs[name] = '';
    }
  }

  return attrs;
}

/**
 * Strips tags linearly from a small HTML fragment and decodes entities.
 */
function stripTagsToText(fragment) {
  if (!fragment) return '';
  let out = '';
  let i = 0;
  const len = fragment.length;
  while (i < len) {
    const lt = fragment.indexOf('<', i);
    if (lt === -1) {
      out += fragment.slice(i);
      break;
    }
    out += fragment.slice(i, lt);
    const gt = findTagEnd(fragment, lt);
    if (gt === -1) break;
    out += ' ';
    i = gt + 1;
  }
  return normalizeWhitespace(decodeHtmlEntities(out));
}

/**
 * Finds the matching closing tag `</tagName>` using case-insensitive linear search.
 */
function findClosingTagIndex(lowerHtml, tagName, fromIdx) {
  const needle = `</${tagName}`;
  let searchPos = fromIdx;
  while (searchPos < lowerHtml.length) {
    const idx = lowerHtml.indexOf(needle, searchPos);
    if (idx === -1) return -1;
    const after = lowerHtml[idx + needle.length];
    if (after === '>' || after === ' ' || after === '\t' || after === '\n' || after === '\r' || after === '/') {
      return idx;
    }
    searchPos = idx + needle.length;
  }
  return -1;
}

function collectJsonLdTypes(node, typesSet) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) collectJsonLdTypes(item, typesSet);
    return;
  }
  if (node['@type']) {
    if (Array.isArray(node['@type'])) {
      for (const t of node['@type']) {
        if (typeof t === 'string' && t.trim()) typesSet.add(t.trim());
      }
    } else if (typeof node['@type'] === 'string' && node['@type'].trim()) {
      typesSet.add(node['@type'].trim());
    }
  }
  if (Array.isArray(node['@graph'])) {
    collectJsonLdTypes(node['@graph'], typesSet);
  }
  for (const key of Object.keys(node)) {
    if (key === '@type' || key === '@graph') continue;
    const val = node[key];
    if (val && typeof val === 'object') {
      collectJsonLdTypes(val, typesSet);
    }
  }
}

function parseMetaRobotsDirectives(metaRobotsList, xRobotsTag = '') {
  const tokens = new Set();
  const sources = [...metaRobotsList];
  if (typeof xRobotsTag === 'string' && xRobotsTag.trim()) {
    sources.push({ name: 'x-robots-tag', content: xRobotsTag });
  }

  for (const item of sources) {
    const raw = String(item.content || '').toLowerCase();
    for (const part of raw.split(/[\s,;]+/)) {
      const cleaned = part.trim();
      if (!cleaned) continue;
      // Handle bot-scoped X-Robots-Tag like "gptbot: noindex"
      const directive = cleaned.includes(':') ? cleaned.split(':').pop().trim() : cleaned;
      if (directive) tokens.add(directive);
    }
  }

  const noindex = tokens.has('noindex') || tokens.has('none');
  const nofollow = tokens.has('nofollow') || tokens.has('none');
  const noai = tokens.has('noai');
  const noimageai = tokens.has('noimageai');

  return {
    tokens: Array.from(tokens),
    noindex,
    nofollow,
    noai,
    noimageai,
    blocksAiOrIndexing: noindex || noai || noimageai,
  };
}

function hasNonHtmlAssetExtension(pathname) {
  const lower = pathname.toLowerCase();
  const lastSlash = lower.lastIndexOf('/');
  const segment = lower.slice(lastSlash + 1);
  const dotIdx = segment.lastIndexOf('.');
  if (dotIdx === -1) return false;
  const ext = segment.slice(dotIdx);
  return NON_HTML_ASSET_EXTENSIONS.has(ext);
}

/**
 * Extracts visible text and clean Markdown blocks from HTML body linearly.
 */
function extractVisibleContent(cleanHtml, lowerHtml) {
  // Narrow to <body> if present
  let bodyStart = 0;
  let bodyEnd = cleanHtml.length;

  const bodyOpenIdx = lowerHtml.indexOf('<body');
  if (bodyOpenIdx !== -1) {
    const bodyTagEnd = findTagEnd(cleanHtml, bodyOpenIdx);
    if (bodyTagEnd !== -1) {
      bodyStart = bodyTagEnd + 1;
      const bodyCloseIdx = findClosingTagIndex(lowerHtml, 'body', bodyStart);
      if (bodyCloseIdx !== -1) {
        bodyEnd = bodyCloseIdx;
      }
    }
  }

  const textParts = [];
  const mdLines = [];
  let currentLine = '';

  const flushLine = (prefix = '') => {
    const trimmed = normalizeWhitespace(decodeHtmlEntities(currentLine));
    if (trimmed) {
      mdLines.push(prefix ? `${prefix}${trimmed}` : trimmed);
    }
    currentLine = '';
  };

  let activeBlockPrefix = '';
  let i = bodyStart;

  while (i < bodyEnd) {
    const lt = cleanHtml.indexOf('<', i);
    if (lt === -1 || lt >= bodyEnd) {
      const chunk = cleanHtml.slice(i, bodyEnd);
      textParts.push(chunk);
      currentLine += chunk;
      break;
    }

    if (lt > i) {
      const chunk = cleanHtml.slice(i, lt);
      textParts.push(chunk);
      currentLine += chunk;
    }

    const gt = findTagEnd(cleanHtml, lt);
    if (gt === -1 || gt >= bodyEnd) break;

    const rawTag = cleanHtml.slice(lt + 1, gt).trim();
    if (!rawTag) {
      i = gt + 1;
      continue;
    }

    const isClosing = rawTag.startsWith('/');
    const nameBody = isClosing ? rawTag.slice(1).trim() : rawTag;
    let nameEnd = 0;
    while (nameEnd < nameBody.length && /[a-zA-Z0-9:-]/.test(nameBody[nameEnd])) {
      nameEnd += 1;
    }
    const tagName = nameBody.slice(0, nameEnd).toLowerCase();

    if (!isClosing && RAW_SKIP_TAGS.has(tagName)) {
      const closeIdx = findClosingTagIndex(lowerHtml, tagName, gt + 1);
      if (closeIdx !== -1 && closeIdx < bodyEnd) {
        const closeEnd = findTagEnd(cleanHtml, closeIdx);
        i = closeEnd !== -1 ? closeEnd + 1 : bodyEnd;
      } else {
        i = gt + 1;
      }
      textParts.push(' ');
      continue;
    }

    if (!isClosing) {
      if (tagName === 'h1') {
        flushLine(activeBlockPrefix);
        activeBlockPrefix = '# ';
      } else if (tagName === 'h2') {
        flushLine(activeBlockPrefix);
        activeBlockPrefix = '## ';
      } else if (tagName === 'h3') {
        flushLine(activeBlockPrefix);
        activeBlockPrefix = '### ';
      } else if (tagName === 'li') {
        flushLine(activeBlockPrefix);
        activeBlockPrefix = '- ';
      } else if (
        tagName === 'p' ||
        tagName === 'div' ||
        tagName === 'section' ||
        tagName === 'article' ||
        tagName === 'tr' ||
        tagName === 'blockquote' ||
        tagName === 'br'
      ) {
        flushLine(activeBlockPrefix);
        activeBlockPrefix = tagName === 'blockquote' ? '> ' : '';
      }
    } else {
      if (
        tagName === 'h1' ||
        tagName === 'h2' ||
        tagName === 'h3' ||
        tagName === 'li' ||
        tagName === 'p' ||
        tagName === 'blockquote' ||
        tagName === 'div' ||
        tagName === 'section' ||
        tagName === 'article'
      ) {
        flushLine(activeBlockPrefix);
        activeBlockPrefix = '';
      }
    }

    textParts.push(' ');
    i = gt + 1;
  }

  flushLine(activeBlockPrefix);

  const visibleText = normalizeWhitespace(decodeHtmlEntities(textParts.join(' ')));
  const words = visibleText
    ? visibleText.split(' ').filter((w) => /[a-zA-Z0-9\u00C0-\u024F\u0590-\u05FF]/.test(w))
    : [];

  // Deduplicate consecutive identical blank lines and cap markdown digest length cleanly
  const dedupedMd = [];
  for (const line of mdLines) {
    if (line.length < 2) continue;
    if (dedupedMd[dedupedMd.length - 1] !== line) {
      dedupedMd.push(line);
    }
  }

  return {
    visibleText,
    wordCount: words.length,
    markdownContent: dedupedMd.join('\n\n'),
  };
}

/**
 * Analyzes an HTML document linearly for GEO/AI visibility signals.
 *
 * @param {string} html
 * @param {string} pageUrl
 * @param {{ xRobotsTag?: string }} [options]
 */
export function analyzeHtml(html, pageUrl = 'https://example.com/', options = {}) {
  const rawHtml = typeof html === 'string' ? html : '';
  const cleanHtml = stripHtmlComments(rawHtml);
  const lowerHtml = cleanHtml.toLowerCase();

  let pageOrigin = '';
  try {
    pageOrigin = new URL(pageUrl).origin;
  } catch {
    pageOrigin = '';
  }

  let title = '';
  let metaDescription = '';
  let canonical = '';
  const openGraph = {
    title: '',
    description: '',
    type: '',
    url: '',
    image: '',
  };
  const metaRobots = [];
  const jsonLdBlocks = [];
  const allJsonLdTypes = new Set();
  const headings = { h1: [], h2: [], h3: [] };
  const landmarks = {
    main: 0,
    article: 0,
    nav: 0,
    header: 0,
    footer: 0,
    section: 0,
  };
  const sameOriginLinkMap = new Map();
  const spaMountPoints = [];
  let scriptCount = 0;
  let hasJsRequiredNoscript = false;

  let i = 0;
  const len = cleanHtml.length;

  while (i < len) {
    const lt = cleanHtml.indexOf('<', i);
    if (lt === -1) break;

    const gt = findTagEnd(cleanHtml, lt);
    if (gt === -1) break;

    const rawTag = cleanHtml.slice(lt + 1, gt).trim();
    if (!rawTag || rawTag.startsWith('!') || rawTag.startsWith('?')) {
      i = gt + 1;
      continue;
    }

    if (rawTag.startsWith('/')) {
      i = gt + 1;
      continue;
    }

    let nameEnd = 0;
    while (nameEnd < rawTag.length && /[a-zA-Z0-9:-]/.test(rawTag[nameEnd])) {
      nameEnd += 1;
    }
    const tagName = rawTag.slice(0, nameEnd).toLowerCase();
    const attrText = rawTag.slice(nameEnd);
    const attrs = attrText.trim() ? parseAttributes(attrText) : Object.create(null);

    if (tagName in landmarks) {
      landmarks[tagName] += 1;
    }

    if (tagName === 'title' && !title) {
      const closeIdx = findClosingTagIndex(lowerHtml, 'title', gt + 1);
      if (closeIdx !== -1) {
        title = stripTagsToText(cleanHtml.slice(gt + 1, closeIdx));
        const closeEnd = findTagEnd(cleanHtml, closeIdx);
        i = closeEnd !== -1 ? closeEnd + 1 : gt + 1;
        continue;
      }
    }

    if (tagName === 'meta') {
      const name = (attrs.name || '').toLowerCase().trim();
      const prop = (attrs.property || '').toLowerCase().trim();
      const content = (attrs.content || '').trim();

      if (name === 'description' && content && !metaDescription) {
        metaDescription = content;
      } else if (
        (name === 'robots' ||
          name === 'googlebot' ||
          name === 'gptbot' ||
          name === 'claudebot') &&
        content
      ) {
        metaRobots.push({ name, content });
      } else if (prop === 'og:title' && content && !openGraph.title) {
        openGraph.title = content;
      } else if (prop === 'og:description' && content && !openGraph.description) {
        openGraph.description = content;
      } else if (prop === 'og:type' && content && !openGraph.type) {
        openGraph.type = content;
      } else if (prop === 'og:url' && content && !openGraph.url) {
        openGraph.url = content;
      } else if (prop === 'og:image' && content && !openGraph.image) {
        openGraph.image = content;
      }
    }

    if (tagName === 'link') {
      const rel = (attrs.rel || '').toLowerCase().split(/\s+/);
      if (rel.includes('canonical') && attrs.href && !canonical) {
        canonical = attrs.href.trim();
      }
    }

    if (tagName === 'script') {
      const closeIdx = findClosingTagIndex(lowerHtml, 'script', gt + 1);
      const inner = closeIdx !== -1 ? cleanHtml.slice(gt + 1, closeIdx) : '';
      const type = (attrs.type || '').toLowerCase().split(';')[0].trim();

      if (type === 'application/ld+json') {
        const trimmedJson = inner.trim();
        if (trimmedJson) {
          try {
            const parsed = JSON.parse(trimmedJson);
            const typesSet = new Set();
            collectJsonLdTypes(parsed, typesSet);
            const types = Array.from(typesSet);
            for (const t of types) allJsonLdTypes.add(t);
            jsonLdBlocks.push({
              valid: true,
              types,
              rawLength: trimmedJson.length,
            });
          } catch (err) {
            jsonLdBlocks.push({
              valid: false,
              types: [],
              rawLength: trimmedJson.length,
              error: err?.message || 'Invalid JSON syntax',
            });
          }
        }
      } else {
        scriptCount += 1;
      }

      if (closeIdx !== -1) {
        const closeEnd = findTagEnd(cleanHtml, closeIdx);
        i = closeEnd !== -1 ? closeEnd + 1 : gt + 1;
        continue;
      }
    }

    if (tagName === 'noscript') {
      const closeIdx = findClosingTagIndex(lowerHtml, 'noscript', gt + 1);
      if (closeIdx !== -1) {
        const noscriptText = stripTagsToText(cleanHtml.slice(gt + 1, closeIdx)).toLowerCase();
        if (
          noscriptText.includes('javascript') &&
          (noscriptText.includes('enable') ||
            noscriptText.includes('required') ||
            noscriptText.includes('turn on') ||
            noscriptText.includes('need'))
        ) {
          hasJsRequiredNoscript = true;
        }
        const closeEnd = findTagEnd(cleanHtml, closeIdx);
        i = closeEnd !== -1 ? closeEnd + 1 : gt + 1;
        continue;
      }
    }

    if (tagName === 'style' || tagName === 'svg' || tagName === 'template') {
      const closeIdx = findClosingTagIndex(lowerHtml, tagName, gt + 1);
      if (closeIdx !== -1) {
        const closeEnd = findTagEnd(cleanHtml, closeIdx);
        i = closeEnd !== -1 ? closeEnd + 1 : gt + 1;
        continue;
      }
    }

    if (tagName === 'h1' || tagName === 'h2' || tagName === 'h3') {
      const closeIdx = findClosingTagIndex(lowerHtml, tagName, gt + 1);
      if (closeIdx !== -1) {
        const headingText = stripTagsToText(cleanHtml.slice(gt + 1, closeIdx));
        if (headingText) {
          headings[tagName].push(headingText);
        }
      }
    }

    if (
      (tagName === 'div' && attrs.id && SPA_MOUNT_IDS.has(attrs.id.toLowerCase())) ||
      tagName === 'app-root'
    ) {
      const closeIdx = findClosingTagIndex(lowerHtml, tagName, gt + 1);
      if (closeIdx !== -1) {
        const innerText = stripTagsToText(cleanHtml.slice(gt + 1, closeIdx));
        if (!innerText) {
          spaMountPoints.push(tagName === 'app-root' ? '<app-root>' : `#${attrs.id}`);
        }
      }
    }

    if (tagName === 'a' && attrs.href) {
      const href = attrs.href.trim();
      if (
        href &&
        !href.startsWith('#') &&
        !href.startsWith('mailto:') &&
        !href.startsWith('tel:') &&
        !href.startsWith('javascript:')
      ) {
        try {
          const resolved = new URL(href, pageUrl);
          if (
            (resolved.protocol === 'http:' || resolved.protocol === 'https:') &&
            pageOrigin &&
            resolved.origin === pageOrigin &&
            !hasNonHtmlAssetExtension(resolved.pathname)
          ) {
            resolved.hash = '';
            const normalizedHref = resolved.href;
            const closeIdx = findClosingTagIndex(lowerHtml, 'a', gt + 1);
            const anchorText =
              closeIdx !== -1 ? stripTagsToText(cleanHtml.slice(gt + 1, closeIdx)) : '';
            const existing = sameOriginLinkMap.get(normalizedHref);
            if (!existing || (!existing.text && anchorText)) {
              sameOriginLinkMap.set(normalizedHref, {
                url: normalizedHref,
                pathname: resolved.pathname,
                text: anchorText.slice(0, 120),
              });
            }
          }
        } catch {
          // Ignore malformed href
        }
      }
    }

    i = gt + 1;
  }

  const { visibleText, wordCount, markdownContent } = extractVisibleContent(cleanHtml, lowerHtml);
  const textToHtmlRatio =
    rawHtml.length > 0 ? Number((visibleText.length / rawHtml.length).toFixed(4)) : 0;

  const spaReasons = [];
  if (spaMountPoints.length > 0 && wordCount < 60 && scriptCount >= 1) {
    spaReasons.push(
      `Empty client-side mount point (${spaMountPoints.join(', ')}) with only ${wordCount} visible words and ${scriptCount} script tag(s).`
    );
  }
  if (hasJsRequiredNoscript && wordCount < 60) {
    spaReasons.push(
      `Page contains a <noscript> JavaScript requirement warning and only ${wordCount} visible words.`
    );
  }
  if (spaReasons.length === 0 && wordCount < 35 && scriptCount >= 3 && rawHtml.length > 400) {
    spaReasons.push(
      `Very low raw HTML word count (${wordCount} words) paired with ${scriptCount} scripts suggests client-only rendering.`
    );
  }

  const directives = parseMetaRobotsDirectives(metaRobots, options.xRobotsTag || '');

  return {
    title,
    metaDescription,
    canonical,
    openGraph,
    metaRobots,
    directives,
    jsonLd: {
      blocks: jsonLdBlocks,
      validCount: jsonLdBlocks.filter((b) => b.valid).length,
      invalidCount: jsonLdBlocks.filter((b) => !b.valid).length,
      types: Array.from(allJsonLdTypes),
    },
    headings,
    landmarks,
    visibleText,
    wordCount,
    htmlBytes: rawHtml.length,
    textToHtmlRatio,
    markdownContent,
    spaShell: {
      detected: spaReasons.length > 0,
      reasons: spaReasons,
      mountPoints: spaMountPoints,
      scriptCount,
      hasJsRequiredNoscript,
    },
    sameOriginLinks: Array.from(sameOriginLinkMap.values()),
  };
}

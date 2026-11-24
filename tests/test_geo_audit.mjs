import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  parseRobotsTxt,
  isPathAllowed,
  evaluateAiBots,
  AI_CRAWLERS,
} from '../core/robots.mjs';
import {
  validateTargetUrl,
  normalizeInputUrl,
  safeFetch,
  SsrfError,
  FetchError,
} from '../core/ssrf.mjs';
import { analyzeHtml } from '../core/html_parser.mjs';
import { validateLlmsTxt } from '../core/llms_generator.mjs';
import { auditPage, auditUrl, probeLlmsFull } from '../core/analyzer.mjs';
import {
  onRequestOptions,
  onRequestGet,
  onRequestPost,
  createAuditHandler,
} from '../functions/api/audit.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

function makeHealthyHtml(title, heading, pathSuffix = '/', origin = 'https://healthy.example.com') {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>${title}</title>
  <meta name="description" content="Comprehensive server-rendered documentation and product details designed for humans and AI answer engines to parse cleanly.">
  <link rel="canonical" href="${origin}${pathSuffix}">
  <meta property="og:title" content="${title}">
  <meta property="og:description" content="Comprehensive server-rendered documentation and product details.">
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "Organization",
        "name": "Healthy SaaS",
        "url": "https://healthy.example.com"
      },
      {
        "@type": "SoftwareApplication",
        "name": "${title}",
        "applicationCategory": "DeveloperApplication"
      }
    ]
  }
  </script>
</head>
<body>
  <header><nav><a href="/">Home</a> <a href="/docs">Docs</a> <a href="/pricing">Pricing</a></nav></header>
  <main>
    <article>
      <h1>${heading}</h1>
      <p>
        Healthy SaaS provides reliable, low-latency developer infrastructure engineered for modern
        engineering organizations. Every route is server-side rendered so both human visitors and AI
        retrieval pipelines receive complete semantic HTML on the very first byte without waiting for
        heavy client-side JavaScript bundles to hydrate.
      </p>
      <h2>Core Architecture and Capabilities</h2>
      <p>
        Our platform supports deterministic deployments, automated schema validation, transparent
        observability metrics, role-based access controls, and predictable usage-based billing across
        global edge regions. Teams integrate our REST APIs and command-line utilities into continuous
        integration pipelines in under five minutes while maintaining full compliance and uptime SLAs.
      </p>
      <h2>Transparent Technical Documentation</h2>
      <p>
        Explore structured guides, reference specifications, migration checklists, and production
        architecture examples curated directly inside our public documentation portal and indexed cleanly
        for ChatGPT Search, Claude, Perplexity, and Google Gemini grounding systems worldwide.
      </p>
      <p>
        Every endpoint exposes deterministic JSON responses, strict input validation, predictable latency
        budgets, and zero-dependency client SDKs so engineering teams can adopt and verify changes
        safely across staging and production environments without operational friction.
      </p>
    </article>
  </main>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// 1. Core Purity Check (Cloudflare Pages Compatibility)
// ---------------------------------------------------------------------------
describe('core/ pure Web-Standard ESM compliance', () => {
  it('contains zero Node-only imports across all core/*.mjs modules', async () => {
    const coreDir = path.join(ROOT_DIR, 'core');
    const files = (await fs.readdir(coreDir)).filter((f) => f.endsWith('.mjs'));
    assert.ok(files.length >= 5);
    for (const file of files) {
      const src = await fs.readFile(path.join(coreDir, file), 'utf8');
      assert.doesNotMatch(
        src,
        /from\s+['"]node:|require\(['"]node:/,
        `${file} must not import node:* modules`
      );
    }
  });
});

// ---------------------------------------------------------------------------
// 2. RFC 9309 robots.txt Parser & Bot Role Tests
// ---------------------------------------------------------------------------
describe('core/robots.mjs — RFC 9309 parser & AI bot role evaluation', () => {
  it('enforces specific User-agent precedence, longest-path Allow/Disallow override, wildcards, and $ anchor', () => {
    const robots = `
      # Global rules
      User-agent: *
      Disallow: /private/
      Allow: /private/public-guide
      Disallow: /*.pdf$

      User-agent: gptbot
      Disallow: /
      Allow: /blog/

      User-agent: ClaudeBot
      Disallow: /docs
      Allow: /docs

      Sitemap: https://example.com/sitemap.xml
      Sitemap: https://example.com/sitemap-blog.xml
      Sitemap: https://example.com/sitemap.xml
    `;

    const parsed = parseRobotsTxt(robots);
    assert.deepEqual(parsed.sitemaps, [
      'https://example.com/sitemap.xml',
      'https://example.com/sitemap-blog.xml',
    ]);

    // Specific GPTBot group overrides wildcard '*' (case-insensitive)
    assert.equal(isPathAllowed(parsed, 'GPTBot', '/').allowed, false);
    assert.equal(isPathAllowed(parsed, 'GPTBot', '/pricing').allowed, false);
    // Longest-path Allow overrides shorter Disallow '/'
    assert.equal(isPathAllowed(parsed, 'GPTBot', '/blog/geo-guide').allowed, true);

    // Equal-length tie: Allow wins over Disallow per RFC 9309 §2.2.2
    assert.equal(isPathAllowed(parsed, 'ClaudeBot', '/docs/api').allowed, true);

    // Wildcard fallback for PerplexityBot
    assert.equal(isPathAllowed(parsed, 'PerplexityBot', '/private/secret').allowed, false);
    assert.equal(isPathAllowed(parsed, 'PerplexityBot', '/private/public-guide').allowed, true);
    assert.equal(isPathAllowed(parsed, 'PerplexityBot', '/assets/whitepaper.pdf').allowed, false);
    assert.equal(isPathAllowed(parsed, 'PerplexityBot', '/assets/whitepaper.pdf?download=1').allowed, true);
  });

  it('classifies 4 live search bots vs 3 optional training bots and detects HTML fallbacks', () => {
    const robots = `
      User-agent: GPTBot
      Disallow: /
      User-agent: PerplexityBot
      Disallow: /
    `;
    const report = evaluateAiBots(robots, '/', 200, 'text/plain');
    assert.equal(report.totalBots, 7);
    assert.equal(AI_CRAWLERS.length, 7);
    assert.equal(report.searchTotal, 4);
    assert.equal(report.trainingTotal, 3);
    assert.equal(report.allowedSearchCount, 3);
    assert.equal(report.blockedSearchCount, 1);
    assert.equal(report.allowedTrainingCount, 2);
    assert.equal(report.blockedTrainingCount, 1);
    assert.equal(report.allowedCount, 5);
    assert.equal(report.blockedCount, 2);

    const gptBot = report.bots.find((b) => b.name === 'GPTBot');
    const perplexityBot = report.bots.find((b) => b.name === 'PerplexityBot');
    const claudeBot = report.bots.find((b) => b.name === 'ClaudeBot');
    assert.equal(gptBot.role, 'training');
    assert.equal(gptBot.allowed, false);
    assert.equal(perplexityBot.role, 'search');
    assert.equal(perplexityBot.allowed, false);
    assert.equal(claudeBot.role, 'search');
    assert.equal(claudeBot.allowed, true);

    // HTML fallback detection
    const htmlFallback = evaluateAiBots(
      '<!DOCTYPE html><html><body>404</body></html>',
      '/',
      200,
      'text/html'
    );
    assert.equal(htmlFallback.isHtmlFallback, true);
    assert.equal(htmlFallback.exists, false);
  });
});

// ---------------------------------------------------------------------------
// 3. Strict SSRF Protection Tests
// ---------------------------------------------------------------------------
describe('core/ssrf.mjs — strict URL validation, IPv6 tunneling, ports, deadline & header stripping', () => {
  const blockedUrls = [
    'http://localhost/',
    'http://localhost:3000/api',
    'http://localhost./',
    'http://app.localhost/',
    'http://printer.local/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://service.internal/',
    'http://127.0.0.1/',
    'http://127.0.0.42:8080/',
    'http://10.0.0.1/',
    'http://172.16.0.1/',
    'http://172.31.255.254/',
    'http://192.168.1.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://0.0.0.0/',
    'http://100.64.0.1/',
    'http://[::1]/',
    'http://[fc00::1]/',
    'http://[fe80::1]/',
    'http://[fd00:ec2::254]/latest/meta-data/',
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:169.254.169.254]/',
    'http://[::ffff:0:127.0.0.1]/',
    'http://[::ffff:0:169.254.169.254]/',
    'http://[::169.254.169.254]/',
    'http://[64:ff9b::169.254.169.254]/',
    'http://[64:ff9b:1::127.0.0.1]/',
    'http://[2002:7f00:0001::1]/',
    'http://[2002:a9fe:a9fe::1]/',
    'http://[2001::1]/',
    'http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/',
    'file:///etc/passwd',
    'ftp://example.com/file',
    'javascript:alert(1)',
    'http://0x7f000001/',
    'http://2130706433/',
    'http://0177.0.0.1/',
    'http://example.com@127.0.0.1/',
    'http://redis:6379/',
    'https://example.com:22/',
    'http://example.com:25/',
    'http://1.1.1.1:6379/',
    'https://example.com:8443/',
  ];

  for (const bad of blockedUrls) {
    it(`blocks SSRF target: ${bad}`, () => {
      const res = validateTargetUrl(bad);
      assert.equal(res.valid, false, `Expected ${bad} to be blocked`);
    });
  }

  it('allows standard public http/https URLs (ports 80/443) and blocks all cloud metadata ranges even under allowPrivate', () => {
    assert.equal(validateTargetUrl('https://example.com/docs').valid, true);
    assert.equal(validateTargetUrl('http://example.com:80/docs').valid, true);
    assert.equal(validateTargetUrl('https://example.com:443/docs').valid, true);
    assert.equal(validateTargetUrl('http://1.1.1.1/').valid, true);
    assert.equal(validateTargetUrl('http://127.0.0.1:8787/', { allowPrivate: true }).valid, true);

    // Cloud metadata targets MUST remain blocked even under allowPrivate: true
    for (const metaUrl of [
      'http://169.254.169.254/latest/meta-data/',
      'http://[fd00:ec2::254]/latest/meta-data/',
      'http://[::169.254.169.254]/',
      'http://[64:ff9b::169.254.169.254]/',
      'http://[::ffff:169.254.169.254]/',
      'http://[::ffff:0:169.254.169.254]/',
      'http://[2002:a9fe:a9fe::1]/',
      'http://[fe80::1]/',
      'http://metadata.google.internal/computeMetadata/v1/',
    ]) {
      assert.equal(
        validateTargetUrl(metaUrl, { allowPrivate: true }).valid,
        false,
        `Expected metadata target ${metaUrl} to stay blocked even with allowPrivate: true`
      );
    }

    assert.equal(normalizeInputUrl('file:///etc/passwd'), 'file:///etc/passwd');
    assert.equal(normalizeInputUrl('example.com'), 'https://example.com');
  });

  it('blocks redirect from a public URL to 169.254.169.254 in safeFetch', async () => {
    const mockFetch = async (url) => {
      if (url === 'https://public-site.example.com/start') {
        return new Response(null, {
          status: 302,
          headers: { Location: 'http://169.254.169.254/latest/meta-data/' },
        });
      }
      throw new Error(`Should never reach ${url}`);
    };

    await assert.rejects(
      () => safeFetch('https://public-site.example.com/start', { fetchImpl: mockFetch }),
      (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED'
    );
  });

  it('blocks redirect from a real local HTTP server to 169.254.169.254', async () => {
    const server = http.createServer((req, res) => {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    try {
      await assert.rejects(
        () => safeFetch(`http://127.0.0.1:${port}/bounce`, { allowPrivate: true }),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED'
      );
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('enforces a single overall deadline across multi-hop redirects', async () => {
    const mockFetch = async (url, init) => {
      await new Promise((resolve, reject) => {
        const t = setTimeout(resolve, 75);
        init.signal?.addEventListener('abort', () => {
          clearTimeout(t);
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });

      if (url === 'https://slow.example.com/hop1') {
        return new Response(null, { status: 302, headers: { Location: '/hop2' } });
      }
      if (url === 'https://slow.example.com/hop2') {
        return new Response(null, { status: 302, headers: { Location: '/hop3' } });
      }
      return new Response('ok', { status: 200 });
    };

    const startedAt = Date.now();
    await assert.rejects(
      () =>
        safeFetch('https://slow.example.com/hop1', {
          timeoutMs: 130,
          maxRedirects: 5,
          fetchImpl: mockFetch,
        }),
      (err) => err instanceof FetchError && err.code === 'TIMEOUT'
    );
    const elapsed = Date.now() - startedAt;
    assert.ok(elapsed < 260, `Expected single deadline enforcement (~130ms), took ${elapsed}ms`);
  });

  it('strips sensitive auth/cookie headers on cross-origin and HTTPS->HTTP redirects', async () => {
    const seenHeaders = [];
    const mockFetch = async (url, init) => {
      seenHeaders.push({ url, headers: { ...init.headers } });
      if (url === 'https://origin-a.example.com/start') {
        return new Response(null, {
          status: 302,
          headers: { Location: 'https://origin-a.example.com/same-origin' },
        });
      }
      if (url === 'https://origin-a.example.com/same-origin') {
        return new Response(null, {
          status: 302,
          headers: { Location: 'https://origin-b.example.com/cross-origin' },
        });
      }
      return new Response('done', { status: 200, headers: { 'Content-Type': 'text/plain' } });
    };

    const res = await safeFetch('https://origin-a.example.com/start', {
      headers: {
        Authorization: 'Bearer super-secret',
        Cookie: 'session=abc123',
        'X-API-Key': 'key-999',
        'X-Custom-Auth': 'secret-token',
        'X-Trace-Id': 'trace-safe',
      },
      fetchImpl: mockFetch,
    });

    assert.equal(res.status, 200);
    assert.equal(seenHeaders.length, 3);

    // Same-origin HTTPS -> HTTPS retains headers
    assert.equal(seenHeaders[1].headers.Authorization, 'Bearer super-secret');
    assert.equal(seenHeaders[1].headers.Cookie, 'session=abc123');

    // Cross-origin redirect strips all sensitive headers while keeping benign X-Trace-Id
    assert.equal(seenHeaders[2].headers.Authorization, undefined);
    assert.equal(seenHeaders[2].headers.Cookie, undefined);
    assert.equal(seenHeaders[2].headers['X-API-Key'], undefined);
    assert.equal(seenHeaders[2].headers['X-Custom-Auth'], undefined);
    assert.equal(seenHeaders[2].headers['X-Trace-Id'], 'trace-safe');

    // HTTPS -> HTTP downgrade on same host also strips sensitive headers
    const downgradeSeen = [];
    const downgradeFetch = async (url, init) => {
      downgradeSeen.push({ url, headers: { ...init.headers } });
      if (url === 'https://downgrade.example.com/secure') {
        return new Response(null, {
          status: 302,
          headers: { Location: 'http://downgrade.example.com/plain' },
        });
      }
      return new Response('ok', { status: 200 });
    };

    await safeFetch('https://downgrade.example.com/secure', {
      headers: { Authorization: 'Bearer secret', 'X-Trace-Id': 'ok' },
      fetchImpl: downgradeFetch,
    });
    assert.equal(downgradeSeen[1].headers.Authorization, undefined);
    assert.equal(downgradeSeen[1].headers['X-Trace-Id'], 'ok');
  });
});

// ---------------------------------------------------------------------------
// 4. Analyzer, Search vs. Training Bots, Escaping & HEAD Fallback Tests
// ---------------------------------------------------------------------------
describe('core/analyzer.mjs — scoring accuracy, bot roles, escaping & HEAD fallback', () => {
  it('scores a healthy SSR site >= 95 (Grade A) and generates valid llms.txt', () => {
    const html = makeHealthyHtml('Healthy SaaS — Developer Platform', 'Healthy SaaS Platform');
    const llmsTxt = `# Healthy SaaS\n\n> Reliable developer platform.\n\n## Key Pages\n- [Home](https://healthy.example.com/)\n- [Docs](https://healthy.example.com/docs)\n`;

    const result = auditPage({
      url: 'https://healthy.example.com/',
      html,
      htmlStatus: 200,
      robotsTxt: 'User-agent: *\nAllow: /\n',
      robotsStatus: 200,
      llmsTxt,
      llmsStatus: 200,
      llmsContentType: 'text/plain',
      llmsFullStatus: 200,
      llmsFullContentType: 'text/plain',
    });

    assert.ok(result.score >= 95, `Expected >= 95, got ${result.score}`);
    assert.equal(result.grade, 'A');
    assert.equal(result.html.spaShell.detected, false);

    const validatedDraft = validateLlmsTxt(result.generatedLlmsTxt, 200, 'text/plain');
    assert.equal(validatedDraft.valid, true);
    assert.equal(validatedDraft.hasH1, true);
    assert.equal(validatedDraft.hasBlockquote, true);
    assert.ok(validatedDraft.linkCount >= 2);
  });

  it('gives full 25/25 AI Bot Access when training bots (GPTBot/Google-Extended/Applebot-Extended) are blocked but live search bots are allowed', () => {
    const html = makeHealthyHtml('Publisher Opt-Out Site', 'Publisher Opt-Out Site', '/', 'https://pub.example.com');
    const llmsTxt = `# Publisher\n\n> Quality journalism.\n\n## Key Pages\n- [Home](https://pub.example.com/)\n- [Docs](https://pub.example.com/docs)\n`;
    const result = auditPage({
      url: 'https://pub.example.com/',
      html,
      htmlStatus: 200,
      robotsTxt: [
        'User-agent: GPTBot',
        'Disallow: /',
        'User-agent: Google-Extended',
        'Disallow: /',
        'User-agent: Applebot-Extended',
        'Disallow: /',
        'User-agent: OAI-SearchBot',
        'Allow: /',
      ].join('\n'),
      robotsStatus: 200,
      llmsTxt,
      llmsStatus: 200,
      llmsContentType: 'text/plain',
      llmsFullStatus: 200,
      llmsFullContentType: 'text/plain',
    });

    assert.equal(result.pillars.aiBotAccess.score, 25);
    assert.equal(result.score, 100);
    assert.equal(result.fixes.filter((f) => f.severity === 'critical').length, 0);
    const optOutNote = result.fixes.find((f) => f.id === 'training-bots-opted-out');
    assert.ok(optOutNote);
    assert.equal(optOutNote.severity, 'info');
    assert.equal(optOutNote.impact, 0);
  });

  it('penalizes blocked live search bots (OAI-SearchBot, ClaudeBot, PerplexityBot) as critical without blaming GPTBot', () => {
    const html = makeHealthyHtml('Blocked Search Site', 'Blocked Search Site');
    const result = auditPage({
      url: 'https://blocked.example.com/',
      html,
      htmlStatus: 200,
      robotsTxt: [
        'User-agent: GPTBot',
        'Disallow: /',
        'User-agent: OAI-SearchBot',
        'Disallow: /',
        'User-agent: ClaudeBot',
        'Disallow: /',
        'User-agent: PerplexityBot',
        'Disallow: /',
      ].join('\n'),
      robotsStatus: 200,
      llmsStatus: 404,
      llmsFullStatus: 404,
    });

    assert.equal(result.pillars.aiBotAccess.score, 10); // 1 allowed search bot * 5 + 5 directive pts
    assert.equal(result.bots.find((b) => b.name === 'OAI-SearchBot').allowed, false);
    assert.equal(result.bots.find((b) => b.name === 'ClaudeBot').allowed, false);
    assert.equal(result.bots.find((b) => b.name === 'PerplexityBot').allowed, false);
    assert.equal(result.bots.find((b) => b.name === 'ChatGPT-User').allowed, true);

    const botFix = result.fixes.find((f) => f.id === 'blocked-ai-bots');
    assert.ok(botFix);
    assert.equal(botFix.severity, 'critical');
    assert.equal(botFix.impact, 15);
    assert.match(botFix.snippet, /User-agent: OAI-SearchBot/);
    assert.match(botFix.snippet, /User-agent: ClaudeBot/);
    assert.match(botFix.snippet, /User-agent: PerplexityBot/);
    assert.doesNotMatch(botFix.snippet, /User-agent: GPTBot/);

    const trainingNote = result.fixes.find((f) => f.id === 'training-bots-opted-out');
    assert.ok(trainingNote);
    assert.equal(trainingNote.severity, 'info');
  });

  it('catches JS-only React SPA shell trap and rejects HTML 404 fallback at /llms.txt', () => {
    const spaHtml = `<!DOCTYPE html>
<html>
<head>
  <title>React App</title>
</head>
<body>
  <noscript>You need to enable JavaScript to run this app.</noscript>
  <div id="root"></div>
  <script src="/static/js/runtime.js"></script>
  <script src="/static/js/bundle.js"></script>
</body>
</html>`;

    const result = auditPage({
      url: 'https://spa.example.com/',
      html: spaHtml,
      htmlStatus: 200,
      robotsStatus: 404,
      llmsTxt: spaHtml,
      llmsStatus: 200,
      llmsContentType: 'text/html; charset=utf-8',
      llmsFullStatus: 200,
      llmsFullContentType: 'text/html; charset=utf-8',
    });

    assert.equal(result.html.spaShell.detected, true);
    assert.ok(result.pillars.ssrReadability.score <= 4);
    assert.equal(result.llms.isHtmlFallback, true);
    assert.equal(result.llms.valid, false);
    assert.equal(result.llms.llmsFullAvailable, false);
    assert.equal(result.pillars.llmsTxt.score, 0);
    assert.ok(result.fixes.some((f) => f.id === 'spa-shell-trap' && f.severity === 'critical'));
    assert.ok(result.fixes.some((f) => f.id === 'llms-html-fallback' && f.severity === 'critical'));
  });

  it('flags malformed JSON-LD blocks cleanly without crashing', () => {
    const brokenHtml = `<!DOCTYPE html>
<html><head>
  <title>Broken Schema Page</title>
  <script type="application/ld+json">{ "@context": "https://schema.org", "@type": "Article", }</script>
</head><body><main><h1>Broken Schema</h1><p>Some content here.</p></main></body></html>`;

    const parsed = analyzeHtml(brokenHtml, 'https://broken.example.com/');
    assert.equal(parsed.jsonLd.invalidCount, 1);
    assert.equal(parsed.jsonLd.validCount, 0);

    const result = auditPage({
      url: 'https://broken.example.com/',
      html: brokenHtml,
      htmlStatus: 200,
    });

    assert.equal(result.pillars.structuredData.score, 0);
    assert.ok(result.fixes.some((f) => f.id === 'invalid-json-ld'));
  });

  it('escapes </script> in JSON-LD snippets and HTML special chars in <h1> / <meta> fix snippets', () => {
    const hostileHtml = `<!DOCTYPE html>
<html>
<head>
  <title>Acme &amp; Co &lt;/script&gt;&lt;img src=x onerror=alert(1)&gt; "Quotes"</title>
  <meta name="description" content="Desc with &quot;quotes&quot; &amp; &lt;/script&gt; breakout attempt.">
</head>
<body>
  <main><p>Server rendered text without H1, OpenGraph, or JSON-LD tags.</p></main>
</body>
</html>`;

    const result = auditPage({
      url: 'https://escape-test.example.com/',
      html: hostileHtml,
      htmlStatus: 200,
    });

    const jsonLdFix = result.fixes.find((f) => f.id === 'missing-json-ld');
    assert.ok(jsonLdFix);
    // Inside the <script> JSON payload, no literal </script> breakout may occur
    const innerJson = jsonLdFix.snippet
      .replace(/^<script type="application\/ld\+json">\n/, '')
      .replace(/\n<\/script>$/, '');
    assert.doesNotMatch(innerJson, /<\/script>/i);
    assert.match(innerJson, /\\u003c\/script>/);
    // Must still parse cleanly as valid JSON!
    assert.doesNotThrow(() => JSON.parse(innerJson));

    const h1Fix = result.fixes.find((f) => f.id === 'missing-h1');
    assert.ok(h1Fix);
    assert.doesNotMatch(h1Fix.snippet, /<img/);
    assert.match(h1Fix.snippet, /&lt;\/script&gt;&lt;img/);
    assert.match(h1Fix.snippet, /&quot;Quotes&quot;/);

    const ogFix = result.fixes.find((f) => f.id === 'missing-opengraph');
    assert.ok(ogFix);
    assert.doesNotMatch(ogFix.snippet, /onerror=alert\(1\)>/);
    assert.match(ogFix.snippet, /&quot;quotes&quot;/);
  });

  it('falls back from HEAD /llms-full.txt to capped GET when server returns 405 or omits Content-Type', async () => {
    const calls = [];
    const mockFetch405 = async (url, init) => {
      calls.push({ url, method: init?.method });
      if (url === 'https://fallback.example.com/llms-full.txt' && init?.method === 'HEAD') {
        return new Response(null, { status: 405 });
      }
      if (url === 'https://fallback.example.com/llms-full.txt' && init?.method === 'GET') {
        return new Response('# Full Context\n\n> Complete docs.\n', {
          status: 200,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }
      if (url === 'https://fallback.example.com/') {
        return new Response(makeHealthyHtml('Fallback Site', 'Fallback Site', '/', 'https://fallback.example.com'), {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        });
      }
      if (url === 'https://fallback.example.com/robots.txt') {
        return new Response('User-agent: *\nAllow: /\n', {
          status: 200,
          headers: { 'Content-Type': 'text/plain' },
        });
      }
      if (url === 'https://fallback.example.com/llms.txt') {
        return new Response(
          '# Fallback\n\n> Summary.\n\n## Key Pages\n- [Home](https://fallback.example.com/)\n- [Docs](https://fallback.example.com/docs)\n',
          { status: 200, headers: { 'Content-Type': 'text/plain' } }
        );
      }
      return new Response('Not Found', { status: 404 });
    };

    const res405 = await auditUrl('https://fallback.example.com/', { fetchImpl: mockFetch405 });
    assert.equal(res405.llms.llmsFullAvailable, true);
    assert.equal(res405.score, 100);
    assert.ok(calls.some((c) => c.url.endsWith('/llms-full.txt') && c.method === 'HEAD'));
    assert.ok(calls.some((c) => c.url.endsWith('/llms-full.txt') && c.method === 'GET'));

    // Also test HEAD returning 200 with omitted Content-Type where GET reveals HTML SPA fallback
    const mockFetchNoCt = async (url, init) => {
      if (init?.method === 'HEAD') {
        return new Response(null, { status: 200 }); // no Content-Type header!
      }
      return new Response('<!DOCTYPE html><html><body>SPA 404</body></html>', {
        status: 200,
      });
    };

    const probed = await probeLlmsFull('https://noct.example.com', { fetchImpl: mockFetchNoCt });
    assert.equal(probed.status, 200);
    const audited = auditPage({
      url: 'https://noct.example.com/',
      html: makeHealthyHtml('No CT', 'No CT'),
      llmsFullStatus: probed.status,
      llmsFullContentType: probed.contentType,
      llmsFullText: probed.text,
    });
    assert.equal(audited.llms.llmsFullAvailable, false);
  });
});

// ---------------------------------------------------------------------------
// 5. Dogfood Test & Security Headers (Auditing Our Own web/ Site!)
// ---------------------------------------------------------------------------
describe('Dogfooding GEO-Audit web/ landing page & security headers', () => {
  it('scores >= 95/100 on web/index.html + web/robots.txt + web/llms.txt (and 100/100 with llms-full.txt)', async () => {
    const [html, robotsTxt, llmsTxt, llmsFullTxt, headersFile] = await Promise.all([
      fs.readFile(path.join(ROOT_DIR, 'web/index.html'), 'utf8'),
      fs.readFile(path.join(ROOT_DIR, 'web/robots.txt'), 'utf8'),
      fs.readFile(path.join(ROOT_DIR, 'web/llms.txt'), 'utf8'),
      fs.readFile(path.join(ROOT_DIR, 'web/llms-full.txt'), 'utf8'),
      fs.readFile(path.join(ROOT_DIR, 'web/_headers'), 'utf8'),
    ]);

    const withoutFull = auditPage({
      url: 'https://geo-audit-c8g.pages.dev/',
      html,
      htmlStatus: 200,
      robotsTxt,
      robotsStatus: 200,
      robotsContentType: 'text/plain',
      llmsTxt,
      llmsStatus: 200,
      llmsContentType: 'text/plain',
      llmsFullStatus: 404,
    });
    assert.ok(
      withoutFull.score >= 95,
      `Dogfood score without llms-full.txt was ${withoutFull.score}/100 (expected >= 95). Fixes: ${JSON.stringify(withoutFull.fixes.map((f) => f.id))}`
    );

    const withFull = auditPage({
      url: 'https://geo-audit-c8g.pages.dev/',
      html,
      htmlStatus: 200,
      robotsTxt,
      robotsStatus: 200,
      robotsContentType: 'text/plain',
      llmsTxt,
      llmsStatus: 200,
      llmsContentType: 'text/plain',
      llmsFullStatus: llmsFullTxt.length > 0 ? 200 : 404,
      llmsFullContentType: 'text/plain',
    });
    assert.equal(withFull.score, 100, `Expected 100/100 with llms-full.txt, got ${withFull.score}`);

    // Verify web/_headers strict security headers
    assert.match(headersFile, /Content-Security-Policy:/);
    assert.match(headersFile, /X-Content-Type-Options:\s*nosniff/);
    assert.match(headersFile, /Referrer-Policy:\s*strict-origin-when-cross-origin/);
    assert.match(headersFile, /X-Frame-Options:\s*DENY/);

    // Verify Gumroad checkout link, GitHub links, and 14-day refund note in web/index.html
    assert.match(html, /href="https:\/\/amosphere817\.gumroad\.com\/l\/geo-audit-pro"/);
    assert.match(html, /github\.com\/guyamos99\/geo-audit/);
    assert.match(html, /14-day no-questions-asked refund/i);
  });
});

// ---------------------------------------------------------------------------
// 6. Cloudflare Pages Function (/api/audit) Tests
// ---------------------------------------------------------------------------
describe('functions/api/audit.js — Cloudflare Pages Function', () => {
  it('returns CORS headers on OPTIONS preflight', () => {
    const res = onRequestOptions();
    assert.equal(res.status, 204);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.match(res.headers.get('access-control-allow-methods'), /POST/);
    assert.equal(res.headers.get('x-powered-by'), 'GEO-Audit');
  });

  it('rejects missing, malformed, non-standard port, and SSRF URLs with HTTP 400', async () => {
    const missingRes = await onRequestGet({
      request: new Request('https://geo-audit-c8g.pages.dev/api/audit'),
    });
    assert.equal(missingRes.status, 400);

    for (const badUrl of [
      'http://127.0.0.1/',
      'http://169.254.169.254/latest/meta-data/',
      'http://[fd00:ec2::254]/latest/meta-data/',
      'file:///etc/passwd',
      'http://localhost:8080',
      'https://example.com:22/',
    ]) {
      const res = await onRequestGet({
        request: new Request(
          `https://geo-audit-c8g.pages.dev/api/audit?url=${encodeURIComponent(badUrl)}`
        ),
      });
      assert.equal(res.status, 400, `Expected 400 for ${badUrl}`);
      const json = await res.json();
      assert.equal(json.code, 'SSRF_BLOCKED');
    }
  });

  it('rejects oversized POST JSON bodies (> 4096 bytes) with HTTP 413', async () => {
    const oversizedBody = JSON.stringify({ url: `https://example.com/${'a'.repeat(5000)}` });
    const res = await onRequestPost({
      request: new Request('https://geo-audit-c8g.pages.dev/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: oversizedBody,
      }),
    });
    assert.equal(res.status, 413);
    const json = await res.json();
    assert.equal(json.code, 'PAYLOAD_TOO_LARGE');

    // Also test declared Content-Length > 4096
    const resDeclared = await onRequestPost({
      request: new Request('https://geo-audit-c8g.pages.dev/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': '99999' },
        body: '{}',
      }),
    });
    assert.equal(resDeclared.status, 413);
  });

  it('audits a mocked public URL via GET (edge-cacheable) and POST with Cache-Control & X-Powered-By', async () => {
    const healthyHtml = makeHealthyHtml('Edge SaaS — AI Ready', 'Edge SaaS Platform');
    const mockFetch = async (url, init) => {
      if (url === 'https://edge-saas.example.com/') {
        return new Response(healthyHtml, {
          status: 200,
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
        });
      }
      if (url === 'https://edge-saas.example.com/robots.txt') {
        return new Response('User-agent: *\nAllow: /\n', {
          status: 200,
          headers: { 'Content-Type': 'text/plain' },
        });
      }
      if (url === 'https://edge-saas.example.com/llms.txt') {
        return new Response(
          '# Edge SaaS\n\n> Fast AI-ready SaaS.\n\n## Key Pages\n- [Home](https://edge-saas.example.com/)\n- [Docs](https://edge-saas.example.com/docs)\n',
          { status: 200, headers: { 'Content-Type': 'text/plain' } }
        );
      }
      if (url === 'https://edge-saas.example.com/llms-full.txt' && init?.method === 'HEAD') {
        return new Response(null, { status: 200, headers: { 'Content-Type': 'text/plain' } });
      }
      return new Response('Not Found', { status: 404 });
    };

    const handler = createAuditHandler({ fetchImpl: mockFetch, allowPrivate: false });

    // Primary GET /api/audit?url=... (used by web/app.js for Cloudflare edge caching)
    const getRes = await handler({
      request: new Request(
        'https://geo-audit-c8g.pages.dev/api/audit?url=edge-saas.example.com',
        { method: 'GET' }
      ),
    });
    assert.equal(getRes.status, 200);
    assert.equal(getRes.headers.get('cache-control'), 'public, max-age=300');
    assert.equal(getRes.headers.get('x-powered-by'), 'GEO-Audit');
    const getBody = await getRes.json();
    assert.ok(getBody.score >= 95);
    assert.equal(getBody.grade, 'A');
    assert.equal(getBody.bots.length, 7);

    // POST /api/audit still supported for small JSON payloads
    const postRes = await handler({
      request: new Request('https://geo-audit-c8g.pages.dev/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'edge-saas.example.com' }),
      }),
    });
    assert.equal(postRes.status, 200);
    const postBody = await postRes.json();
    assert.ok(postBody.score >= 95);
  });
});

// ---------------------------------------------------------------------------
// 7. Free Open-Core CLI End-to-End Tests (Real Local HTTP Server)
// ---------------------------------------------------------------------------
describe('End-to-End Free CLI (cli/geo-audit.mjs) against real local HTTP server', () => {
  let server;
  let baseUrl;
  let tmpWorkDir;

  before(async () => {
    tmpWorkDir = await fs.mkdtemp(path.join(os.tmpdir(), 'geo-audit-cli-e2e-'));

    server = http.createServer((req, res) => {
      const reqPath = new URL(req.url, 'http://127.0.0.1').pathname;

      if (reqPath === '/robots.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('User-agent: *\nAllow: /\nUser-agent: GPTBot\nDisallow: /\n');
        return;
      }

      if (reqPath === '/llms.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(
          `# Local Test SaaS\n\n> Local single-page test server.\n\n## Key Pages\n- [Home](${baseUrl}/)\n- [Docs](${baseUrl}/docs)\n`
        );
        return;
      }

      if (reqPath === '/llms-full.txt') {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }

      if (reqPath === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(makeHealthyHtml('Local Test SaaS — Home', 'Local Test SaaS Overview', '/', baseUrl));
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    baseUrl = `http://127.0.0.1:${port}`;
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    if (tmpWorkDir) {
      await fs.rm(tmpWorkDir, { recursive: true, force: true });
    }
  });

  it('runs cli/geo-audit.mjs with --allow-private --json --generate-llms, formats human report, and enforces --min-score', async () => {
    const llmsOut = path.join(tmpWorkDir, 'cli-llms.txt');
    const cliPath = path.join(ROOT_DIR, 'cli/geo-audit.mjs');

    const { stdout: jsonStdout } = await execFileAsync('node', [
      cliPath,
      `${baseUrl}/`,
      '--allow-private',
      '--json',
      '--generate-llms',
      llmsOut,
      '--min-score',
      '80',
    ]);

    const report = JSON.parse(jsonStdout);
    assert.equal(report.score, 97); // 100 minus 3 pts for missing /llms-full.txt; GPTBot opt-out has 0 penalty
    assert.equal(report.grade, 'A');

    const writtenLlms = await fs.readFile(llmsOut, 'utf8');
    assert.equal(validateLlmsTxt(writtenLlms, 200, 'text/plain').valid, true);

    // Verify human-readable terminal report shows search vs training roles and OPT-OUT
    const { stdout: textStdout } = await execFileAsync('node', [
      cliPath,
      `${baseUrl}/`,
      '--allow-private',
    ]);
    assert.match(textStdout, /Overall Score: 97\/100 \(Grade A\)/);
    assert.match(textStdout, /OAI-SearchBot\s+\[search\]\s+ALLOWED/);
    assert.match(textStdout, /GPTBot\s+\[training\]\s+OPT-OUT/);

    // Confirm --min-score 99 triggers exit code 1 (score is 97)
    let failedExitCode = 0;
    try {
      await execFileAsync('node', [
        cliPath,
        `${baseUrl}/`,
        '--allow-private',
        '--min-score',
        '99',
      ]);
    } catch (err) {
      failedExitCode = err.code;
    }
    assert.equal(failedExitCode, 1);
  });
});

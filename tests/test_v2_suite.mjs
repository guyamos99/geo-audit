import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  checkRobotsAiAccess,
  runCloudflareWafProbe,
  checkSsrParity,
  evaluateFirst100Words,
  evaluateCitationReadiness,
  auditPage,
} from '../packages/core/src/index.ts';
import {
  createVerifyLicenseHandler,
  signProJwt,
  verifyProJwt,
} from '../functions/api/verify-license.js';
import { createBulkAuditHandler } from '../functions/api/audit-bulk.js';
import { handleMcpJsonRpc, MCP_TOOLS } from '../packages/mcp-server/src/index.mjs';
import { buildSarifReport, extractSitemapUrls } from '../cli/geo-audit.mjs';
import { INTERACTIVE_PAGES } from '../scripts/build_interactive_pages.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

describe('@geo-audit/core v2 — WAF Probe, Claude-SearchBot, SSR Parity & Citation Readiness', () => {
  it('detects Cloudflare Turnstile 403/503 challenges and cf-mitigated headers in <8ms CPU', () => {
    const challengeHtml = `<!DOCTYPE html>
<html>
<head><title>Just a moment...</title></head>
<body>
  <div class="cf-turnstile" data-sitekey="0x4AAAAAA"></div>
  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
</body>
</html>`;

    const waf = runCloudflareWafProbe({
      status: 403,
      headers: {
        server: 'cloudflare',
        'cf-ray': '8e9910a2cc11-TLV',
        'cf-mitigated': 'challenge',
      },
      html: challengeHtml,
    });

    assert.equal(waf.isCloudflare, true);
    assert.equal(waf.blockingStatus, true);
    assert.equal(waf.jsChallengeDetected, true);
    assert.equal(waf.aiCrawlersLikelyBlocked, true);
    assert.equal(waf.score, 0);
    assert.ok(waf.detectedChallenges.some((c) => c.id === 'cf-mitigated-header'));
    assert.ok(waf.detectedChallenges.some((c) => c.id === 'cloudflare-turnstile-challenge'));
    assert.ok(waf.remediation.length >= 1);
  });

  it('evaluates Claude-SearchBot alongside OAI-SearchBot and PerplexityBot in robots-ai-check.ts', () => {
    const robotsTxt = [
      'User-agent: OAI-SearchBot',
      'User-agent: Claude-SearchBot',
      'User-agent: PerplexityBot',
      'Allow: /',
      'User-agent: GPTBot',
      'Disallow: /',
    ].join('\n');

    const report = checkRobotsAiAccess(robotsTxt, '/docs/quickstart', 200, 'text/plain');
    assert.equal(report.totalBots, 8);
    assert.equal(report.searchTotal, 5);
    assert.equal(report.allowedSearchCount, 5);
    const claudeSearch = report.bots.find((b) => b.name === 'Claude-SearchBot');
    assert.ok(claudeSearch);
    assert.equal(claudeSearch.allowed, true);
    assert.equal(claudeSearch.role, 'search');
  });

  it('distinguishes CSR_ONLY_SHELL from HIGH_PARITY SSR in checkSsrParity', () => {
    const csrHtml = `<!DOCTYPE html><html><head><title>SPA</title></head><body><div id="root"></div><script src="/bundle.js">${'var a=1;'.repeat(500)}</script></body></html>`;
    const csrParity = checkSsrParity(csrHtml, 'https://csr.example.com/');
    assert.equal(csrParity.csrOnlyDetected, true);
    assert.equal(csrParity.parityGrade, 'CSR_ONLY_SHELL');
    assert.ok(csrParity.textToScriptRatio < 0.01);

    const ssrHtml = `<!DOCTYPE html><html><head><title>Acme API</title><meta name="description" content="Fast API."><link rel="canonical" href="https://ssr.example.com/"></head><body><main><article><h1>Acme API</h1><p>${'Acme API provides deterministic low-latency routing in under 2ms across 40 edge PoPs. '.repeat(25)}</p><h2>Specs</h2></article></main><script>console.log(1)</script></body></html>`;
    const ssrParity = checkSsrParity(ssrHtml, 'https://ssr.example.com/');
    assert.equal(ssrParity.csrOnlyDetected, false);
    assert.equal(ssrParity.parityGrade, 'HIGH_PARITY');
    assert.ok(ssrParity.textToScriptRatio > 0.5);
  });

  it('scores First-100-Words answer density and catches robots.txt vs /llms.txt contradictions', () => {
    const f100 = evaluateFirst100Words(
      'GEO-Audit v2 is a zero-dependency AI search visibility engine that audits websites in under 4ms across 5 technical pillars and RFC 9309 crawler rules. '.repeat(4),
      'GEO-Audit v2 — AI Search Auditor'
    );
    assert.equal(f100.score, 100);
    assert.equal(f100.hasDirectAnswerVerb, true);
    assert.equal(f100.hasFactualOrNumericSignal, true);
    assert.equal(f100.brandTokenPresent, true);

    const contradiction = evaluateCitationReadiness({
      url: 'https://contradict.example.com/',
      html: '<html><head><title>Contradict SaaS</title></head><body><main><h1>Contradict SaaS</h1><p>Contradict SaaS provides 99.9% uptime.</p></main></body></html>',
      robotsTxt: 'User-agent: OAI-SearchBot\nDisallow: /\n',
      robotsStatus: 200,
      robotsContentType: 'text/plain',
      llmsTxt: '# Contradict SaaS\n\n> Summary.\n\n## Key Pages\n- [Home](https://contradict.example.com/)\n',
      llmsStatus: 200,
      llmsContentType: 'text/plain',
    });

    assert.equal(contradiction.secondaryLlmsCheck.robotsLlmsContradiction, true);
    assert.match(contradiction.secondaryLlmsCheck.contradictionDetail, /blocks 1 live AI search bot/);
  });

  it('executes full v2 auditPage under 8ms CPU budget', () => {
    const html = `<!DOCTYPE html><html><head><title>Speed Test</title></head><body><main><h1>Speed Test</h1><p>${'Fast server rendered content with 99% accuracy. '.repeat(20)}</p></main></body></html>`;
    // Warmup JIT once
    auditPage({ url: 'https://speed.example.com/', html });
    const res = auditPage({ url: 'https://speed.example.com/', html, apifyAffiliateRef: 'guyamos99' });
    assert.ok(res.v2);
    assert.ok(res.v2.cpuMs < 8, `Expected cpuMs < 8ms, got ${res.v2.cpuMs}ms`);
    assert.equal(
      res.v2.apifyBulkCta.url,
      'https://apify.com/guyamos99/ai-search-geo-auditor?fpr=guyamos99'
    );
  });
});

describe('/api/verify-license & /api/audit-bulk — Universal Gumroad Pro Key + JWT + 429 Backoff', () => {
  it('verifies a Gumroad license key, retries on 429 with backoff, issues a 24h JWT, and rejects refunded keys', async () => {
    let gumroadCalls = 0;
    const mockGumroadFetch = async (url, init) => {
      assert.equal(url, 'https://api.gumroad.com/v2/licenses/verify');
      gumroadCalls += 1;
      const bodyStr = String(init?.body || '');

      if (bodyStr.includes('REFUNDED-KEY-1234')) {
        return new Response(
          JSON.stringify({
            success: true,
            uses: 1,
            purchase: { refunded: true, product_name: 'GEO-Audit Pro' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (bodyStr.includes('VALID-PRO-KEY-2026')) {
        // Simulate 429 on first call to test exponential backoff
        if (gumroadCalls === 1) {
          return new Response('Rate limited', { status: 429 });
        }
        return new Response(
          JSON.stringify({
            success: true,
            uses: 3,
            purchase: {
              id: 'sale_999',
              product_name: 'GEO-Audit Pro Toolkit',
              refunded: false,
              chargebacked: false,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(
        JSON.stringify({ success: false, message: 'That license does not exist.' }),
        { status: 404, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const handler = createVerifyLicenseHandler({
      fetchImpl: mockGumroadFetch,
      env: { GUMROAD_PRODUCT_ID: 'prod_geo_audit_pro', LICENSE_JWT_SECRET: 'test-secret-2026' },
    });

    // 1. Valid key succeeds after 429 retry and returns signed 24h JWT
    const validRes = await handler({
      request: new Request('https://geo-audit-c8g.pages.dev/api/verify-license', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ license_key: 'VALID-PRO-KEY-2026' }),
      }),
    });
    assert.equal(validRes.status, 200);
    const validData = await validRes.json();
    assert.equal(validData.valid, true);
    assert.equal(validData.tier, 'pro');
    assert.ok(validData.token);

    const decoded = await verifyProJwt(validData.token, 'test-secret-2026');
    assert.equal(decoded.valid, true);
    assert.equal(decoded.payload.tier, 'pro');

    // 2. Subsequent call hits 24h cache without calling Gumroad again
    const prevCalls = gumroadCalls;
    const cachedRes = await handler({
      request: new Request('https://geo-audit-c8g.pages.dev/api/verify-license', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ license_key: 'VALID-PRO-KEY-2026' }),
      }),
    });
    assert.equal(cachedRes.status, 200);
    const cachedData = await cachedRes.json();
    assert.equal(cachedData.cached, true);
    assert.equal(gumroadCalls, prevCalls);

    // 3. Refunded key is rejected with HTTP 403
    const refundedRes = await handler({
      request: new Request('https://geo-audit-c8g.pages.dev/api/verify-license', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ license_key: 'REFUNDED-KEY-1234' }),
      }),
    });
    assert.equal(refundedRes.status, 403);
  });

  it('runs /api/audit-bulk for Pro JWT holders and exports JSON, CSV, and Markdown', async () => {
    const jwt = await signProJwt(
      { sub: 'hash123', tier: 'pro', iat: 1700000000, exp: Math.floor(Date.now() / 1000) + 3600 },
      'bulk-test-secret'
    );

    const mockFetch = async (url) => {
      if (url.endsWith('/robots.txt')) {
        return new Response('User-agent: *\nAllow: /\n', {
          status: 200,
          headers: { 'Content-Type': 'text/plain' },
        });
      }
      return new Response(
        '<!DOCTYPE html><html><head><title>Bulk Page</title><meta name="description" content="Bulk page description for testing AI visibility."><link rel="canonical" href="https://bulk.example.com/"></head><body><main><h1>Bulk Page</h1><p>' +
          'Bulk Page provides fast server-rendered documentation with 99.9% uptime. '.repeat(12) +
          '</p><h2>Section</h2></main></body></html>',
        { status: 200, headers: { 'Content-Type': 'text/html' } }
      );
    };

    const bulkHandler = createBulkAuditHandler({
      fetchImpl: mockFetch,
      env: { LICENSE_JWT_SECRET: 'bulk-test-secret', APIFY_AFFILIATE_REF: 'guyamos99' },
    });

    // Unauthenticated request -> 401
    const unauthRes = await bulkHandler({
      request: new Request('https://geo-audit-c8g.pages.dev/api/audit-bulk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ urls: ['https://bulk.example.com/1'] }),
      }),
    });
    assert.equal(unauthRes.status, 401);

    // >20 URLs -> 400 with Apify Cloud link
    const tooManyUrls = Array.from({ length: 21 }, (_, i) => `https://bulk.example.com/${i}`);
    const tooManyRes = await bulkHandler({
      request: new Request('https://geo-audit-c8g.pages.dev/api/audit-bulk', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${jwt}`,
        },
        body: JSON.stringify({ urls: tooManyUrls }),
      }),
    });
    assert.equal(tooManyRes.status, 400);
    const tooManyJson = await tooManyRes.json();
    assert.equal(tooManyJson.code, 'MAX_BULK_URLS_EXCEEDED');
    assert.match(tooManyJson.apifyCloudUrl, /fpr=guyamos99/);

    // Valid bulk JSON request
    const okRes = await bulkHandler({
      request: new Request('https://geo-audit-c8g.pages.dev/api/audit-bulk', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${jwt}`,
        },
        body: JSON.stringify({
          urls: ['https://bulk.example.com/a', 'https://bulk.example.com/b'],
        }),
      }),
    });
    assert.equal(okRes.status, 200);
    const okData = await okRes.json();
    assert.equal(okData.summary.totalUrls, 2);
    assert.equal(okData.summary.succeededCount, 2);

    // CSV format export
    const csvRes = await bulkHandler({
      request: new Request('https://geo-audit-c8g.pages.dev/api/audit-bulk', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${jwt}`,
        },
        body: JSON.stringify({
          urls: ['https://bulk.example.com/a'],
          format: 'csv',
        }),
      }),
    });
    assert.equal(csvRes.status, 200);
    const csvText = await csvRes.text();
    assert.match(csvText, /^url,score,grade,httpStatus/);
    assert.match(csvText, /https:\/\/bulk\.example\.com\/a/);
  });
});

describe('MCP Server, Official MCP Registry server.json, SARIF & 15 Interactive Pages', () => {
  it('handles MCP JSON-RPC initialize, tools/list, and tools/call', async () => {
    const initRes = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05' },
    });
    assert.equal(initRes.result.serverInfo.name, 'io.github.guyamos99/geo-audit');

    const listRes = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
    });
    assert.equal(listRes.result.tools.length, MCP_TOOLS.length);

    const robotsCall = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'check_robots_txt_ai_bots',
        arguments: { robotsTxt: 'User-agent: *\nAllow: /\n', path: '/docs' },
      },
    });
    assert.equal(robotsCall.result.isError, false);
    const parsedToolOut = JSON.parse(robotsCall.result.content[0].text);
    assert.equal(parsedToolOut.allowedSearchCount, 5);
  });

  it('validates server.json, action/action.yml, SARIF 2.1.0 builder, and all 15 web pages', async () => {
    const serverJson = JSON.parse(await fs.readFile(path.join(ROOT_DIR, 'server.json'), 'utf8'));
    assert.equal(serverJson.name, 'io.github.guyamos99/geo-audit');
    assert.ok(serverJson.description.length <= 100);

    const actionYml = await fs.readFile(path.join(ROOT_DIR, 'action/action.yml'), 'utf8');
    assert.match(actionYml, /AI Search & Bot Accessibility Audit/);

    const sampleReport = auditPage({
      url: 'https://sarif.example.com/',
      html: '<html><head><title>Short</title></head><body><div id="root"></div><script src="a.js"></script></body></html>',
    });
    const sarif = buildSarifReport([sampleReport]);
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].results.length > 0);

    const sitemapXml = await fs.readFile(path.join(ROOT_DIR, 'web/sitemap.xml'), 'utf8');
    const urls = extractSitemapUrls(sitemapXml, 'https://geo-audit-c8g.pages.dev', 50);
    assert.equal(urls.length, 15, `Expected 15 URLs in web/sitemap.xml, found ${urls.length}`);
    assert.equal(INTERACTIVE_PAGES.length, 14);

    for (const page of INTERACTIVE_PAGES) {
      const htmlPath = path.join(ROOT_DIR, 'web', page.path);
      const stat = await fs.stat(htmlPath);
      assert.ok(stat.size > 4000, `Expected ${page.path} to be >4KB`);
    }
  });
});

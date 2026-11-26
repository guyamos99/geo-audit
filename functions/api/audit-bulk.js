/**
 * Cloudflare Pages Function: POST / OPTIONS /api/audit-bulk
 * Pro-only Bulk URL Audit endpoint (up to 20 URLs per run to strictly stay within
 * Cloudflare Free Worker's 50 subrequest limit: max 2 subrequests/URL = 40 subrequests).
 * Exports results as JSON, Markdown, or CSV.
 */

import { normalizeInputUrl, validateTargetUrl, safeFetch } from '../../core/ssrf.mjs';
import { auditPage } from '../../core/analyzer.mjs';
import { verifyLicenseKeyOrToken } from './verify-license.js';

const MAX_BULK_URLS = 20;
const MAX_BODY_BYTES = 16384;

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Pro-License-Key',
  'Access-Control-Max-Age': '86400',
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Powered-By': 'GEO-Audit-v2-Bulk',
      'Cache-Control': 'no-store',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

export function formatBulkAsCsv(items) {
  const headers = [
    'url',
    'score',
    'grade',
    'httpStatus',
    'wafBlocked',
    'ssrParityGrade',
    'wordCount',
    'textToScriptRatio',
    'allowedSearchBots',
    'jsonLdTypes',
    'topFix',
  ];
  const escapeCsv = (val) => {
    const str = String(val ?? '');
    if (/[",\r\n]/.test(str)) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  };
  const rows = [headers.join(',')];
  for (const item of items) {
    if (item.error) {
      rows.push(
        [
          escapeCsv(item.url),
          0,
          'ERR',
          0,
          'true',
          'ERROR',
          0,
          0,
          '0/4',
          '',
          escapeCsv(item.error),
        ].join(',')
      );
      continue;
    }
    rows.push(
      [
        escapeCsv(item.url),
        item.score,
        item.grade,
        item.httpStatus,
        Boolean(item.v2?.wafProbe?.aiCrawlersLikelyBlocked),
        item.v2?.ssrParity?.parityGrade || 'UNKNOWN',
        item.html?.wordCount || 0,
        item.v2?.ssrParity?.textToScriptRatio ?? 0,
        `${item.robots?.allowedSearchCount ?? 0}/${item.robots?.searchTotal ?? 4}`,
        escapeCsv((item.html?.jsonLd?.types || []).join(';')),
        escapeCsv(item.fixes?.[0]?.title || 'None'),
      ].join(',')
    );
  }
  return `${rows.join('\n')}\n`;
}

export function formatBulkAsMarkdown(summary, items) {
  const lines = [
    '# GEO-Audit v2 — Pro Bulk Audit Report',
    '',
    `- **Generated:** \`${summary.auditedAt}\``,
    `- **URLs Audited:** ${summary.totalUrls} | **Average Score:** **${summary.averageScore}/100**`,
    '',
    '| URL | Score | Grade | WAF / Bot Block | SSR Parity | Words | Search Bots | Top Remediation Fix |',
    '| :--- | :---: | :---: | :---: | :---: | ---: | :---: | :--- |',
  ];
  for (const item of items) {
    if (item.error) {
      lines.push(`| ${item.url} | 0 | ERR | Error | ERROR | 0 | 0/4 | ${item.error} |`);
      continue;
    }
    const wafStatus = item.v2?.wafProbe?.aiCrawlersLikelyBlocked ? 'BLOCKED' : 'Clear';
    const parity = item.v2?.ssrParity?.parityGrade || 'OK';
    const bots = `${item.robots?.allowedSearchCount ?? 0}/${item.robots?.searchTotal ?? 4}`;
    const topFix = item.fixes?.[0]?.title || 'All checks passed';
    lines.push(
      `| ${item.url} | **${item.score}** | ${item.grade} | ${wafStatus} | \`${parity}\` | ${item.html?.wordCount ?? 0} | ${bots} | ${topFix} |`
    );
  }
  return `${lines.join('\n')}\n`;
}

export function onRequestOptions() {
  return new Response(null, {
    status: 204,
    headers: {
      'X-Powered-By': 'GEO-Audit-v2-Bulk',
      ...CORS_HEADERS,
    },
  });
}

export function createBulkAuditHandler(runtimeOptions = {}) {
  const {
    allowPrivate = false,
    fetchImpl = globalThis.fetch,
    timeoutMs = 6000,
  } = runtimeOptions;

  return async function handleBulkAudit(context) {
    const request = context?.request || context;
    const env = context?.env || runtimeOptions.env || {};
    const method = (request.method || 'POST').toUpperCase();

    if (method === 'OPTIONS') {
      return onRequestOptions();
    }

    if (method !== 'POST') {
      return jsonResponse(
        { error: 'Method not allowed. Use POST /api/audit-bulk.', code: 'METHOD_NOT_ALLOWED' },
        405
      );
    }

    const rawText = await request.text().catch(() => '');
    if (rawText.length > MAX_BODY_BYTES) {
      return jsonResponse(
        { error: 'Request payload too large.', code: 'PAYLOAD_TOO_LARGE' },
        413
      );
    }

    let body;
    try {
      body = JSON.parse(rawText);
    } catch {
      return jsonResponse(
        { error: 'Request body must be valid JSON.', code: 'INVALID_JSON' },
        400
      );
    }

    const authHeader = request.headers?.get?.('authorization') || '';
    const bearerToken = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : '';
    const headerKey = request.headers?.get?.('x-pro-license-key') || '';

    const licenseCheck = await verifyLicenseKeyOrToken({
      licenseKey: body.license_key || body.licenseKey || headerKey || '',
      token: body.token || bearerToken || '',
      env,
      fetchImpl,
    });

    if (!licenseCheck.valid) {
      return jsonResponse(
        {
          error: licenseCheck.error || 'Valid Gumroad Pro license key or token required for Bulk Audit.',
          code: licenseCheck.code || 'PRO_LICENSE_REQUIRED',
          upgradeUrl: 'https://amosphere817.gumroad.com/l/geo-audit-pro',
        },
        401
      );
    }

    const rawUrls = Array.isArray(body.urls) ? body.urls : [];
    if (rawUrls.length === 0) {
      return jsonResponse(
        { error: 'Provide a non-empty "urls" array (1 to 20 URLs).', code: 'MISSING_URLS' },
        400
      );
    }

    if (rawUrls.length > MAX_BULK_URLS) {
      const ref = env.APIFY_AFFILIATE_REF ? `?fpr=${encodeURIComponent(env.APIFY_AFFILIATE_REF)}` : '';
      return jsonResponse(
        {
          error: `Cloudflare Worker Free Tier limits synchronous bulk runs to ${MAX_BULK_URLS} URLs per request (50-subrequest ceiling). For 100–10,000+ URLs, use the Apify Cloud Bulk Actor.`,
          code: 'MAX_BULK_URLS_EXCEEDED',
          maxUrlsPerRequest: MAX_BULK_URLS,
          apifyCloudUrl: `https://apify.com/guyamos99/ai-search-geo-auditor${ref}`,
        },
        400
      );
    }

    // Cache robots.txt per origin across the batch to minimize subrequests!
    const robotsCache = new Map();

    async function fetchOriginRobots(origin) {
      if (robotsCache.has(origin)) {
        return robotsCache.get(origin);
      }
      const p = safeFetch(`${origin}/robots.txt`, {
        allowPrivate,
        timeoutMs,
        maxBytes: 131072,
        fetchImpl,
        method: 'GET',
      }).catch(() => null);
      robotsCache.set(origin, p);
      return p;
    }

    const results = [];
    for (const rawItem of rawUrls) {
      const normalized = normalizeInputUrl(String(rawItem || ''));
      const check = validateTargetUrl(normalized, { allowPrivate });
      if (!check.valid) {
        results.push({
          url: String(rawItem || ''),
          error: check.error,
          code: check.code,
        });
        continue;
      }

      try {
        // Maximum 2 subrequests per URL (1 HTML + 1 cached per-origin robots.txt) => <= 40 subrequests for 20 URLs
        const [pageRes, robotsRes] = await Promise.all([
          safeFetch(check.href, {
            allowPrivate,
            timeoutMs,
            maxBytes: 1048576,
            fetchImpl,
            method: 'GET',
          }),
          fetchOriginRobots(check.url.origin),
        ]);

        const audited = auditPage({
          url: pageRes.url || check.href,
          html: pageRes.text,
          htmlStatus: pageRes.status,
          contentType: pageRes.contentType,
          responseHeaders: pageRes.headers,
          robotsTxt: robotsRes ? robotsRes.text : '',
          robotsStatus: robotsRes ? robotsRes.status : 404,
          robotsContentType: robotsRes ? robotsRes.contentType : '',
          xRobotsTag: pageRes.headers?.get?.('x-robots-tag') || '',
          apifyAffiliateRef: env.APIFY_AFFILIATE_REF || '',
        });
        delete audited._extracted;
        results.push(audited);
      } catch (err) {
        results.push({
          url: check.href,
          error: err?.message || 'Fetch failed',
          code: err?.code || 'FETCH_FAILED',
        });
      }
    }

    const scoredItems = results.filter((r) => typeof r.score === 'number');
    const avgScore =
      scoredItems.length > 0
        ? Math.round(scoredItems.reduce((acc, r) => acc + r.score, 0) / scoredItems.length)
        : 0;

    const summary = {
      auditedAt: new Date().toISOString(),
      totalUrls: results.length,
      succeededCount: scoredItems.length,
      failedCount: results.length - scoredItems.length,
      averageScore: avgScore,
    };

    const format = String(body.format || 'json').toLowerCase();
    if (format === 'csv') {
      return new Response(formatBulkAsCsv(results), {
        status: 200,
        headers: {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="geo-audit-bulk.csv"',
          ...CORS_HEADERS,
        },
      });
    }
    if (format === 'markdown' || format === 'md') {
      return new Response(formatBulkAsMarkdown(summary, results), {
        status: 200,
        headers: {
          'Content-Type': 'text/markdown; charset=utf-8',
          ...CORS_HEADERS,
        },
      });
    }

    return jsonResponse({
      summary,
      token: licenseCheck.token,
      results,
    });
  };
}

const productionBulkHandler = createBulkAuditHandler({ allowPrivate: false });

export async function onRequestPost(context) {
  return productionBulkHandler(context);
}

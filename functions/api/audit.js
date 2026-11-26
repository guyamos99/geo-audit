/**
 * Cloudflare Pages Function: GET / POST / OPTIONS /api/audit
 * Zero external dependencies; shares core/ pure Web-Standard ESM directly.
 */

import { normalizeInputUrl, SsrfError, FetchError } from '../../core/ssrf.mjs';
import { auditUrl } from '../../core/analyzer.mjs';

const MAX_POST_BYTES = 4096;

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Powered-By': 'GEO-Audit',
      'Cache-Control': status === 200 ? 'public, max-age=300' : 'no-store',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

async function readJsonBodyCapped(request, maxBytes = MAX_POST_BYTES) {
  const declaredLen = request.headers?.get?.('content-length');
  if (declaredLen !== null && declaredLen !== undefined) {
    const parsedLen = Number(declaredLen);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { tooLarge: true };
    }
  }

  let bytes;
  if (request.body && typeof request.body.getReader === 'function') {
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { tooLarge: true };
        }
        chunks.push(value);
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
    }
    bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    const buf = await request.arrayBuffer();
    if (buf.byteLength > maxBytes) {
      return { tooLarge: true };
    }
    bytes = new Uint8Array(buf);
  }

  const rawText = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  try {
    return { tooLarge: false, payload: JSON.parse(rawText) };
  } catch {
    return { tooLarge: false, invalidJson: true };
  }
}

export function onRequestOptions() {
  return new Response(null, {
    status: 204,
    headers: {
      'X-Powered-By': 'GEO-Audit',
      ...CORS_HEADERS,
    },
  });
}

const STATS_CACHE_URL = 'https://geo-audit-c8g.pages.dev/__internal_telemetry_stats_v1';
const isolateStats = {
  auditsRun: 0,
  targets: new Set(),
  lastAuditedAt: null,
};

async function readTelemetryStats() {
  let cachedAudits = 0;
  let cachedTargets = [];
  let cachedLastAt = null;
  try {
    if (typeof caches !== 'undefined' && caches.default) {
      const hit = await caches.default.match(STATS_CACHE_URL);
      if (hit) {
        const data = await hit.json();
        cachedAudits = Number(data?.auditsRun || 0);
        cachedTargets = Array.isArray(data?.targets) ? data.targets : [];
        cachedLastAt = data?.lastAuditedAt || null;
      }
    }
  } catch {
    // ignore cache read errors
  }
  for (const t of cachedTargets) {
    isolateStats.targets.add(t);
  }
  if (cachedAudits > isolateStats.auditsRun) {
    isolateStats.auditsRun = cachedAudits;
  }
  if (cachedLastAt && (!isolateStats.lastAuditedAt || cachedLastAt > isolateStats.lastAuditedAt)) {
    isolateStats.lastAuditedAt = cachedLastAt;
  }
  return {
    auditsRun: isolateStats.auditsRun,
    uniqueTargets: isolateStats.targets.size,
    lastAuditedAt: isolateStats.lastAuditedAt,
  };
}

async function recordAuditTelemetry(normalizedUrl) {
  await readTelemetryStats();
  isolateStats.auditsRun += 1;
  try {
    const host = new URL(normalizedUrl).hostname.toLowerCase();
    if (host && isolateStats.targets.size < 1000) {
      isolateStats.targets.add(host);
    }
  } catch {
    // ignore
  }
  isolateStats.lastAuditedAt = new Date().toISOString();
  try {
    if (typeof caches !== 'undefined' && caches.default) {
      const payload = JSON.stringify({
        auditsRun: isolateStats.auditsRun,
        targets: Array.from(isolateStats.targets),
        lastAuditedAt: isolateStats.lastAuditedAt,
      });
      await caches.default.put(
        STATS_CACHE_URL,
        new Response(payload, {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Cache-Control': 'public, max-age=31536000',
          },
        })
      );
    }
  } catch {
    // ignore cache write errors
  }
}

/**
 * Factory creating a Cloudflare Pages Function handler.
 * Production exports strictly enforce allowPrivate: false.
 */
export function createAuditHandler(runtimeOptions = {}) {
  const { allowPrivate = false, fetchImpl = globalThis.fetch, timeoutMs = 8000 } = runtimeOptions;

  return async function handleAudit(context) {
    const request = context?.request || context;
    const method = (request.method || 'GET').toUpperCase();

    if (method === 'OPTIONS') {
      return onRequestOptions();
    }

    let rawUrl = '';

    if (method === 'GET') {
      try {
        const reqUrl = new URL(request.url);
        if (reqUrl.searchParams.get('stats') === '1') {
          const stats = await readTelemetryStats();
          return jsonResponse(stats, 200, { 'Cache-Control': 'no-store' });
        }
        rawUrl = reqUrl.searchParams.get('url') || '';
      } catch {
        return jsonResponse(
          { error: 'Invalid request URL.', code: 'INVALID_REQUEST' },
          400
        );
      }
    } else if (method === 'POST') {
      const parsedBody = await readJsonBodyCapped(request, MAX_POST_BYTES);
      if (parsedBody.tooLarge) {
        return jsonResponse(
          { error: `Request body too large (maximum ${MAX_POST_BYTES} bytes).`, code: 'PAYLOAD_TOO_LARGE' },
          413
        );
      }
      if (parsedBody.invalidJson || !parsedBody.payload || typeof parsedBody.payload !== 'object') {
        return jsonResponse(
          { error: 'Request body must be valid JSON with a "url" string field.', code: 'INVALID_JSON' },
          400
        );
      }
      rawUrl = typeof parsedBody.payload.url === 'string' ? parsedBody.payload.url : '';
    } else {
      return jsonResponse(
        { error: `Method ${method} not allowed. Use GET or POST.`, code: 'METHOD_NOT_ALLOWED' },
        405
      );
    }

    const normalized = normalizeInputUrl(rawUrl);
    if (!normalized) {
      return jsonResponse(
        { error: 'Missing required "url" parameter.', code: 'MISSING_URL' },
        400
      );
    }

    try {
      const result = await auditUrl(normalized, {
        allowPrivate,
        fetchImpl,
        timeoutMs,
        apifyAffiliateRef: context?.env?.APIFY_AFFILIATE_REF || '',
      });
      if (!allowPrivate) {
        const telemetryPromise = recordAuditTelemetry(normalized).catch(() => {});
        if (typeof context?.waitUntil === 'function') {
          context.waitUntil(telemetryPromise);
        } else {
          await telemetryPromise;
        }
      }
      return jsonResponse(result, 200);
    } catch (err) {
      if (err instanceof SsrfError) {
        return jsonResponse(
          { error: err.message, code: err.code },
          err.statusCode || 400
        );
      }
      if (err instanceof FetchError) {
        return jsonResponse(
          { error: err.message, code: err.code },
          err.statusCode || 502
        );
      }
      return jsonResponse(
        { error: 'Unexpected error while auditing target URL.', code: 'INTERNAL_ERROR' },
        502
      );
    }
  };
}

const productionHandler = createAuditHandler({ allowPrivate: false });

export async function onRequestGet(context) {
  return productionHandler(context);
}

export async function onRequestPost(context) {
  return productionHandler(context);
}

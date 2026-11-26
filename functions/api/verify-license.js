/**
 * Cloudflare Pages Function: POST / OPTIONS /api/verify-license
 * Verifies a Universal Gumroad Pro License Key against https://api.gumroad.com/v2/licenses/verify,
 * caches verified keys for 24 hours via Cloudflare Cache API (zero KV writes),
 * handles HTTP 429 with exponential backoff, and issues an HMAC-SHA256 signed 24h JWT.
 * Also supports verifying Gumroad Ping webhook events against the Gumroad API.
 */

const GUMROAD_VERIFY_URL = 'https://api.gumroad.com/v2/licenses/verify';
const DEFAULT_PRODUCT_PERMALINK = 'geo-audit-pro';
const CACHE_TTL_SECONDS = 86400; // 24 hours
const MAX_BODY_BYTES = 8192;

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Pro-License-Key',
  'Access-Control-Max-Age': '86400',
};

const isolateLicenseCache = new Map();

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Powered-By': 'GEO-Audit-v2',
      'Cache-Control': 'no-store',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function base64UrlEncodeBytes(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlEncodeString(str) {
  return base64UrlEncodeBytes(new TextEncoder().encode(str));
}

function base64UrlDecodeToBytes(b64url) {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function importHmacKey(secret) {
  const keyBytes = new TextEncoder().encode(secret || 'geo-audit-v2-default-jwt-secret-key-2026');
  return crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

export async function signProJwt(payload, secret) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const encodedHeader = base64UrlEncodeString(JSON.stringify(header));
  const encodedPayload = base64UrlEncodeString(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const key = await importHmacKey(secret);
  const sigBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signingInput));
  const encodedSig = base64UrlEncodeBytes(new Uint8Array(sigBuf));
  return `${signingInput}.${encodedSig}`;
}

export async function verifyProJwt(token, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
  const parts = token.trim().split('.');
  if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_JWT' };

  const [encodedHeader, encodedPayload, encodedSig] = parts;
  try {
    const key = await importHmacKey(secret);
    const sigBytes = base64UrlDecodeToBytes(encodedSig);
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const ok = await crypto.subtle.verify(
      'HMAC',
      key,
      sigBytes,
      new TextEncoder().encode(signingInput)
    );
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };

    const payloadJson = new TextDecoder().decode(base64UrlDecodeToBytes(encodedPayload));
    const payload = JSON.parse(payloadJson);
    if (typeof payload.exp === 'number' && payload.exp < nowSec) {
      return { valid: false, reason: 'TOKEN_EXPIRED' };
    }
    return { valid: true, payload };
  } catch {
    return { valid: false, reason: 'JWT_VERIFY_ERROR' };
  }
}

async function hashLicenseKey(licenseKey) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(String(licenseKey).trim())
  );
  return base64UrlEncodeBytes(new Uint8Array(digest));
}

async function readCachedVerification(cacheKeyUrl) {
  const memHit = isolateLicenseCache.get(cacheKeyUrl);
  if (memHit && memHit.expiresAtMs > Date.now()) {
    return memHit.data;
  }
  try {
    if (typeof caches !== 'undefined' && caches.default) {
      const hit = await caches.default.match(cacheKeyUrl);
      if (hit) {
        const data = await hit.json();
        isolateLicenseCache.set(cacheKeyUrl, {
          data,
          expiresAtMs: Date.now() + CACHE_TTL_SECONDS * 1000,
        });
        return data;
      }
    }
  } catch {
    // ignore cache errors
  }
  return null;
}

async function writeCachedVerification(cacheKeyUrl, data) {
  isolateLicenseCache.set(cacheKeyUrl, {
    data,
    expiresAtMs: Date.now() + CACHE_TTL_SECONDS * 1000,
  });
  try {
    if (typeof caches !== 'undefined' && caches.default) {
      await caches.default.put(
        cacheKeyUrl,
        new Response(JSON.stringify(data), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Cache-Control': `public, max-age=${CACHE_TTL_SECONDS}`,
          },
        })
      );
    }
  } catch {
    // ignore cache write errors
  }
}

async function callGumroadWithBackoff(formParams, fetchImpl, maxRetries = 2, baseDelayMs = 150) {
  let lastStatus = 502;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const res = await fetchImpl(GUMROAD_VERIFY_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'GEO-Audit-v2-LicenseVerifier',
      },
      body: formParams.toString(),
    });
    lastStatus = res.status;

    if (res.status === 429 && attempt < maxRetries) {
      const delayMs = baseDelayMs * Math.pow(2, attempt);
      await new Promise((r) => setTimeout(r, delayMs));
      continue;
    }

    const data = await res.json().catch(() => null);
    return { status: res.status, data };
  }
  return { status: lastStatus, data: null };
}

/**
 * Verifies a license key or JWT using Gumroad API + 24h Cache API.
 */
export async function verifyLicenseKeyOrToken({
  licenseKey = '',
  token = '',
  env = {},
  fetchImpl = globalThis.fetch,
}) {
  const jwtSecret = env.LICENSE_JWT_SECRET || env.GUMROAD_PRODUCT_ID || 'geo-audit-v2-jwt-secret-2026';

  if (token) {
    const verified = await verifyProJwt(token, jwtSecret);
    if (verified.valid) {
      return {
        valid: true,
        cached: true,
        tier: 'pro',
        token,
        expiresAt: new Date(verified.payload.exp * 1000).toISOString(),
        licenseHash: verified.payload.sub,
      };
    }
    if (!licenseKey) {
      return {
        valid: false,
        code: verified.reason || 'INVALID_TOKEN',
        error: 'Pro session token is invalid or expired. Please re-verify your Gumroad license key.',
      };
    }
  }

  const trimmedKey = String(licenseKey || '').trim();
  if (!trimmedKey || trimmedKey.length < 8) {
    return {
      valid: false,
      code: 'MISSING_LICENSE_KEY',
      error: 'Please provide a valid Gumroad Pro license key.',
    };
  }

  const keyHash = await hashLicenseKey(trimmedKey);
  const cacheKeyUrl = `https://geo-audit-c8g.pages.dev/__internal_license_cache_v2/${keyHash}`;

  const cached = await readCachedVerification(cacheKeyUrl);
  if (cached && cached.valid) {
    const nowSec = Math.floor(Date.now() / 1000);
    const expSec = nowSec + CACHE_TTL_SECONDS;
    const freshJwt = await signProJwt(
      { sub: keyHash, tier: 'pro', iat: nowSec, exp: expSec },
      jwtSecret
    );
    return {
      ...cached,
      cached: true,
      token: freshJwt,
      expiresAt: new Date(expSec * 1000).toISOString(),
    };
  }

  const form = new URLSearchParams();
  if (env.GUMROAD_PRODUCT_ID) {
    form.set('product_id', String(env.GUMROAD_PRODUCT_ID).trim());
  } else {
    form.set('product_permalink', env.GUMROAD_PRODUCT_PERMALINK || DEFAULT_PRODUCT_PERMALINK);
  }
  form.set('license_key', trimmedKey);
  form.set('increment_uses_count', 'false');

  let gumroadRes;
  try {
    gumroadRes = await callGumroadWithBackoff(form, fetchImpl);
  } catch (err) {
    return {
      valid: false,
      code: 'UPSTREAM_ERROR',
      status: 502,
      error: `Failed to reach Gumroad license verification service: ${err?.message || 'network error'}`,
    };
  }

  if (gumroadRes.status === 429) {
    return {
      valid: false,
      code: 'RATE_LIMITED',
      status: 429,
      error: 'Gumroad API rate limit reached. Please retry in a few seconds.',
    };
  }

  const payload = gumroadRes.data;
  if (!payload || payload.success !== true) {
    return {
      valid: false,
      code: 'INVALID_LICENSE',
      status: 401,
      error: payload?.message || 'Invalid Gumroad license key for GEO-Audit Pro.',
    };
  }

  const purchase = payload.purchase || {};
  if (purchase.refunded === true || purchase.chargebacked === true) {
    return {
      valid: false,
      code: 'LICENSE_REFUNDED',
      status: 403,
      error: 'This license key has been refunded or chargebacked and is no longer active.',
    };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + CACHE_TTL_SECONDS;
  const jwt = await signProJwt(
    { sub: keyHash, tier: 'pro', iat: nowSec, exp: expSec },
    jwtSecret
  );

  const verificationRecord = {
    valid: true,
    cached: false,
    tier: 'pro',
    uses: Number(payload.uses || 0),
    productName: purchase.product_name || 'GEO-Audit Pro Toolkit',
    saleId: purchase.id || purchase.sale_id || null,
    licenseHash: keyHash,
  };

  await writeCachedVerification(cacheKeyUrl, verificationRecord);

  return {
    ...verificationRecord,
    token: jwt,
    expiresAt: new Date(expSec * 1000).toISOString(),
  };
}

export function onRequestOptions() {
  return new Response(null, {
    status: 204,
    headers: {
      'X-Powered-By': 'GEO-Audit-v2',
      ...CORS_HEADERS,
    },
  });
}

export function createVerifyLicenseHandler(runtimeOptions = {}) {
  const { fetchImpl = globalThis.fetch } = runtimeOptions;

  return async function handleVerifyLicense(context) {
    const request = context?.request || context;
    const env = context?.env || runtimeOptions.env || {};
    const method = (request.method || 'POST').toUpperCase();

    if (method === 'OPTIONS') {
      return onRequestOptions();
    }

    if (method !== 'POST') {
      return jsonResponse(
        { error: 'Method not allowed. Use POST /api/verify-license.', code: 'METHOD_NOT_ALLOWED' },
        405
      );
    }

    const contentType = (request.headers?.get?.('content-type') || '').toLowerCase();
    const rawText = await request.text().catch(() => '');
    if (rawText.length > MAX_BODY_BYTES) {
      return jsonResponse(
        { error: 'Request payload too large.', code: 'PAYLOAD_TOO_LARGE' },
        413
      );
    }

    let body = {};
    if (contentType.includes('application/x-www-form-urlencoded')) {
      const params = new URLSearchParams(rawText);
      for (const [k, v] of params.entries()) {
        body[k] = v;
      }
    } else if (rawText.trim()) {
      try {
        body = JSON.parse(rawText);
      } catch {
        return jsonResponse(
          { error: 'Request body must be valid JSON or form-urlencoded.', code: 'INVALID_BODY' },
          400
        );
      }
    }

    // Handle Gumroad Ping webhook verification (when sale_id is posted by Gumroad Ping)
    if (body.sale_id && body.license_key) {
      const pingResult = await verifyLicenseKeyOrToken({
        licenseKey: body.license_key,
        env,
        fetchImpl,
      });
      return jsonResponse(
        {
          webhookVerified: pingResult.valid,
          saleId: body.sale_id,
          ...pingResult,
        },
        pingResult.valid ? 200 : 401
      );
    }

    const authHeader = request.headers?.get?.('authorization') || '';
    const bearerToken = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : '';
    const headerKey = request.headers?.get?.('x-pro-license-key') || '';

    const licenseKey = body.license_key || body.licenseKey || headerKey || '';
    const token = body.token || bearerToken || '';

    const result = await verifyLicenseKeyOrToken({
      licenseKey,
      token,
      env,
      fetchImpl,
    });

    if (!result.valid) {
      return jsonResponse(
        {
          valid: false,
          code: result.code || 'INVALID_LICENSE',
          error: result.error || 'License verification failed.',
        },
        result.status || 401
      );
    }

    return jsonResponse(result, 200);
  };
}

const productionHandler = createVerifyLicenseHandler();

export async function onRequestPost(context) {
  return productionHandler(context);
}

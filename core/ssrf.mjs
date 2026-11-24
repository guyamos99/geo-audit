/**
 * Pure Web-Standard SSRF protection and hardened fetch utility.
 * Zero Node-only imports so Cloudflare Pages Functions and Node.js share the exact same engine.
 */

export const DEFAULT_TIMEOUT_MS = 8000;
export const DEFAULT_MAX_BYTES = 1_572_864; // 1.5 MB
export const DEFAULT_MAX_REDIRECTS = 3;
export const DEFAULT_USER_AGENT = 'GEO-Audit/1.0 (+https://geo-audit-c8g.pages.dev)';

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

const ALWAYS_BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
]);

const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
];

export class SsrfError extends Error {
  constructor(message, code = 'SSRF_BLOCKED', statusCode = 400) {
    super(message);
    this.name = 'SsrfError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class FetchError extends Error {
  constructor(message, code = 'FETCH_FAILED', statusCode = 502) {
    super(message);
    this.name = 'FetchError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

/**
 * Normalizes user-entered URLs by adding https:// only when no explicit scheme is present.
 * Preserves explicit schemes (e.g. file://, ftp://, javascript:) so validateTargetUrl rejects them.
 */
export function normalizeInputUrl(rawInput) {
  if (typeof rawInput !== 'string') return '';
  const trimmed = rawInput.trim();
  if (!trimmed) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return trimmed;
  }
  if (trimmed.startsWith('//')) {
    return `https:${trimmed}`;
  }
  return `https://${trimmed}`;
}

function extractRawAuthorityHost(rawUrl) {
  const match = /^https?:\/\/([^/?#]+)/i.exec(rawUrl);
  if (!match) return null;
  const authority = match[1];
  if (authority.includes('@')) {
    return { hasCredentials: true, host: '' };
  }
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx === -1) return { invalid: true, host: '' };
    return { hasCredentials: false, host: authority.slice(0, closeIdx + 1) };
  }
  const colonIdx = authority.lastIndexOf(':');
  const host = colonIdx === -1 ? authority : authority.slice(0, colonIdx);
  return { hasCredentials: false, host };
}

function isObfuscatedIpv4Host(rawHost) {
  if (!rawHost || rawHost.startsWith('[')) return false;
  const cleaned = rawHost.toLowerCase().replace(/\.+$/, '');
  if (!cleaned) return false;

  const parts = cleaned.split('.');
  if (parts.length === 0 || parts.length > 4) return false;

  // Check if all labels look like integer/hex/octal IPv4 parts
  const allNumericLike = parts.every(
    (p) => /^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(p)
  );
  if (!allNumericLike) return false;

  // Standard 4-part decimal without leading zeros is non-obfuscated IPv4
  if (
    parts.length === 4 &&
    parts.every((p) => /^(?:0|[1-9]\d{0,2})$/.test(p))
  ) {
    return false;
  }

  // Otherwise it is hex (0x7f000001), octal (0177.0.0.1), single-integer (2130706433), or shorthand (127.1)
  return true;
}

function parseDottedIpv4(host) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return null;
  const octets = [
    Number(match[1]),
    Number(match[2]),
    Number(match[3]),
    Number(match[4]),
  ];
  if (octets.some((n) => n < 0 || n > 255)) return null;
  return octets;
}

function isLinkLocalMetadataIpv4(octets) {
  return octets[0] === 169 && octets[1] === 254;
}

function classifyBlockedIpv4(octets) {
  const [a, b, c] = octets;
  if (a === 0) return 'unspecified network (0.0.0.0/8)';
  if (a === 10) return 'private RFC 1918 network (10.0.0.0/8)';
  if (a === 100 && b >= 64 && b <= 127) return 'CGNAT shared address space (100.64.0.0/10)';
  if (a === 127) return 'loopback address (127.0.0.0/8)';
  if (a === 169 && b === 254) return 'link-local / cloud metadata range (169.254.0.0/16)';
  if (a === 172 && b >= 16 && b <= 31) return 'private RFC 1918 network (172.16.0.0/12)';
  if (a === 192 && b === 0 && c === 0) return 'IETF protocol assignment range (192.0.0.0/24)';
  if (a === 192 && b === 0 && c === 2) return 'TEST-NET-1 range (192.0.2.0/24)';
  if (a === 192 && b === 168) return 'private RFC 1918 network (192.168.0.0/16)';
  if (a === 198 && (b === 18 || b === 19)) return 'benchmarking range (198.18.0.0/15)';
  if (a === 198 && b === 51 && c === 100) return 'TEST-NET-2 range (198.51.100.0/24)';
  if (a === 203 && b === 0 && c === 113) return 'TEST-NET-3 range (203.0.113.0/24)';
  if (a >= 224 && a <= 239) return 'multicast range (224.0.0.0/4)';
  if (a >= 240) return 'reserved IPv4 range (240.0.0.0/4)';
  return null;
}

function parseIpv6Groups(rawIpv6) {
  let addr = rawIpv6.toLowerCase();
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  if (!addr || addr.includes('%')) return null;

  // Handle embedded IPv4 suffix (e.g. ::ffff:127.0.0.1)
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const ipv4Part = addr.slice(lastColon + 1);
    const octets = parseDottedIpv4(ipv4Part);
    if (!octets) return null;
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon)}:${high}:${low}`;
  }

  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegment = (segment) => {
    if (!segment) return [];
    const parts = segment.split(':');
    const values = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      values.push(parseInt(part, 16));
    }
    return values;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegment(doubleColonParts[0]);
    if (!groups || groups.length !== 8) return null;
    return groups;
  }

  const left = parseSegment(doubleColonParts[0]);
  const right = parseSegment(doubleColonParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function extractEmbeddedIpv4(highGroup, lowGroup) {
  return [
    (highGroup >> 8) & 0xff,
    highGroup & 0xff,
    (lowGroup >> 8) & 0xff,
    lowGroup & 0xff,
  ];
}

function classifyIpv6(groups) {
  const allZero = groups.every((g) => g === 0);
  if (allZero) return { blocked: true, isMetadata: false, reason: 'IPv6 unspecified address (::)' };

  const isLoopback =
    groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  if (isLoopback) return { blocked: true, isMetadata: false, reason: 'IPv6 loopback address (::1)' };

  // ::ffff:0:0/96 IPv4-mapped IPv6
  const isIpv4Mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;
  if (isIpv4Mapped) {
    const octets = extractEmbeddedIpv4(groups[6], groups[7]);
    return {
      blocked: true,
      isMetadata: isLinkLocalMetadataIpv4(octets),
      reason: 'IPv4-mapped IPv6 address (::ffff:0:0/96)',
    };
  }

  // ::ffff:0:0:0/96 SIIT IPv4-translated IPv6 (RFC 2765)
  const isSiitTranslated =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0xffff &&
    groups[5] === 0;
  if (isSiitTranslated) {
    const octets = extractEmbeddedIpv4(groups[6], groups[7]);
    return {
      blocked: true,
      isMetadata: isLinkLocalMetadataIpv4(octets),
      reason: 'SIIT IPv4-translated IPv6 address (::ffff:0:0:0/96)',
    };
  }

  // ::/96 deprecated IPv4-compatible IPv6
  if (groups.slice(0, 6).every((g) => g === 0)) {
    const octets = extractEmbeddedIpv4(groups[6], groups[7]);
    return {
      blocked: true,
      isMetadata: isLinkLocalMetadataIpv4(octets),
      reason: 'IPv4-compatible IPv6 address (::/96)',
    };
  }

  // 64:ff9b::/96 NAT64 well-known prefix
  if (
    groups[0] === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    const octets = extractEmbeddedIpv4(groups[6], groups[7]);
    return {
      blocked: true,
      isMetadata: isLinkLocalMetadataIpv4(octets),
      reason: 'NAT64 IPv6 prefix (64:ff9b::/96)',
    };
  }

  // 64:ff9b:1::/48 local-use NAT64 prefix (RFC 8215)
  if (
    groups[0] === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0x0001
  ) {
    const octets = extractEmbeddedIpv4(groups[6], groups[7]);
    return {
      blocked: true,
      isMetadata: isLinkLocalMetadataIpv4(octets),
      reason: 'local-use NAT64 IPv6 prefix (64:ff9b:1::/48)',
    };
  }

  // fd00:ec2::254 AWS EC2 IPv6 IMDS (always blocked as cloud metadata)
  if (
    groups[0] === 0xfd00 &&
    groups[1] === 0x0ec2 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 0x0254
  ) {
    return {
      blocked: true,
      isMetadata: true,
      reason: 'AWS IPv6 cloud metadata address (fd00:ec2::254)',
    };
  }

  // fc00::/7 Unique Local Address (ULA)
  if ((groups[0] & 0xfe00) === 0xfc00) {
    return { blocked: true, isMetadata: false, reason: 'IPv6 unique local address (fc00::/7)' };
  }

  // fe80::/10 Link-local
  if ((groups[0] & 0xffc0) === 0xfe80) {
    return { blocked: true, isMetadata: true, reason: 'IPv6 link-local address (fe80::/10)' };
  }

  // fec0::/10 Deprecated site-local
  if ((groups[0] & 0xffc0) === 0xfec0) {
    return { blocked: true, isMetadata: false, reason: 'IPv6 site-local address (fec0::/10)' };
  }

  // ff00::/8 Multicast
  if ((groups[0] & 0xff00) === 0xff00) {
    return { blocked: true, isMetadata: false, reason: 'IPv6 multicast address (ff00::/8)' };
  }

  // 100::/64 Discard prefix
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) {
    return { blocked: true, isMetadata: false, reason: 'IPv6 discard prefix (100::/64)' };
  }

  // 2001::/32 Teredo tunneling prefix (RFC 4380)
  if (groups[0] === 0x2001 && groups[1] === 0x0000) {
    return { blocked: true, isMetadata: false, reason: 'IPv6 Teredo tunneling prefix (2001::/32)' };
  }

  // 2001:db8::/32 Documentation prefix
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) {
    return { blocked: true, isMetadata: false, reason: 'IPv6 documentation prefix (2001:db8::/32)' };
  }

  // 2002::/16 6to4 tunneling prefix (RFC 3056)
  if (groups[0] === 0x2002) {
    const octets = extractEmbeddedIpv4(groups[1], groups[2]);
    return {
      blocked: true,
      isMetadata: isLinkLocalMetadataIpv4(octets),
      reason: 'IPv6 6to4 tunneling prefix (2002::/16)',
    };
  }

  return { blocked: false, isMetadata: false, reason: null };
}

/**
 * Validates a target URL against strict SSRF rules.
 *
 * @param {string} rawUrl
 * @param {{ allowPrivate?: boolean }} [options]
 * @returns {{ valid: true, url: URL, href: string } | { valid: false, error: string, code: string }}
 */
export function validateTargetUrl(rawUrl, options = {}) {
  const { allowPrivate = false } = options;

  if (typeof rawUrl !== 'string') {
    return { valid: false, error: 'URL must be a string.', code: 'INVALID_URL' };
  }

  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    return {
      valid: false,
      error: 'URL must be non-empty and under 2048 characters.',
      code: 'INVALID_URL',
    };
  }

  if (/[\u0000-\u001F\u007F\s]/.test(trimmed)) {
    return {
      valid: false,
      error: 'URL contains invalid control or whitespace characters.',
      code: 'INVALID_URL',
    };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Malformed URL.', code: 'INVALID_URL' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      error: `Blocked protocol "${parsed.protocol}". Only http: and https: are allowed.`,
      code: 'SSRF_BLOCKED',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      error: 'URLs with embedded credentials are not allowed.',
      code: 'SSRF_BLOCKED',
    };
  }

  // Inspect raw authority host prior to WHATWG normalization to catch hex/octal/integer IP obfuscation
  const rawAuth = extractRawAuthorityHost(trimmed);
  if (!rawAuth || rawAuth.invalid) {
    return { valid: false, error: 'Invalid URL authority.', code: 'INVALID_URL' };
  }
  if (rawAuth.hasCredentials) {
    return {
      valid: false,
      error: 'URLs with embedded credentials are not allowed.',
      code: 'SSRF_BLOCKED',
    };
  }
  if (!allowPrivate && isObfuscatedIpv4Host(rawAuth.host)) {
    return {
      valid: false,
      error: `Blocked obfuscated IP host "${rawAuth.host}".`,
      code: 'SSRF_BLOCKED',
    };
  }

  if (!allowPrivate && parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    return {
      valid: false,
      error: `Blocked non-standard port ":${parsed.port}". Only standard HTTP/HTTPS ports (80, 443) are allowed.`,
      code: 'SSRF_BLOCKED',
    };
  }

  const hostnameRaw = parsed.hostname.toLowerCase();
  if (!hostnameRaw) {
    return { valid: false, error: 'URL hostname is empty.', code: 'INVALID_URL' };
  }

  // IPv6 literal
  if (hostnameRaw.startsWith('[') || hostnameRaw.includes(':')) {
    const groups = parseIpv6Groups(hostnameRaw);
    if (!groups) {
      return { valid: false, error: 'Invalid IPv6 address.', code: 'INVALID_URL' };
    }
    const check = classifyIpv6(groups);
    if (check.isMetadata) {
      return {
        valid: false,
        error: `Blocked ${check.reason}.`,
        code: 'SSRF_BLOCKED',
      };
    }
    if (!allowPrivate && check.blocked) {
      return {
        valid: false,
        error: `Blocked ${check.reason}.`,
        code: 'SSRF_BLOCKED',
      };
    }
    return { valid: true, url: parsed, href: parsed.href };
  }

  // Strip trailing dots (prevents localhost. / foo.local. bypasses)
  const hostname = hostnameRaw.replace(/\.+$/, '');
  if (!hostname) {
    return { valid: false, error: 'Invalid hostname.', code: 'INVALID_URL' };
  }

  // Always block cloud metadata hostnames
  if (ALWAYS_BLOCKED_METADATA_HOSTS.has(hostname)) {
    return {
      valid: false,
      error: `Blocked cloud metadata host "${hostname}".`,
      code: 'SSRF_BLOCKED',
    };
  }

  // IPv4 literal check
  const ipv4Octets = parseDottedIpv4(hostname);
  if (ipv4Octets) {
    if (isLinkLocalMetadataIpv4(ipv4Octets)) {
      return {
        valid: false,
        error: 'Blocked link-local / cloud metadata range (169.254.0.0/16).',
        code: 'SSRF_BLOCKED',
      };
    }
    if (!allowPrivate) {
      const reason = classifyBlockedIpv4(ipv4Octets);
      if (reason) {
        return {
          valid: false,
          error: `Blocked ${reason}.`,
          code: 'SSRF_BLOCKED',
        };
      }
    }
    return { valid: true, url: parsed, href: parsed.href };
  }

  // Domain hostname checks
  if (!allowPrivate) {
    if (BLOCKED_HOSTNAMES.has(hostname)) {
      return {
        valid: false,
        error: `Blocked internal hostname "${hostname}".`,
        code: 'SSRF_BLOCKED',
      };
    }

    for (const suffix of BLOCKED_SUFFIXES) {
      if (hostname.endsWith(suffix)) {
        return {
          valid: false,
          error: `Blocked internal domain suffix "${suffix}".`,
          code: 'SSRF_BLOCKED',
        };
      }
    }

    // Require at least one dot for public FQDNs (blocks single-label internal service names like http://redis/)
    if (!hostname.includes('.')) {
      return {
        valid: false,
        error: `Blocked single-label internal hostname "${hostname}".`,
        code: 'SSRF_BLOCKED',
      };
    }
  }

  return { valid: true, url: parsed, href: parsed.href };
}

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-session-token',
]);

function stripSensitiveHeaders(hdrs) {
  const cleaned = {};
  for (const [key, value] of Object.entries(hdrs || {})) {
    const lower = key.toLowerCase();
    if (
      SENSITIVE_HEADER_NAMES.has(lower) ||
      /(?:^|[-_])(auth|token|secret|apikey|api-key|cookie|credential|session)(?:$|[-_])/i.test(lower)
    ) {
      continue;
    }
    cleaned[key] = value;
  }
  return cleaned;
}

async function readBodyCappedBytes(response, maxBytes) {
  if (!response.body || typeof response.body.getReader !== 'function') {
    const buffer = await response.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const truncated = bytes.byteLength > maxBytes;
    const slice = truncated ? bytes.subarray(0, maxBytes) : bytes;
    return { bytes: slice, bytesRead: slice.byteLength, truncated };
  }

  const reader = response.body.getReader();
  const chunks = [];
  let bytesRead = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      const remaining = maxBytes - bytesRead;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        bytesRead += remaining;
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }

      chunks.push(value);
      bytesRead += value.byteLength;
      if (bytesRead >= maxBytes) {
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore if reader already released or canceled
    }
  }

  const combined = new Uint8Array(bytesRead);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return { bytes: combined, bytesRead, truncated };
}

/**
 * Fetches a URL safely with SSRF validation on the initial URL and every redirect hop,
 * a single overall AbortController deadline across all hops (default 8s), sensitive header
 * stripping on cross-origin or HTTPS->HTTP redirects, and a strict response byte cap (default 1.5 MB).
 *
 * @param {string} rawUrl
 * @param {{
 *   method?: string,
 *   headers?: Record<string, string>,
 *   timeoutMs?: number,
 *   maxBytes?: number,
 *   maxRedirects?: number,
 *   allowPrivate?: boolean,
 *   responseType?: 'text' | 'bytes',
 *   fetchImpl?: typeof fetch,
 * }} [options]
 */
export async function safeFetch(rawUrl, options = {}) {
  const {
    method = 'GET',
    headers = {},
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBytes = DEFAULT_MAX_BYTES,
    maxRedirects = DEFAULT_MAX_REDIRECTS,
    allowPrivate = false,
    responseType = 'text',
    fetchImpl = globalThis.fetch,
  } = options;

  const initialCheck = validateTargetUrl(rawUrl, { allowPrivate });
  if (!initialCheck.valid) {
    throw new SsrfError(initialCheck.error, initialCheck.code, 400);
  }

  const deadline = Date.now() + timeoutMs;
  let currentUrl = initialCheck.href;
  let currentUrlObj = initialCheck.url;
  let currentMethod = method.toUpperCase();
  let activeHeaders = { ...headers };
  let redirectCount = 0;

  while (true) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new FetchError(
        `Request timed out after ${timeoutMs}ms for ${currentUrl}.`,
        'TIMEOUT',
        504
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remainingMs);

    let response;
    try {
      response = await fetchImpl(currentUrl, {
        method: currentMethod,
        headers: {
          'User-Agent': DEFAULT_USER_AGENT,
          Accept:
            currentMethod === 'HEAD'
              ? '*/*'
              : 'text/html,text/plain,text/markdown,application/xml;q=0.9,*/*;q=0.8',
          ...activeHeaders,
        },
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      if (err && err.name === 'AbortError') {
        throw new FetchError(
          `Request timed out after ${timeoutMs}ms for ${currentUrl}.`,
          'TIMEOUT',
          504
        );
      }
      throw new FetchError(
        `Network error fetching ${currentUrl}: ${err?.message || String(err)}`,
        'FETCH_FAILED',
        502
      );
    }

    if (REDIRECT_STATUSES.has(response.status)) {
      const location = response.headers.get('location');
      await response.body?.cancel?.().catch(() => {});
      clearTimeout(timer);

      if (!location) {
        return {
          ok: response.ok,
          status: response.status,
          url: currentUrl,
          redirected: redirectCount > 0,
          redirectCount,
          headers: response.headers,
          contentType: response.headers.get('content-type') || '',
          text: '',
          bytes: new Uint8Array(0),
          bytesRead: 0,
          truncated: false,
        };
      }

      if (redirectCount >= maxRedirects) {
        throw new FetchError(
          `Too many redirects (max ${maxRedirects}).`,
          'TOO_MANY_REDIRECTS',
          502
        );
      }

      let resolvedNext;
      try {
        resolvedNext = new URL(location, currentUrl).href;
      } catch {
        throw new FetchError('Invalid redirect Location header.', 'INVALID_REDIRECT', 502);
      }

      const nextCheck = validateTargetUrl(resolvedNext, { allowPrivate });
      if (!nextCheck.valid) {
        throw new SsrfError(
          `Redirect blocked: ${nextCheck.error}`,
          nextCheck.code,
          400
        );
      }

      const isCrossOrigin = currentUrlObj.origin !== nextCheck.url.origin;
      const isHttpsDowngrade =
        currentUrlObj.protocol === 'https:' && nextCheck.url.protocol === 'http:';
      if (isCrossOrigin || isHttpsDowngrade) {
        activeHeaders = stripSensitiveHeaders(activeHeaders);
      }

      currentUrl = nextCheck.href;
      currentUrlObj = nextCheck.url;
      if (response.status === 303 && currentMethod !== 'HEAD') {
        currentMethod = 'GET';
      }
      redirectCount += 1;
      continue;
    }

    try {
      if (currentMethod === 'HEAD') {
        await response.body?.cancel?.().catch(() => {});
        return {
          ok: response.ok,
          status: response.status,
          url: currentUrl,
          redirected: redirectCount > 0,
          redirectCount,
          headers: response.headers,
          contentType: response.headers.get('content-type') || '',
          text: '',
          bytes: new Uint8Array(0),
          bytesRead: 0,
          truncated: false,
        };
      }

      const { bytes, bytesRead, truncated } = await readBodyCappedBytes(response, maxBytes);
      const text =
        responseType === 'bytes'
          ? ''
          : new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      return {
        ok: response.ok,
        status: response.status,
        url: currentUrl,
        redirected: redirectCount > 0,
        redirectCount,
        headers: response.headers,
        contentType: response.headers.get('content-type') || '',
        text,
        bytes,
        bytesRead,
        truncated,
      };
    } catch (err) {
      if (err && err.name === 'AbortError') {
        throw new FetchError(
          `Reading response timed out after ${timeoutMs}ms for ${currentUrl}.`,
          'TIMEOUT',
          504
        );
      }
      throw new FetchError(
        `Error reading response from ${currentUrl}: ${err?.message || String(err)}`,
        'FETCH_FAILED',
        502
      );
    } finally {
      clearTimeout(timer);
    }
  }
}

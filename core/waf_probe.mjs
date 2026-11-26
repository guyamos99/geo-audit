/**
 * Cloudflare / WAF / Bot-Block Probe (GEO-Audit v2).
 * Detects HTTP 403/429/503 status codes, Cloudflare Turnstile / JS challenge pages,
 * cf-mitigated headers, Vercel Security Checkpoint, Akamai, and DataDome blocks
 * that silently drop non-browser AI search crawlers (OAI-SearchBot, Claude-SearchBot, PerplexityBot).
 * Pure Web-Standard ESM — zero Node-only imports, <0.5ms CPU execution.
 */

const WAF_CHALLENGE_PATTERNS = [
  {
    id: 'cloudflare-turnstile-challenge',
    vendor: 'Cloudflare',
    pattern: /cf-turnstile|challenges\.cloudflare\.com\/turnstile|cdn-cgi\/challenge-platform|__cf_chl_opt|Just a moment\.\.\./i,
    description: 'Cloudflare Managed Challenge / Turnstile interstitial detected in raw HTML.',
  },
  {
    id: 'cloudflare-attention-required',
    vendor: 'Cloudflare',
    pattern: /Attention Required!\s*\|\s*Cloudflare|cf-error-details|Ray ID:/i,
    description: 'Cloudflare WAF block page detected.',
  },
  {
    id: 'vercel-security-checkpoint',
    vendor: 'Vercel',
    pattern: /Vercel Security Checkpoint|_vercel\/security|x-vercel-mitigated/i,
    description: 'Vercel Attack Challenge / Security Checkpoint interstitial detected.',
  },
  {
    id: 'akamai-bot-manager',
    vendor: 'Akamai',
    pattern: /Reference&#32;&#35;|ak_bmsc|bm_sz|Access Denied.*edgesuite\.net/i,
    description: 'Akamai Bot Manager block signature detected.',
  },
  {
    id: 'datadome-bot-protection',
    vendor: 'DataDome',
    pattern: /geo\.captcha-delivery\.com|datadome\.co/i,
    description: 'DataDome bot challenge interstitial detected.',
  },
  {
    id: 'aws-waf-challenge',
    vendor: 'AWS WAF',
    pattern: /awsWafCookieDomainList|awswaf-captcha|x-amzn-waf-action/i,
    description: 'AWS WAF JS challenge or CAPTCHA detected.',
  },
];

function normalizeHeadersMap(headers) {
  const out = Object.create(null);
  if (!headers) return out;
  if (typeof headers.forEach === 'function') {
    headers.forEach((v, k) => {
      out[String(k).toLowerCase()] = String(v);
    });
    return out;
  }
  if (typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (v !== undefined && v !== null) {
        out[String(k).toLowerCase()] = String(v);
      }
    }
  }
  return out;
}

/**
 * Probes HTTP status, headers, and raw HTML body for WAF / bot-blocking signals.
 *
 * @param {{
 *   status?: number,
 *   headers?: Record<string, string> | Headers,
 *   html?: string,
 * }} input
 */
export function probeCloudflareAndWaf(input = {}) {
  const status = Number(input.status ?? 200);
  const h = normalizeHeadersMap(input.headers);
  const htmlSample = typeof input.html === 'string' ? input.html.slice(0, 65536) : '';

  const blockingStatus = status === 403 || status === 429 || status === 503 || status === 401;
  const cfMitigated = (h['cf-mitigated'] || '').toLowerCase();
  const serverHeader = (h['server'] || '').toLowerCase();
  const xRobotsTag = (h['x-robots-tag'] || '').toLowerCase();
  const retryAfter = h['retry-after'] || null;

  const detectedChallenges = [];

  if (cfMitigated.includes('challenge')) {
    detectedChallenges.push({
      id: 'cf-mitigated-header',
      vendor: 'Cloudflare',
      description: `HTTP header cf-mitigated: ${h['cf-mitigated']} indicates Cloudflare intercepted the request with a challenge.`,
    });
  }

  if (h['x-vercel-mitigated']) {
    detectedChallenges.push({
      id: 'vercel-mitigated-header',
      vendor: 'Vercel',
      description: `HTTP header x-vercel-mitigated: ${h['x-vercel-mitigated']} indicates Vercel WAF mitigation.`,
    });
  }

  if (h['x-datadome'] || h['x-datadome-cid']) {
    detectedChallenges.push({
      id: 'datadome-header',
      vendor: 'DataDome',
      description: 'DataDome protection header detected.',
    });
  }

  for (const sig of WAF_CHALLENGE_PATTERNS) {
    if (sig.pattern.test(htmlSample)) {
      detectedChallenges.push({
        id: sig.id,
        vendor: sig.vendor,
        description: sig.description,
      });
    }
  }

  const isCloudflare =
    serverHeader.includes('cloudflare') || Boolean(h['cf-ray']) || Boolean(h['cf-cache-status']);

  const aiCrawlersLikelyBlocked =
    blockingStatus ||
    detectedChallenges.length > 0 ||
    xRobotsTag.includes('noindex') ||
    xRobotsTag.includes('noai');

  let score = 100;
  if (blockingStatus) score -= 60;
  if (detectedChallenges.length > 0) score -= 50;
  if (status === 429) score -= 35;
  if (xRobotsTag.includes('noindex') || xRobotsTag.includes('noai')) score -= 40;
  score = Math.max(0, Math.min(100, score));

  const remediation = [];
  if (isCloudflare && (blockingStatus || detectedChallenges.length > 0)) {
    remediation.push(
      'In Cloudflare Dashboard → Security → Bots, disable "Block AI Scrapers and Crawlers" for search citation bots or add a WAF Custom Rule allowing Verified Bots (http.user_agent contains "OAI-SearchBot" or "Claude-SearchBot" or "PerplexityBot").'
    );
  } else if (blockingStatus || detectedChallenges.length > 0) {
    remediation.push(
      `Origin or WAF returned HTTP ${status} / JS challenge. Allowlist stateless HTTP fetchers for OAI-SearchBot, Claude-SearchBot, ClaudeBot, and PerplexityBot.`
    );
  }

  return {
    httpStatus: status,
    isCloudflare,
    wafVendor:
      detectedChallenges[0]?.vendor ||
      (isCloudflare ? 'Cloudflare' : serverHeader || 'Origin'),
    blockingStatus,
    jsChallengeDetected: detectedChallenges.length > 0,
    aiCrawlersLikelyBlocked,
    retryAfter,
    detectedChallenges,
    score,
    remediation,
  };
}

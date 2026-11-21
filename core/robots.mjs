/**
 * RFC 9309 compliant robots.txt parser and AI crawler evaluator.
 * Uses linear/polynomial non-backtracking wildcard matching (ReDoS-free).
 */

export const AI_CRAWLERS = [
  {
    name: 'OAI-SearchBot',
    vendor: 'OpenAI',
    role: 'search',
    purpose: 'ChatGPT Search live citations & discovery',
  },
  {
    name: 'ChatGPT-User',
    vendor: 'OpenAI',
    role: 'search',
    purpose: 'ChatGPT real-time user browsing & retrieval',
  },
  {
    name: 'ClaudeBot',
    vendor: 'Anthropic',
    role: 'search',
    purpose: 'Claude AI search indexing & citations',
  },
  {
    name: 'PerplexityBot',
    vendor: 'Perplexity',
    role: 'search',
    purpose: 'Perplexity AI answer engine citations',
  },
  {
    name: 'GPTBot',
    vendor: 'OpenAI',
    role: 'training',
    purpose: 'OpenAI foundation model training (optional)',
  },
  {
    name: 'Google-Extended',
    vendor: 'Google',
    role: 'training',
    purpose: 'Google Gemini & Vertex AI model training (optional)',
  },
  {
    name: 'Applebot-Extended',
    vendor: 'Apple',
    role: 'training',
    purpose: 'Apple Intelligence model training (optional)',
  },
];

export function looksLikeHtmlDocument(text, contentType = '') {
  if (typeof contentType === 'string' && contentType.toLowerCase().includes('text/html')) {
    return true;
  }
  if (typeof text !== 'string') return false;
  const trimmed = text.replace(/^\uFEFF/, '').trimStart().slice(0, 256).toLowerCase();
  return (
    trimmed.startsWith('<!doctype html') ||
    trimmed.startsWith('<html') ||
    trimmed.startsWith('<head') ||
    trimmed.startsWith('<body') ||
    trimmed.startsWith('<script')
  );
}

/**
 * ReDoS-free RFC 9309 pattern matcher supporting '*' wildcards and optional '$' end anchor.
 * Patterns match as a prefix of the path unless ending with '$'.
 */
export function matchRobotsPattern(pattern, path) {
  if (!pattern) return false;
  const anchoredEnd = pattern.endsWith('$');
  const rawPat = anchoredEnd ? pattern.slice(0, -1) : pattern;

  // Two-pointer wildcard glob matcher; if not anchored at end, match any prefix of path.
  let pIdx = 0;
  let sIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (sIdx < path.length) {
    if (pIdx < rawPat.length && rawPat[pIdx] === '*') {
      starIdx = pIdx;
      matchIdx = sIdx;
      pIdx += 1;
    } else if (pIdx < rawPat.length && rawPat[pIdx] === path[sIdx]) {
      pIdx += 1;
      sIdx += 1;
    } else if (!anchoredEnd && pIdx === rawPat.length) {
      // Unanchored prefix matched completely
      return true;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx += 1;
      sIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < rawPat.length && rawPat[pIdx] === '*') {
    pIdx += 1;
  }

  return pIdx === rawPat.length;
}

/**
 * Parses robots.txt content according to RFC 9309 group and directive semantics.
 *
 * @param {string} content
 * @returns {{ groups: Array<{ agents: string[], rules: Array<{ type: 'allow' | 'disallow', pattern: string }> }>, sitemaps: string[] }}
 */
export function parseRobotsTxt(content) {
  if (typeof content !== 'string' || !content.trim()) {
    return { groups: [], sitemaps: [] };
  }

  const cleaned = content.replace(/^\uFEFF/, '');
  const lines = cleaned.split(/\r?\n/);

  const groups = [];
  const sitemapSet = new Set();
  let currentGroup = null;
  let seenRuleInCurrentGroup = false;

  for (const rawLine of lines) {
    const hashIdx = rawLine.indexOf('#');
    const line = (hashIdx === -1 ? rawLine : rawLine.slice(0, hashIdx)).trim();
    if (!line) continue;

    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;

    const field = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();

    if (field === 'sitemap') {
      if (value && /^https?:\/\//i.test(value)) {
        sitemapSet.add(value);
      }
      continue;
    }

    if (field === 'user-agent') {
      const agent = value.toLowerCase();
      if (!agent) continue;

      if (!currentGroup || seenRuleInCurrentGroup) {
        currentGroup = { agents: [agent], rules: [] };
        groups.push(currentGroup);
        seenRuleInCurrentGroup = false;
      } else {
        currentGroup.agents.push(agent);
      }
      continue;
    }

    if (field === 'allow' || field === 'disallow') {
      if (!currentGroup) continue;
      seenRuleInCurrentGroup = true;

      // RFC 9309: empty Disallow or Allow has no restriction effect
      if (!value) continue;

      // Normalize pattern (ensure leading slash if not starting with '*' or '/')
      const pattern = value.startsWith('/') || value.startsWith('*') ? value : `/${value}`;
      currentGroup.rules.push({
        type: field,
        pattern,
      });
    }
  }

  return {
    groups,
    sitemaps: Array.from(sitemapSet),
  };
}

/**
 * Evaluates whether a given User-agent can access a URL path under parsed robots.txt rules.
 * Follows RFC 9309 §2.2.1 (specific user-agent overrides '*') and §2.2.2 (longest match wins; Allow wins ties).
 *
 * @param {{ groups: Array<{ agents: string[], rules: Array<{ type: 'allow' | 'disallow', pattern: string }> }> }} parsed
 * @param {string} userAgent
 * @param {string} [path='/']
 */
export function isPathAllowed(parsed, userAgent, path = '/') {
  const targetAgent = String(userAgent || '').toLowerCase();
  const normalizedPath = path && path.startsWith('/') ? path : `/${path || ''}`;

  const specificRules = [];
  const wildcardRules = [];
  let matchedSpecificAgent = null;

  for (const group of parsed.groups || []) {
    let exactMatch = false;
    let wildcardMatch = false;

    for (const agent of group.agents) {
      if (agent === targetAgent) {
        exactMatch = true;
        matchedSpecificAgent = agent;
      } else if (agent === '*') {
        wildcardMatch = true;
      }
    }

    if (exactMatch) {
      specificRules.push(...group.rules);
    } else if (wildcardMatch) {
      wildcardRules.push(...group.rules);
    }
  }

  const usingSpecific = matchedSpecificAgent !== null;
  const activeRules = usingSpecific ? specificRules : wildcardRules;
  const matchedAgent = usingSpecific
    ? matchedSpecificAgent
    : wildcardRules.length > 0
      ? '*'
      : null;

  let bestRule = null;
  let bestLength = -1;

  for (const rule of activeRules) {
    if (!matchRobotsPattern(rule.pattern, normalizedPath)) continue;
    const ruleLength = rule.pattern.length;
    if (
      ruleLength > bestLength ||
      (ruleLength === bestLength && rule.type === 'allow' && bestRule?.type === 'disallow')
    ) {
      bestLength = ruleLength;
      bestRule = rule;
    }
  }

  if (!bestRule) {
    return {
      allowed: true,
      matchedAgent,
      matchedRule: null,
    };
  }

  return {
    allowed: bestRule.type === 'allow',
    matchedAgent,
    matchedRule: bestRule,
  };
}

/**
 * Evaluates all 7 key AI crawlers against a site's robots.txt response.
 */
export function evaluateAiBots(
  robotsTxt,
  path = '/',
  robotsStatus = 200,
  robotsContentType = ''
) {
  const exists = robotsStatus >= 200 && robotsStatus < 300;
  const isHtmlFallback = exists && looksLikeHtmlDocument(robotsTxt, robotsContentType);
  const unreachable = robotsStatus >= 500;

  const parsed =
    exists && !isHtmlFallback ? parseRobotsTxt(robotsTxt || '') : { groups: [], sitemaps: [] };

  const bots = AI_CRAWLERS.map((crawler) => {
    if (unreachable) {
      return {
        ...crawler,
        allowed: false,
        status: 'unreachable',
        matchedAgent: null,
        matchedRule: `HTTP ${robotsStatus}`,
      };
    }

    const decision = isPathAllowed(parsed, crawler.name, path);
    const ruleLabel = decision.matchedRule
      ? `${decision.matchedRule.type === 'allow' ? 'Allow' : 'Disallow'}: ${decision.matchedRule.pattern}`
      : exists && !isHtmlFallback
        ? 'Default allow'
        : 'No robots.txt (allowed)';

    return {
      ...crawler,
      allowed: decision.allowed,
      status: decision.allowed ? 'allowed' : 'blocked',
      matchedAgent: decision.matchedAgent,
      matchedRule: ruleLabel,
    };
  });

  const allowedCount = bots.filter((b) => b.allowed).length;
  const blockedCount = bots.length - allowedCount;

  const searchBots = bots.filter((b) => b.role === 'search');
  const trainingBots = bots.filter((b) => b.role === 'training');
  const allowedSearchCount = searchBots.filter((b) => b.allowed).length;
  const blockedSearchCount = searchBots.length - allowedSearchCount;
  const allowedTrainingCount = trainingBots.filter((b) => b.allowed).length;
  const blockedTrainingCount = trainingBots.length - allowedTrainingCount;

  return {
    status: robotsStatus,
    exists: exists && !isHtmlFallback,
    isHtmlFallback,
    unreachable,
    sitemaps: parsed.sitemaps,
    bots,
    allowedCount,
    blockedCount,
    totalBots: bots.length,
    searchTotal: searchBots.length,
    allowedSearchCount,
    blockedSearchCount,
    trainingTotal: trainingBots.length,
    allowedTrainingCount,
    blockedTrainingCount,
  };
}

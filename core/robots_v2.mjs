/**
 * AI Crawler Access Evaluator v2 (GEO-Audit v2).
 * Extends RFC 9309 robots.txt checks with explicit support for Claude-SearchBot alongside
 * OAI-SearchBot, ChatGPT-User, ClaudeBot, PerplexityBot, GPTBot, Google-Extended, and Applebot-Extended.
 * Pure Web-Standard ESM — zero Node-only imports.
 */

import { parseRobotsTxt, isPathAllowed, looksLikeHtmlDocument } from './robots.mjs';

export const AI_CRAWLERS_V2 = [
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
    name: 'Claude-SearchBot',
    vendor: 'Anthropic',
    role: 'search',
    purpose: 'Claude AI live web search citations & grounding',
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

export function evaluateAiBotsV2(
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

  const bots = AI_CRAWLERS_V2.map((crawler) => {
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

  const searchBots = bots.filter((b) => b.role === 'search');
  const trainingBots = bots.filter((b) => b.role === 'training');

  return {
    status: robotsStatus,
    exists: exists && !isHtmlFallback,
    isHtmlFallback,
    unreachable,
    sitemaps: parsed.sitemaps,
    bots,
    totalBots: bots.length,
    searchTotal: searchBots.length,
    allowedSearchCount: searchBots.filter((b) => b.allowed).length,
    blockedSearchCount: searchBots.filter((b) => !b.allowed).length,
    trainingTotal: trainingBots.length,
    allowedTrainingCount: trainingBots.filter((b) => b.allowed).length,
    blockedTrainingCount: trainingBots.filter((b) => !b.allowed).length,
  };
}

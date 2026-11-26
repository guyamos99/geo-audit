/**
 * RFC 9309 AI Crawler Access Checker (TypeScript Core Module — GEO-Audit v2).
 * Evaluates robots.txt rules for OAI-SearchBot, GPTBot, Claude-SearchBot, ClaudeBot,
 * PerplexityBot, Google-Extended, ChatGPT-User, and Applebot-Extended.
 */

import {
  parseRobotsTxt,
  isPathAllowed,
  matchRobotsPattern,
  looksLikeHtmlDocument,
  evaluateAiBots,
} from '../../../core/robots.mjs';
import { AI_CRAWLERS_V2, evaluateAiBotsV2 } from '../../../core/robots_v2.mjs';

export interface AiCrawlerRuleResult {
  name: string;
  vendor: string;
  role: 'search' | 'training';
  purpose: string;
  allowed: boolean;
  status: 'allowed' | 'blocked' | 'unreachable';
  matchedAgent: string | null;
  matchedRule: string;
}

export interface RobotsAiCheckReport {
  status: number;
  exists: boolean;
  isHtmlFallback: boolean;
  unreachable: boolean;
  sitemaps: string[];
  bots: AiCrawlerRuleResult[];
  totalBots: number;
  searchTotal: number;
  allowedSearchCount: number;
  blockedSearchCount: number;
  trainingTotal: number;
  allowedTrainingCount: number;
  blockedTrainingCount: number;
}

export {
  AI_CRAWLERS_V2,
  parseRobotsTxt,
  isPathAllowed,
  matchRobotsPattern,
  looksLikeHtmlDocument,
  evaluateAiBots,
  evaluateAiBotsV2,
};

export function checkRobotsAiAccess(
  robotsTxt: string,
  path: string = '/',
  robotsStatus: number = 200,
  robotsContentType: string = ''
): RobotsAiCheckReport {
  return evaluateAiBotsV2(robotsTxt, path, robotsStatus, robotsContentType) as RobotsAiCheckReport;
}

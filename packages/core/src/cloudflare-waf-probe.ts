/**
 * Cloudflare & WAF Bot-Block Probe (TypeScript Core Module — GEO-Audit v2).
 * Detects HTTP 403/429/503 status codes, cf-mitigated headers, and JS/Turnstile challenges.
 */

import { probeCloudflareAndWaf } from '../../../core/waf_probe.mjs';

export interface WafChallengeMatch {
  id: string;
  vendor: string;
  description: string;
}

export interface WafProbeReport {
  httpStatus: number;
  isCloudflare: boolean;
  wafVendor: string;
  blockingStatus: boolean;
  jsChallengeDetected: boolean;
  aiCrawlersLikelyBlocked: boolean;
  retryAfter: string | null;
  detectedChallenges: WafChallengeMatch[];
  score: number;
  remediation: string[];
}

export interface WafProbeInput {
  status?: number;
  headers?: Record<string, string> | Headers;
  html?: string;
}

export { probeCloudflareAndWaf };

export function runCloudflareWafProbe(input: WafProbeInput = {}): WafProbeReport {
  return probeCloudflareAndWaf(input) as WafProbeReport;
}

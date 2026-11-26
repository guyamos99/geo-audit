#!/usr/bin/env node
/**
 * GEO-Audit v2 / AI-Visibility-Audit Open-Core CLI
 * Zero external dependencies — Node.js 20+/22+/24 ESM.
 * Free: Single-URL AI Crawler, Cloudflare/WAF, SSR Parity, JSON-LD & Citation Readiness audit.
 * Pro (--pro-key=<GUMROAD_KEY>): Full Sitemap crawl, SARIF 2.1.0 report for GitHub Security, CSV/Markdown export.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { normalizeInputUrl, safeFetch, SsrfError, FetchError } from '../core/ssrf.mjs';
import { auditUrl } from '../core/analyzer.mjs';
import { verifyLicenseKeyOrToken } from '../functions/api/verify-license.js';
import { formatBulkAsCsv, formatBulkAsMarkdown } from '../functions/api/audit-bulk.js';

const USE_COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;

const c = {
  reset: USE_COLOR ? '\x1b[0m' : '',
  bold: USE_COLOR ? '\x1b[1m' : '',
  dim: USE_COLOR ? '\x1b[2m' : '',
  green: USE_COLOR ? '\x1b[32m' : '',
  yellow: USE_COLOR ? '\x1b[33m' : '',
  red: USE_COLOR ? '\x1b[31m' : '',
  blue: USE_COLOR ? '\x1b[34m' : '',
};

function printHelp() {
  console.log(`
${c.bold}GEO-Audit v2.0.0 (npx ai-visibility-audit)${c.reset} — AI Search & Bot Accessibility Auditor

Usage:
  ai-visibility-audit <url> [options]
  geo-audit <url> [options]

Options:
  --json                   Output raw JSON audit report to stdout
  --generate-llms <path>   Write generated llms.txt draft to <path>
  --min-score <0-100>      Exit with code 1 if score is below threshold (for CI/CD)
  --pro-key <GUMROAD_KEY>  Unlock Pro features (Sitemap crawl, SARIF security report, bulk export)
  --sitemap                Crawl origin /sitemap.xml (up to --max-pages URLs; requires --pro-key)
  --max-pages <N>          Max pages to audit in --sitemap mode (default: 25, max: 500)
  --sarif <path>           Write SARIF 2.1.0 report for GitHub Code Scanning (requires --pro-key)
  --format <fmt>           Output format: text | json | markdown | csv (default: text)
  --allow-private          Allow localhost / private RFC 1918 targets (local dev/tests)
  -h, --help               Show this help message

Examples:
  npx ai-visibility-audit https://example.com
  npx ai-visibility-audit https://example.com --min-score 80
  npx ai-visibility-audit https://example.com --pro-key=GUMROAD_KEY --sitemap --sarif ./geo-audit.sarif
`);
}

export function parseArgs(argv) {
  const opts = {
    url: '',
    json: false,
    format: 'text',
    generateLlms: '',
    minScore: null,
    proKey: process.env.GEO_AUDIT_PRO_KEY || '',
    sitemap: false,
    maxPages: 25,
    sarifPath: '',
    allowPrivate: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
      opts.format = 'json';
    } else if (arg === '--allow-private') {
      opts.allowPrivate = true;
    } else if (arg === '--sitemap') {
      opts.sitemap = true;
    } else if (arg === '--generate-llms') {
      const next = argv[++i];
      if (!next) throw new Error('--generate-llms requires a file path.');
      opts.generateLlms = next;
    } else if (arg.startsWith('--generate-llms=')) {
      opts.generateLlms = arg.slice('--generate-llms='.length);
    } else if (arg === '--pro-key') {
      const next = argv[++i];
      if (!next) throw new Error('--pro-key requires a Gumroad license key.');
      opts.proKey = next;
    } else if (arg.startsWith('--pro-key=')) {
      opts.proKey = arg.slice('--pro-key='.length);
    } else if (arg === '--sarif') {
      const next = argv[++i];
      if (!next) throw new Error('--sarif requires an output file path.');
      opts.sarifPath = next;
    } else if (arg.startsWith('--sarif=')) {
      opts.sarifPath = arg.slice('--sarif='.length);
    } else if (arg === '--format') {
      const next = argv[++i];
      if (!next) throw new Error('--format requires text|json|markdown|csv.');
      opts.format = next.toLowerCase();
      if (opts.format === 'json') opts.json = true;
    } else if (arg.startsWith('--format=')) {
      opts.format = arg.slice('--format='.length).toLowerCase();
      if (opts.format === 'json') opts.json = true;
    } else if (arg === '--max-pages') {
      const num = Number(argv[++i]);
      if (!Number.isFinite(num) || num < 1 || num > 500) {
        throw new Error('--max-pages must be between 1 and 500.');
      }
      opts.maxPages = Math.floor(num);
    } else if (arg.startsWith('--max-pages=')) {
      const num = Number(arg.slice('--max-pages='.length));
      if (!Number.isFinite(num) || num < 1 || num > 500) {
        throw new Error('--max-pages must be between 1 and 500.');
      }
      opts.maxPages = Math.floor(num);
    } else if (arg === '--min-score') {
      const next = argv[++i];
      const num = Number(next);
      if (!Number.isFinite(num) || num < 0 || num > 100) {
        throw new Error('--min-score must be a number between 0 and 100.');
      }
      opts.minScore = num;
    } else if (arg.startsWith('--min-score=')) {
      const num = Number(arg.slice('--min-score='.length));
      if (!Number.isFinite(num) || num < 0 || num > 100) {
        throw new Error('--min-score must be a number between 0 and 100.');
      }
      opts.minScore = num;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!opts.url) {
      opts.url = arg;
    } else {
      throw new Error(`Unexpected extra argument: ${arg}`);
    }
  }

  return opts;
}

export function buildSarifReport(results) {
  const items = Array.isArray(results) ? results : [results];
  const rulesMap = new Map();
  const sarifResults = [];

  for (const report of items) {
    if (!report || !Array.isArray(report.fixes)) continue;
    for (const fix of report.fixes) {
      if (!rulesMap.has(fix.id)) {
        rulesMap.set(fix.id, {
          id: fix.id,
          name: fix.title,
          shortDescription: { text: fix.title },
          fullDescription: { text: fix.description },
          defaultConfiguration: {
            level:
              fix.severity === 'critical'
                ? 'error'
                : fix.severity === 'warning'
                  ? 'warning'
                  : 'note',
          },
          properties: {
            tags: ['ai-visibility', 'geo-audit', fix.pillar || 'general'],
            impactPoints: fix.impact || 0,
          },
        });
      }
      sarifResults.push({
        ruleId: fix.id,
        level:
          fix.severity === 'critical'
            ? 'error'
            : fix.severity === 'warning'
              ? 'warning'
              : 'note',
        message: {
          text: `[${report.url}] ${fix.title}: ${fix.description} (+${fix.impact || 0} pts)`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: report.url,
              },
            },
          },
        ],
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'GEO-Audit (ai-visibility-audit)',
            informationUri: 'https://geo-audit-c8g.pages.dev',
            version: '2.0.0',
            rules: Array.from(rulesMap.values()),
          },
        },
        results: sarifResults,
      },
    ],
  };
}

export function extractSitemapUrls(xmlText, origin, maxPages = 25) {
  const locMatches = String(xmlText || '').match(/<loc>\s*([^<\s]+)\s*<\/loc>/gi) || [];
  const urls = [];
  const seen = new Set();
  for (const m of locMatches) {
    const inner = m.replace(/<\/?loc>/gi, '').trim();
    try {
      const parsed = new URL(inner, origin);
      if ((parsed.protocol === 'http:' || parsed.protocol === 'https:') && !seen.has(parsed.href)) {
        seen.add(parsed.href);
        urls.push(parsed.href);
        if (urls.length >= maxPages) break;
      }
    } catch {
      // skip invalid loc
    }
  }
  return urls;
}

function renderBar(score, max, width = 18) {
  const ratio = max > 0 ? Math.max(0, Math.min(1, score / max)) : 0;
  const filled = Math.round(ratio * width);
  const empty = width - filled;
  const barColor = ratio >= 0.8 ? c.green : ratio >= 0.55 ? c.yellow : c.red;
  return `${barColor}${'█'.repeat(filled)}${c.dim}${'░'.repeat(empty)}${c.reset}`;
}

function formatTerminalReport(result) {
  const gradeColor =
    result.score >= 85 ? c.green : result.score >= 60 ? c.yellow : c.red;

  const lines = [
    '',
    `${c.bold}GEO-Audit Report${c.reset} ${c.dim}— ${result.url}${c.reset}`,
    '─'.repeat(68),
    `Overall Score: ${gradeColor}${c.bold}${result.score}/100 (Grade ${result.grade})${c.reset}   HTTP ${result.httpStatus}`,
    '',
    `${c.bold}Pillar Breakdown${c.reset}`,
  ];

  for (const pillar of Object.values(result.pillars)) {
    const label = pillar.label.padEnd(20);
    const pts = `${String(pillar.score).padStart(2)}/${String(pillar.max).padEnd(2)}`;
    lines.push(
      `  ${label} ${renderBar(pillar.score, pillar.max)} ${pts}  ${c.dim}${pillar.summary}${c.reset}`
    );
  }

  if (result.v2) {
    const waf = result.v2.wafProbe;
    const parity = result.v2.ssrParity;
    const cit = result.v2.citationReadiness;
    lines.push(
      '',
      `${c.bold}v2 Deep Diagnostics (CPU: ${result.v2.cpuMs}ms)${c.reset}`,
      `  WAF / Bot Challenge  ${waf.aiCrawlersLikelyBlocked ? `${c.red}BLOCKED${c.reset}` : `${c.green}CLEAR${c.reset}`}   ${c.dim}Vendor: ${waf.wafVendor} (Score ${waf.score}/100)${c.reset}`,
      `  SSR Parity Grade     ${parity.csrOnlyDetected ? `${c.red}${parity.parityGrade}${c.reset}` : `${c.green}${parity.parityGrade}${c.reset}`}   ${c.dim}Text/Script ratio: ${parity.textToScriptRatio} (${parity.wordCount} words)${c.reset}`,
      `  Citation Readiness   ${c.bold}${cit.overallCitationScore}/100${c.reset}   ${c.dim}First-100w: ${cit.first100Words.score}/100 | JSON-LD schemas: ${cit.jsonLd.matchedCoreSchemas.join(', ') || 'none'}${c.reset}`
    );
  }

  lines.push('', `${c.bold}AI Crawler Access Matrix${c.reset}`);
  for (const bot of result.bots) {
    const name = bot.name.padEnd(19);
    const roleTag = `[${bot.role === 'training' ? 'training' : 'search'}]`.padEnd(11);
    const badge = bot.allowed
      ? `${c.green}ALLOWED${c.reset}`
      : bot.role === 'training'
        ? `${c.blue}OPT-OUT${c.reset}`
        : `${c.red}BLOCKED${c.reset}`;
    lines.push(`  ${name} ${c.dim}${roleTag}${c.reset} ${badge}   ${c.dim}${bot.matchedRule}${c.reset}`);
  }

  lines.push('', `${c.bold}Prioritized Fixes (${result.fixes.length})${c.reset}`);
  if (result.fixes.length === 0) {
    lines.push(`  ${c.green}✓ No issues found — site is fully AI-search ready.${c.reset}`);
  } else {
    for (const fix of result.fixes) {
      const sevColor =
        fix.severity === 'critical'
          ? c.red
          : fix.severity === 'warning'
            ? c.yellow
            : c.blue;
      const sevTag = `[${fix.severity.toUpperCase()}]`.padEnd(10);
      lines.push(`  ${sevColor}${sevTag}${c.reset} ${c.bold}${fix.title}${c.reset} (+${fix.impact} pts)`);
      lines.push(`             ${c.dim}${fix.description}${c.reset}`);
    }
  }

  lines.push(
    '',
    `${c.dim}Tip: Run with --generate-llms ./llms.txt to export a spec-compliant draft, or --pro-key=<KEY> --sitemap for multi-page CI audits.${c.reset}`,
    ''
  );
  return lines.join('\n');
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }

  if (opts.help || !opts.url) {
    printHelp();
    process.exit(opts.help ? 0 : 2);
  }

  const requiresPro = opts.sitemap || Boolean(opts.sarifPath);
  if (requiresPro) {
    if (!opts.proKey) {
      console.error(
        'Error [PRO_LICENSE_REQUIRED]: --sitemap and --sarif require a Gumroad Pro license key (--pro-key=<KEY>). Get one at https://amosphere817.gumroad.com/l/geo-audit-pro'
      );
      process.exit(2);
    }
    const verified = await verifyLicenseKeyOrToken({ licenseKey: opts.proKey });
    if (!verified.valid) {
      console.error(`Error [${verified.code || 'INVALID_LICENSE'}]: ${verified.error}`);
      process.exit(1);
    }
  }

  const normalized = normalizeInputUrl(opts.url);

  if (opts.sitemap) {
    const parsedOrigin = new URL(normalized).origin;
    let urlsToAudit = [normalized];
    try {
      const sitemapRes = await safeFetch(`${parsedOrigin}/sitemap.xml`, {
        allowPrivate: opts.allowPrivate,
        maxBytes: 1048576,
      });
      if (sitemapRes.status >= 200 && sitemapRes.status < 300) {
        const extracted = extractSitemapUrls(sitemapRes.text, parsedOrigin, opts.maxPages);
        if (extracted.length > 0) {
          urlsToAudit = extracted;
        }
      }
    } catch {
      // Fallback to seed URL if sitemap fetch fails
    }

    const results = [];
    for (const u of urlsToAudit) {
      try {
        const r = await auditUrl(u, { allowPrivate: opts.allowPrivate });
        results.push(r);
      } catch (err) {
        results.push({ url: u, error: err?.message || 'Audit failed', score: 0, grade: 'F', fixes: [] });
      }
    }

    if (opts.sarifPath) {
      const sarifOut = path.resolve(process.cwd(), opts.sarifPath);
      await fs.mkdir(path.dirname(sarifOut), { recursive: true });
      await fs.writeFile(sarifOut, JSON.stringify(buildSarifReport(results), null, 2), 'utf8');
    }

    const avgScore =
      results.length > 0
        ? Math.round(results.reduce((acc, r) => acc + (r.score || 0), 0) / results.length)
        : 0;
    const summary = {
      auditedAt: new Date().toISOString(),
      totalUrls: results.length,
      averageScore: avgScore,
    };

    if (opts.format === 'csv') {
      console.log(formatBulkAsCsv(results));
    } else if (opts.format === 'markdown' || opts.format === 'md') {
      console.log(formatBulkAsMarkdown(summary, results));
    } else {
      console.log(JSON.stringify({ summary, results }, null, 2));
    }

    if (opts.minScore !== null && avgScore < opts.minScore) {
      console.error(
        `CI check failed: Sitemap average score ${avgScore}/100 is below --min-score ${opts.minScore}.`
      );
      process.exit(1);
    }
    return;
  }

  let result;
  try {
    result = await auditUrl(normalized, { allowPrivate: opts.allowPrivate });
  } catch (err) {
    if (err instanceof SsrfError || err instanceof FetchError) {
      console.error(`Error [${err.code}]: ${err.message}`);
    } else {
      console.error(`Error: ${err?.message || String(err)}`);
    }
    process.exit(1);
  }

  if (opts.generateLlms) {
    const outPath = path.resolve(process.cwd(), opts.generateLlms);
    await fs.mkdir(path.dirname(outPath), { recursive: true });
    await fs.writeFile(outPath, result.generatedLlmsTxt, 'utf8');
    if (!opts.json) {
      console.error(`Saved generated llms.txt to ${outPath}`);
    }
  }

  if (opts.sarifPath) {
    const sarifOut = path.resolve(process.cwd(), opts.sarifPath);
    await fs.mkdir(path.dirname(sarifOut), { recursive: true });
    await fs.writeFile(sarifOut, JSON.stringify(buildSarifReport([result]), null, 2), 'utf8');
  }

  if (opts.json || opts.format === 'json') {
    console.log(JSON.stringify(result, null, 2));
  } else if (opts.format === 'csv') {
    console.log(formatBulkAsCsv([result]));
  } else if (opts.format === 'markdown' || opts.format === 'md') {
    console.log(
      formatBulkAsMarkdown(
        { auditedAt: result.auditedAt, totalUrls: 1, averageScore: result.score },
        [result]
      )
    );
  } else {
    console.log(formatTerminalReport(result));
  }

  if (opts.minScore !== null && result.score < opts.minScore) {
    console.error(
      `CI check failed: GEO-Audit score ${result.score}/100 is below --min-score ${opts.minScore}.`
    );
    process.exit(1);
  }
}

const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith('geo-audit.mjs') ||
    process.argv[1].endsWith('ai-visibility-audit.mjs') ||
    process.argv[1].endsWith('ai-visibility-audit'));

if (isDirectRun) {
  main();
}

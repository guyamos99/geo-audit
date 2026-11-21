#!/usr/bin/env node
/**
 * GEO-Audit Free Open-Core CLI
 * Zero external dependencies — Node.js 20+/24 ESM.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { normalizeInputUrl, SsrfError, FetchError } from '../core/ssrf.mjs';
import { auditUrl } from '../core/analyzer.mjs';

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
${c.bold}GEO-Audit v1.0.0${c.reset} — Free AI Search Visibility & llms.txt Auditor

Usage:
  geo-audit <url> [options]

Options:
  --json                   Output raw JSON audit report to stdout
  --generate-llms <path>   Write generated llms.txt draft to <path>
  --min-score <0-100>      Exit with code 1 if score is below threshold (for CI)
  --allow-private          Allow localhost / private RFC 1918 targets (local dev/tests)
  -h, --help               Show this help message

Examples:
  geo-audit https://example.com
  geo-audit https://example.com --generate-llms ./public/llms.txt --min-score 80
  geo-audit http://127.0.0.1:3000 --allow-private --json
`);
}

function parseArgs(argv) {
  const opts = {
    url: '',
    json: false,
    generateLlms: '',
    minScore: null,
    allowPrivate: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--allow-private') {
      opts.allowPrivate = true;
    } else if (arg === '--generate-llms') {
      const next = argv[++i];
      if (!next) throw new Error('--generate-llms requires a file path.');
      opts.generateLlms = next;
    } else if (arg.startsWith('--generate-llms=')) {
      opts.generateLlms = arg.slice('--generate-llms='.length);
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
    `${c.dim}Tip: Run with --generate-llms ./llms.txt to export a spec-compliant draft.${c.reset}`,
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

  const normalized = normalizeInputUrl(opts.url);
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

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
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

main();

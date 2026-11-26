#!/usr/bin/env node
/**
 * GEO-Audit v2 MCP Server (Model Context Protocol — stdio & Streamable HTTP JSON-RPC 2.0)
 * Zero external dependencies. Ready for Official MCP Registry (server.json), Glama, and Claude Desktop / Cursor.
 */

import http from 'node:http';
import readline from 'node:readline';
import { auditUrl, auditPage } from '../../../core/analyzer.mjs';
import { evaluateAiBotsV2 } from '../../../core/robots_v2.mjs';
import { probeCloudflareAndWaf } from '../../../core/waf_probe.mjs';
import { checkSsrParity } from '../../../core/ssr_parity.mjs';
import { evaluateCitationReadiness } from '../../../core/citation_readiness.mjs';

export const MCP_SERVER_INFO = {
  name: 'io.github.guyamos99/geo-audit',
  version: '2.0.0',
};

export const MCP_TOOLS = [
  {
    name: 'audit_url_ai_visibility',
    description:
      'Run a full 100-point AI Search & Bot Accessibility Audit on a live public URL (checks robots.txt for OAI-SearchBot/Claude-SearchBot/PerplexityBot, Cloudflare/WAF challenges, SSR parity, JSON-LD, and citation readiness).',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: 'Public website URL to audit (e.g. https://example.com)',
        },
        allowPrivate: {
          type: 'boolean',
          description: 'Allow localhost/private URLs for local testing only',
        },
      },
      required: ['url'],
    },
  },
  {
    name: 'check_robots_txt_ai_bots',
    description:
      'Evaluate a robots.txt file content against 8 AI search and training crawlers (OAI-SearchBot, ChatGPT-User, Claude-SearchBot, ClaudeBot, PerplexityBot, GPTBot, Google-Extended, Applebot-Extended) per RFC 9309.',
    inputSchema: {
      type: 'object',
      properties: {
        robotsTxt: {
          type: 'string',
          description: 'Raw robots.txt content',
        },
        path: {
          type: 'string',
          description: 'URL path to test (default: /)',
        },
      },
      required: ['robotsTxt'],
    },
  },
  {
    name: 'analyze_html_ssr_and_citation',
    description:
      'Analyze raw HTML markup for JS-free SSR parity (text-to-script ratio, CSR SPA shells), Cloudflare/WAF challenge signatures, first-100-words answer density, and JSON-LD schema coverage.',
    inputSchema: {
      type: 'object',
      properties: {
        html: {
          type: 'string',
          description: 'Raw HTML document string',
        },
        url: {
          type: 'string',
          description: 'Canonical URL of the page (default: https://example.com/)',
        },
        httpStatus: {
          type: 'number',
          description: 'HTTP response status code (default: 200)',
        },
      },
      required: ['html'],
    },
  },
  {
    name: 'generate_ai_robots_txt_policy',
    description:
      'Generate a ready-to-deploy RFC 9309 robots.txt policy that allows live AI search citation bots while optionally opting out of foundation model training.',
    inputSchema: {
      type: 'object',
      properties: {
        siteOrigin: {
          type: 'string',
          description: 'Site origin (e.g. https://example.com)',
        },
        optOutTraining: {
          type: 'boolean',
          description: 'Block training crawlers (GPTBot, Google-Extended, Applebot-Extended) while allowing search citation bots',
        },
        disallowPaths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Private paths to disallow for all bots (e.g. ["/admin", "/api/private"])',
        },
      },
      required: ['siteOrigin'],
    },
  },
];

export async function handleMcpJsonRpc(requestMsg) {
  if (!requestMsg || typeof requestMsg !== 'object') {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid Request' },
    };
  }

  const { id, method, params = {} } = requestMsg;

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params.protocolVersion || '2024-11-05',
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: MCP_SERVER_INFO,
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: MCP_TOOLS,
      },
    };
  }

  if (method === 'tools/call') {
    const toolName = params.name;
    const args = params.arguments || {};

    try {
      if (toolName === 'audit_url_ai_visibility') {
        const report = await auditUrl(String(args.url || ''), {
          allowPrivate: Boolean(args.allowPrivate),
        });
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
            isError: false,
          },
        };
      }

      if (toolName === 'check_robots_txt_ai_bots') {
        const res = evaluateAiBotsV2(
          String(args.robotsTxt || ''),
          String(args.path || '/'),
          200,
          'text/plain'
        );
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
            isError: false,
          },
        };
      }

      if (toolName === 'analyze_html_ssr_and_citation') {
        const url = String(args.url || 'https://example.com/');
        const html = String(args.html || '');
        const status = Number(args.httpStatus || 200);
        const wafProbe = probeCloudflareAndWaf({ status, html });
        const ssrParity = checkSsrParity(html, url);
        const citationReadiness = evaluateCitationReadiness({ url, html });
        const pageReport = auditPage({ url, html, htmlStatus: status });
        delete pageReport._extracted;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    score: pageReport.score,
                    grade: pageReport.grade,
                    wafProbe,
                    ssrParity,
                    citationReadiness,
                    fixes: pageReport.fixes,
                  },
                  null,
                  2
                ),
              },
            ],
            isError: false,
          },
        };
      }

      if (toolName === 'generate_ai_robots_txt_policy') {
        const origin = String(args.siteOrigin || 'https://example.com').replace(/\/+$/, '');
        const optOut = args.optOutTraining !== false;
        const disallowPaths = Array.isArray(args.disallowPaths) ? args.disallowPaths : ['/admin/', '/api/internal/'];
        const lines = [
          '# AI Search & Citation Policy — Generated by GEO-Audit v2',
          'User-agent: OAI-SearchBot',
          'User-agent: ChatGPT-User',
          'User-agent: Claude-SearchBot',
          'User-agent: ClaudeBot',
          'User-agent: PerplexityBot',
          'Allow: /',
          ...disallowPaths.map((p) => `Disallow: ${p}`),
          '',
        ];
        if (optOut) {
          lines.push(
            '# Optional Foundation Model Training Opt-Out (Zero Citation Penalty)',
            'User-agent: GPTBot',
            'User-agent: Google-Extended',
            'User-agent: Applebot-Extended',
            'Disallow: /',
            ''
          );
        }
        lines.push(
          'User-agent: *',
          'Allow: /',
          ...disallowPaths.map((p) => `Disallow: ${p}`),
          '',
          `Sitemap: ${origin}/sitemap.xml`
        );
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: lines.join('\n') }],
            isError: false,
          },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `Error: ${err?.message || String(err)}` }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function createMcpHttpServer() {
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', server: MCP_SERVER_INFO }));
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Use POST for Streamable HTTP MCP JSON-RPC' }));
      return;
    }
    let body = '';
    for await (const chunk of req) {
      body += chunk;
    }
    let parsed;
    try {
      parsed = JSON.parse(body);
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
      return;
    }
    const response = await handleMcpJsonRpc(parsed);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response ?? { ok: true }));
  });
}

async function runCli() {
  const args = process.argv.slice(2);
  const httpIdx = args.indexOf('--http');
  if (httpIdx !== -1) {
    const portIdx = args.indexOf('--port');
    const port = portIdx !== -1 ? Number(args[portIdx + 1]) || 8788 : 8788;
    const server = createMcpHttpServer();
    server.listen(port, '127.0.0.1', () => {
      console.error(`GEO-Audit v2 MCP Streamable HTTP server listening on http://127.0.0.1:${port}`);
    });
    return;
  }

  const rl = readline.createInterface({
    input: process.stdin,
    terminal: false,
  });

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      const reply = await handleMcpJsonRpc(msg);
      if (reply !== null) {
        process.stdout.write(`${JSON.stringify(reply)}\n`);
      }
    } catch {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`
      );
    }
  });
}

const isDirect = process.argv[1] && process.argv[1].endsWith('index.mjs');
if (isDirect) {
  runCli();
}

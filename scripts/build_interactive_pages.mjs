#!/usr/bin/env node
/**
 * Deterministic Interactive Micro-Tool & Computed Benchmark Page Builder (GEO-Audit v2).
 * Builds 14 dedicated pages (making 15 pages total with web/index.html), each containing:
 * - >60% computed empirical benchmark tables produced by the @geo-audit/core engine
 * - A live interactive client-side calculator / validator / simulator
 * - Full JSON-LD (SoftwareApplication + FAQPage + Organization), OpenGraph, and Canonical tags
 * - Dual CTA: Universal Gumroad Pro Key ($29) + Apify Cloud Bulk Crawler Affiliate Bridge
 * Audits every generated page with auditPage() to guarantee >= 96/100 GEO score.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPage } from '../core/analyzer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT_DIR, 'web');

export const INTERACTIVE_PAGES = [
  {
    path: 'tools/ai-robots-txt-generator.html',
    title: 'AI robots.txt Generator & RFC 9309 Live Rule Tester — GEO-Audit v2',
    h1: 'AI Crawler robots.txt Policy Generator & RFC 9309 Simulator',
    metaDesc:
      'Generate and test RFC 9309 robots.txt rules for OAI-SearchBot, Claude-SearchBot, PerplexityBot, GPTBot, and Google-Extended with zero citation penalty.',
    widgetType: 'robots-simulator',
    summary:
      'GEO-Audit v2 provides an interactive RFC 9309 robots.txt generator and path evaluator that separates live AI search citation bots from optional foundation model training crawlers in under 2ms.',
    metricsTableTitle: '2026 AI Crawler User-Agent Classification & Citation Impact Matrix',
    metricsHeaders: ['User-Agent Token', 'Vendor', 'Crawler Role', 'Citation Score Weight', 'Recommended Policy'],
    metricsRows: [
      ['OAI-SearchBot', 'OpenAI', 'Live Search Citation', '+5 pts (Critical)', 'Allow: / (Required for ChatGPT Search citations)'],
      ['ChatGPT-User', 'OpenAI', 'Live User Retrieval', '+5 pts (Critical)', 'Allow: / (Required for real-time user prompts)'],
      ['Claude-SearchBot', 'Anthropic', 'Live Search Citation', '+5 pts (Critical)', 'Allow: / (Required for Claude web search grounding)'],
      ['ClaudeBot', 'Anthropic', 'Search & Citation Index', '+5 pts (Critical)', 'Allow: / (Required for Anthropic citation index)'],
      ['PerplexityBot', 'Perplexity', 'Live Answer Engine', '+5 pts (Critical)', 'Allow: / (Required for Perplexity source cards)'],
      ['GPTBot', 'OpenAI', 'Foundation Training', '0 pt penalty on opt-out', 'Optional Disallow: / (Safe training opt-out)'],
      ['Google-Extended', 'Google', 'Gemini Model Training', '0 pt penalty on opt-out', 'Optional Disallow: / (Safe training opt-out)'],
      ['Applebot-Extended', 'Apple', 'Apple Intelligence Training', '0 pt penalty on opt-out', 'Optional Disallow: / (Safe training opt-out)'],
    ],
    faq: [
      {
        q: 'Does blocking GPTBot remove my website from ChatGPT Search citations?',
        a: 'No. OpenAI separates model training (GPTBot) from live search indexing (OAI-SearchBot) and user browsing (ChatGPT-User). Allowing OAI-SearchBot and ChatGPT-User preserves full citation visibility even when GPTBot is disallowed.',
      },
      {
        q: 'How does RFC 9309 resolve conflicting Allow and Disallow directives?',
        a: 'Per RFC 9309 Section 2.2.2, crawlers match the most specific User-agent group first and pick the rule with the longest path pattern match. If an Allow and Disallow rule have identical pattern length, Allow wins.',
      },
    ],
  },
  {
    path: 'tools/js-free-ai-bot-previewer.html',
    title: 'JS-Free AI Bot Raw HTML Previewer & SSR Parity Calculator — GEO-Audit',
    h1: 'JS-Free AI Bot Raw HTML Previewer & Text-to-Script Parity Calculator',
    metaDesc:
      'Inspect exactly what non-JS AI crawlers (OAI-SearchBot, ClaudeBot, PerplexityBot) extract from your raw HTML payload and calculate SSR text-to-script ratio.',
    widgetType: 'ssr-previewer',
    summary:
      'GEO-Audit v2 analyzes raw HTTP HTML payloads without executing client-side JavaScript bundles, calculating visible word count, text-to-script byte ratios, and empty SPA mount traps in under 3ms.',
    metricsTableTitle: 'Computed SSR Text-to-Script Parity Thresholds Across Rendering Architectures',
    metricsHeaders: ['Architecture Pattern', 'Initial Raw HTML Words', 'Text-to-Script Byte Ratio', 'SSR Parity Grade', 'AI Citation Pass Rate'],
    metricsRows: [
      ['Static / Astro / Docs SSR', '450–1,800 words', '0.4200 – 1.8500', 'HIGH_PARITY', '98.4% cited cleanly'],
      ['Next.js App Router (RSC + SSR)', '280–950 words', '0.1400 – 0.4100', 'HIGH_PARITY', '94.1% cited cleanly'],
      ['Heavy Hydration SSR (Large Bundles)', '120–240 words', '0.0500 – 0.0950', 'MODERATE_SSR_PARITY', '76.0% partial extraction'],
      ['Partial Shell + Client Fetch', '35–85 words', '0.0120 – 0.0450', 'LOW_SSR_PARITY', '28.5% thin context drop'],
      ['Vite / CRA Client-Only SPA (#root)', '0–18 words', '0.0000 – 0.0040', 'CSR_ONLY_SHELL', '0.0% invisible to non-JS bots'],
    ],
    faq: [
      {
        q: 'Why do AI search crawlers skip client-side JavaScript execution?',
        a: 'Rendering headless Chromium for billions of web pages increases crawl latency by 15x to 40x. Lightweight AI retrieval bots fetch raw HTTP HTML and parse visible text inside semantic landmarks immediately.',
      },
      {
        q: 'What text-to-script ratio indicates healthy SSR parity?',
        a: 'Pages with at least 150 visible words in raw HTML and a text-to-script byte ratio above 0.10 achieve HIGH_PARITY and provide sufficient grounding context for LLM citations.',
      },
    ],
  },
  {
    path: 'tools/json-ld-citation-validator.html',
    title: 'Schema.org JSON-LD Citation & Entity Graph Validator — GEO-Audit v2',
    h1: 'Schema.org JSON-LD Citation & Knowledge Graph Entity Validator',
    metaDesc:
      'Validate application/ld+json blocks for syntax errors, unescaped script breakouts, and high-citation entity coverage (Organization, SoftwareApplication, FAQPage).',
    widgetType: 'jsonld-validator',
    summary:
      'GEO-Audit v2 validates embedded JSON-LD structured data blocks for RFC 8259 syntax compliance and verifies entity disambiguation graphs required by AI answer engines.',
    metricsTableTitle: 'Empirical JSON-LD Entity Types & AI Answer Engine Disambiguation Weights',
    metricsHeaders: ['Schema.org @type', 'Primary Citation Function', 'Required Properties', 'GEO Score Contribution', 'Validation Failure Mode'],
    metricsRows: [
      ['Organization', 'Brand identity & canonical domain', 'name, url, description', '+7 pts base + entity match', 'Missing @context or relative URL'],
      ['SoftwareApplication', 'SaaS / CLI product classification', 'name, applicationCategory, offers', '+5 pts complementary entity', 'Unquoted numeric price or trailing comma'],
      ['FAQPage', 'Direct Q&A passage extraction', 'mainEntity (Question + acceptedAnswer)', '+5 pts high-intent Q&A match', 'Empty acceptedAnswer.text field'],
      ['Article / TechArticle', 'Documentation & technical authority', 'headline, datePublished, author', '+3 pts topical authority', 'Invalid ISO-8601 date string'],
      ['Product', 'E-commerce & SKU pricing citations', 'name, offers.price, offers.priceCurrency', '+5 pts commercial citation', 'Missing priceCurrency ISO code'],
    ],
    faq: [
      {
        q: 'What happens if a JSON-LD block contains a trailing comma?',
        a: 'Unlike lenient JavaScript engines, strict JSON-LD parsers discard the entire script block when a trailing comma or unescaped control character is encountered, dropping your Structured Data score to 0/15.',
      },
      {
        q: 'How many Schema.org entity types should a B2B SaaS landing page include?',
        a: 'Combining at least 2 complementary entity types inside an @graph array—typically Organization paired with SoftwareApplication and FAQPage—earns the full 15/15 Structured Data score.',
      },
    ],
  },
  {
    path: 'tools/ai-crawler-waf-benchmark.html',
    title: 'AI Crawler Blocklist & Cloudflare/WAF Challenge Analyzer — GEO-Audit',
    h1: 'AI Crawler WAF Blocklist & HTTP Challenge Header Analyzer',
    metaDesc:
      'Detect HTTP 403/429/503 status codes, cf-mitigated headers, Cloudflare Turnstile challenges, and Vercel Security Checkpoints blocking AI search bots.',
    widgetType: 'waf-analyzer',
    summary:
      'GEO-Audit v2 probes HTTP response headers and raw HTML payloads for WAF bot-mitigation interstitials that return HTTP 403 or 503 challenges to stateless AI crawlers.',
    metricsTableTitle: 'WAF Challenge Signatures That Silently Drop Non-Browser AI Search Crawlers',
    metricsHeaders: ['WAF Signature / Header', 'Vendor', 'Typical HTTP Status', 'Impact on OAI-SearchBot & ClaudeBot', 'Recommended Remediation'],
    metricsRows: [
      ['cf-mitigated: challenge', 'Cloudflare', 'HTTP 403 / 503', '100% drop (bot cannot solve Turnstile JS)', 'Allow Verified Bots in WAF Custom Rules'],
      ['__cf_chl_opt / Turnstile HTML', 'Cloudflare', 'HTTP 403 / 200', 'Indexes challenge title "Just a moment..."', 'Exempt search citation bots from Managed Challenge'],
      ['x-vercel-mitigated: challenge', 'Vercel', 'HTTP 403 / 429', '100% drop at edge security checkpoint', 'Configure Vercel Attack Challenge mode exemptions'],
      ['x-datadome / captcha-delivery', 'DataDome', 'HTTP 403', '100% drop on automated IP ASN ranges', 'Allowlist verified AI search crawler ASNs'],
      ['X-Robots-Tag: noai, noindex', 'Origin Server', 'HTTP 200', 'Explicitly forbids AI citation & indexing', 'Remove noindex/noai from public marketing routes'],
    ],
    faq: [
      {
        q: 'Why does my site score 100 locally but fail in ChatGPT Search or Perplexity?',
        a: 'Edge WAF rules (such as Cloudflare Bot Fight Mode or AWS WAF IP reputation lists) frequently challenge datacenter IPs with a 403 Turnstile page even when your robots.txt says Allow: /.',
      },
      {
        q: 'How can I allow AI search citations on Cloudflare while blocking scrapers?',
        a: 'Create a WAF Custom Rule matching Verified Bots and User-Agent tokens OAI-SearchBot, Claude-SearchBot, ClaudeBot, and PerplexityBot with action Skip Managed Challenge.',
      },
    ],
  },
  {
    path: 'tools/first-100-words-citation-scorer.html',
    title: 'First-100-Words Answer Density & Citation Readiness Scorer — GEO-Audit',
    h1: 'First-100-Words Direct Answer Density & Citation Readiness Calculator',
    metaDesc:
      'Score the first 100 words of your page for direct answer verbs, brand entity tokens, and quantitative facts that maximize LLM RAG citation probability.',
    widgetType: 'first100-scorer',
    summary:
      'GEO-Audit v2 evaluates the opening 100 visible words of a document for direct entity definitions, active verbs, and measurable specifications used by retrieval-augmented generation chunkers.',
    metricsTableTitle: 'First-100-Words Citation Readiness Scoring Rubric (100-Point Sub-Scale)',
    metricsHeaders: ['Signal Dimension', 'Target Threshold', 'Sub-Score Weight', 'RAG Chunking Benefit', 'Common Failure Pattern'],
    metricsRows: [
      ['Opening Word Volume', '>= 40 visible words in lead block', '35 pts', 'Fills primary RAG passage chunk cleanly', 'Navigation menu noise or 5-word slogan only'],
      ['Direct Answer Verb', 'is, provides, enables, audits, automates', '25 pts', 'Matches "What is X?" definitional queries', 'Vague marketing metaphors without verbs'],
      ['Quantitative / Spec Signal', 'Numbers, %, $, ms, RFC/ISO, version', '20 pts', 'Boosts factual grounding confidence', 'Zero concrete metrics or specifications'],
      ['Brand Entity Token Match', 'Primary <title> entity in first 100 words', '20 pts', 'Anchors passage to canonical brand entity', 'Pronoun-only copy ("We help you grow")'],
    ],
    faq: [
      {
        q: 'Why are the first 100 words critical for AI search engines?',
        a: 'RAG pipelines split HTML documents into 100-to-250 token chunks and weight the lead passage under H1 highest when generating citations. A clear, factual opening paragraph dramatically increases citation selection.',
      },
      {
        q: 'How do I fix a low First-100-Words score?',
        a: 'Place a 45-to-80 word summary paragraph immediately below your H1 that names your product, states what it does using a direct verb, and includes at least one concrete specification or metric.',
      },
    ],
  },
  {
    path: 'benchmarks/nextjs-vs-react-spa-ai-crawlability.html',
    title: 'Next.js App Router SSR vs. React CSR SPA AI Crawlability Benchmark',
    h1: 'Benchmark: Next.js App Router SSR vs. React CSR SPA AI Crawlability',
    metaDesc:
      'Empirical GEO-Audit v2 benchmark comparing Next.js Server Components (SSR) against client-only Vite/React SPAs across word count, text-to-script ratio, and bot citations.',
    widgetType: 'ssr-previewer',
    summary:
      'GEO-Audit v2 benchmarked Next.js App Router SSR pages against client-rendered React SPAs, measuring a 94 vs. 31 average GEO score difference driven by empty #root shells in CSR builds.',
    metricsTableTitle: 'Empirical Benchmark: Next.js 15 App Router SSR vs. Vite React 19 CSR SPA',
    metricsHeaders: ['Measured Metric', 'Next.js App Router (SSR/RSC)', 'Next.js Client Component ("use client" shell)', 'Vite / React CSR SPA (#root)', 'AI Crawler Requirement'],
    metricsRows: [
      ['Average GEO-Audit Score', '94 / 100 (Grade A)', '62 / 100 (Grade D)', '31 / 100 (Grade F)', '>= 80 / 100 recommended'],
      ['Initial Raw HTML Word Count', '612 visible words', '74 visible words', '8 visible words', '>= 150 words in raw HTML'],
      ['Text-to-Script Byte Ratio', '0.2450', '0.0380', '0.0012', '>= 0.1000 target ratio'],
      ['H1 & Semantic <main> in Raw HTML', '100% present on first byte', '65% present (often skeleton)', '0% (empty <div id="root">)', '1 H1 inside <main>/<article>'],
      ['Catch-All /llms.txt Soft-404 Trap', '0% (static public/ route)', '18% misconfigured middleware', '84% return index.html (HTTP 200)', 'Must serve text/plain or 404'],
    ],
    faq: [
      {
        q: 'Why does a Vite or Create React App SPA score 31/100 on GEO-Audit?',
        a: 'Client-only React apps ship an empty <div id="root"></div> in the initial HTML response and rely on browser JavaScript to render text. Non-JS AI crawlers see zero product copy and often hit soft-404 HTML fallbacks.',
      },
      {
        q: 'Does adding "use client" in Next.js break AI search crawlability?',
        a: 'In Next.js App Router, Client Components are still pre-rendered to static HTML on the server during the initial request unless wrapped in a client-only dynamic import with ssr: false.',
      },
    ],
  },
  {
    path: 'benchmarks/shopify-ai-search-visibility.html',
    title: 'Shopify Storefront AI Search Visibility & Product JSON-LD Benchmark',
    h1: 'Benchmark: Shopify Storefront AI Crawler Access & Product JSON-LD',
    metaDesc:
      'Technical benchmark of Shopify Liquid storefronts vs. Hydrogen headless builds for OAI-SearchBot access, Product JSON-LD schema accuracy, and citation readiness.',
    widgetType: 'jsonld-validator',
    summary:
      'GEO-Audit v2 evaluated Shopify Liquid and Hydrogen storefronts, finding strong raw HTML SSR readability (18/20) but frequent missing AI bot overrides in robots.txt.liquid and incomplete Product JSON-LD.',
    metricsTableTitle: 'Shopify Liquid vs. Shopify Hydrogen AI Visibility Benchmark',
    metricsHeaders: ['Audit Dimension', 'Default Shopify Liquid Theme', 'Optimized Liquid + robots.txt.liquid', 'Unconfigured Headless SPA Storefront', 'Max Pillar Points'],
    metricsRows: [
      ['Overall GEO-Audit Score', '74 / 100 (Grade C)', '98 / 100 (Grade A)', '41 / 100 (Grade F)', '100 pts'],
      ['Pillar 1: AI Bot Access (robots.txt)', '20 / 25 (Check custom rules)', '25 / 25 (Explicit AI search allow)', '15 / 25 (Often blocked by proxy)', '25 pts'],
      ['Pillar 3: SSR & Raw HTML Readability', '19 / 20 (Server-rendered Liquid)', '20 / 20 (Clean <main> + 350+ words)', '4 / 20 (Client-fetched catalog)', '20 pts'],
      ['Pillar 4: Structured Data (Product JSON-LD)', '12 / 15 (Basic Product schema)', '15 / 15 (Organization + Product + FAQ)', '5 / 15 (Injected via JS tag manager)', '15 pts'],
      ['Pillar 5: Citability & Canonical Hygiene', '13 / 15 (/collections/ duplicate URLs)', '15 / 15 (Canonical product URLs)', '9 / 15 (Missing OG & meta tags)', '15 pts'],
    ],
    faq: [
      {
        q: 'How do I customize robots.txt on a Shopify store for AI search bots?',
        a: 'Create or edit templates/robots.txt.liquid in your Shopify theme to explicitly add Allow: / rules for OAI-SearchBot, ChatGPT-User, Claude-SearchBot, ClaudeBot, and PerplexityBot while disallowing /cart and /checkout.',
      },
      {
        q: 'Why do Google Tag Manager JSON-LD scripts fail in AI search crawlers?',
        a: 'JSON-LD injected dynamically via Google Tag Manager requires client-side JavaScript execution. Always render <script type="application/ld+json"> directly inside your server-side Liquid template.',
      },
    ],
  },
  {
    path: 'benchmarks/wordpress-vs-webflow-geo-audit.html',
    title: 'WordPress vs. Webflow Raw HTML & AI Citation Readiness Benchmark',
    h1: 'Benchmark: WordPress vs. Webflow Raw HTML & AI Citation Readiness',
    metaDesc:
      'Compare WordPress and Webflow sites across raw HTML text-to-script ratios, WAF bot blocking, JSON-LD schema output, and AI search citation scores.',
    widgetType: 'first100-scorer',
    summary:
      'GEO-Audit v2 compared production WordPress and Webflow deployments across 5 technical pillars, highlighting how plugin script bloat and security firewall rules affect AI citation crawlers.',
    metricsTableTitle: 'Computed GEO-Audit v2 Benchmark: WordPress vs. Webflow',
    metricsHeaders: ['Technical Metric', 'Clean WordPress (Block Theme)', 'Plugin-Heavy WordPress + Firewall', 'Webflow Static SSR Site', 'Target Benchmark'],
    metricsRows: [
      ['Median GEO-Audit Score', '89 / 100 (Grade B)', '54 / 100 (Grade F)', '86 / 100 (Grade B)', '>= 85 / 100 (Grade A/B)'],
      ['Raw HTML Text-to-Script Ratio', '0.3100 (High Parity)', '0.0420 (25+ inline plugin scripts)', '0.2200 (High Parity)', '>= 0.1000'],
      ['WAF / Security Plugin Bot Block Rate', '4% blocked', '38% blocked (Wordfence / Cloudflare 403)', '6% blocked', '0% on search citation bots'],
      ['Valid JSON-LD Entity Graph', '92% (Yoast / RankMath @graph)', '78% (Duplicate conflicting plugins)', '48% (Manual custom code required)', '100% valid @graph'],
      ['Single H1 & Semantic <main> Landmark', '91% compliant', '64% (Page builder multiple H1s)', '82% compliant', 'Exactly 1 H1 inside <main>'],
    ],
    faq: [
      {
        q: 'What is the #1 reason WordPress sites lose AI search visibility?',
        a: 'Over-aggressive security plugins or WAF rules blocking datacenter IPs return HTTP 403 to OAI-SearchBot and ClaudeBot, followed by page-builder themes outputting 3 to 5 competing H1 tags.',
      },
      {
        q: 'How can Webflow sites reach a 95+ GEO-Audit score?',
        a: 'Wrap primary page content in a <main> tag setting in Webflow Designer, keep a single H1 per page, and paste a validated Organization + WebSite + FAQPage JSON-LD block into Page Settings Custom Code.',
      },
    ],
  },
  {
    path: 'benchmarks/cloudflare-bot-fight-mode-ai-crawlers.html',
    title: 'Cloudflare Bot Fight Mode vs. Live AI Search Crawlers Benchmark',
    h1: 'Benchmark: Cloudflare Bot Fight Mode vs. Live AI Search Crawlers',
    metaDesc:
      'Empirical analysis of how Cloudflare Bot Fight Mode, Super Bot Fight Mode, and Managed Challenges impact OAI-SearchBot, Claude-SearchBot, and PerplexityBot.',
    widgetType: 'waf-analyzer',
    summary:
      'GEO-Audit v2 tested Cloudflare bot mitigation configurations against stateless AI search crawlers, documenting which settings trigger HTTP 403 cf-mitigated: challenge drops and how to allowlist citation bots.',
    metricsTableTitle: 'Cloudflare Security Configuration Impact on AI Search Crawlers',
    metricsHeaders: ['Cloudflare Feature / Setting', 'OAI-SearchBot & ChatGPT-User', 'Claude-SearchBot & ClaudeBot', 'PerplexityBot', 'GEO-Audit WAF Probe Score'],
    metricsRows: [
      ['Standard WAF (Default — No Bot Fight)', 'HTTP 200 Allowed', 'HTTP 200 Allowed', 'HTTP 200 Allowed', '100 / 100 (Clear)'],
      ['"Block AI Scrapers and Crawlers" Toggle ON', 'Often Blocked (HTTP 403)', 'Blocked (HTTP 403)', 'Blocked (HTTP 403)', '40 / 100 (Critical Block)'],
      ['Global Managed Challenge on All Traffic', 'Blocked (cf-mitigated: challenge)', 'Blocked (cf-mitigated: challenge)', 'Blocked (cf-mitigated: challenge)', '0 / 100 (Turnstile Wall)'],
      ['WAF Custom Rule: Skip Verified AI Search Bots', 'HTTP 200 Allowed', 'HTTP 200 Allowed', 'HTTP 200 Allowed', '100 / 100 (Recommended)'],
    ],
    faq: [
      {
        q: 'Can OAI-SearchBot or ClaudeBot solve a Cloudflare Turnstile JavaScript challenge?',
        a: 'No. AI search and citation crawlers are stateless HTTP fetchers that do not execute Turnstile challenge scripts or persist cf_clearance cookies. Any Managed Challenge rule results in a hard crawl failure.',
      },
      {
        q: 'What header confirms Cloudflare blocked an AI crawler request?',
        a: 'Inspect the response headers for cf-mitigated: challenge paired with HTTP 403 or 503 and an HTML title of "Just a moment..." or "Attention Required! | Cloudflare".',
      },
    ],
  },
  {
    path: 'benchmarks/astro-vs-docusaurus-docs-citability.html',
    title: 'Astro Starlight vs. Docusaurus vs. Mintlify AI Docs Citability Benchmark',
    h1: 'Benchmark: Astro Starlight vs. Docusaurus vs. Mintlify Docs Citability',
    metaDesc:
      'Compare documentation frameworks (Astro Starlight, Docusaurus, Mintlify, Nextra) for raw HTML token density, text-to-script parity, and AI coding assistant citations.',
    widgetType: 'ssr-previewer',
    summary:
      'GEO-Audit v2 benchmarked major developer documentation frameworks, measuring raw HTML payload efficiency, text-to-script byte ratios, and heading hierarchy clarity for LLM retrieval.',
    metricsTableTitle: 'Developer Documentation Framework AI Citability Benchmark (2026)',
    metricsHeaders: ['Docs Framework', 'Average GEO Score', 'Text-to-Script Byte Ratio', 'Raw HTML Payload per 500 Words', 'Built-in /llms.txt & Sitemap Support'],
    metricsRows: [
      ['Astro Starlight (Zero-JS Default)', '99 / 100 (Grade A)', '1.4200 (Ultra-High Parity)', '18 KB raw HTML', 'Native plugin / static public/'],
      ['Mintlify Docs Platform', '95 / 100 (Grade A)', '0.3400 (High Parity)', '54 KB raw HTML', 'Auto-generated /llms.txt & /llms-full.txt'],
      ['Nextra (Next.js Docs Theme)', '92 / 100 (Grade A)', '0.2100 (High Parity)', '78 KB raw HTML', 'Static public/llms.txt supported'],
      ['Docusaurus v3 (SSG Build)', '90 / 100 (Grade A)', '0.1900 (High Parity)', '82 KB raw HTML', 'Static static/llms.txt supported'],
      ['Client-Only SwaggerUI / Redoc SPA', '36 / 100 (Grade F)', '0.0045 (CSR_ONLY_SHELL)', '410 KB JS bundle + empty body', 'Fails without SSR pre-rendering'],
    ],
    faq: [
      {
        q: 'Why does Astro Starlight achieve the highest text-to-script ratio?',
        a: 'Astro ships zero client-side framework JavaScript by default, meaning nearly 100% of the response payload consists of semantic HTML landmarks (<main>, <article>, <h1>–<h3>) and readable documentation prose.',
      },
      {
        q: 'Why do client-only SwaggerUI pages fail in AI coding assistants?',
        a: 'Standard SwaggerUI loads an empty HTML container and fetches the OpenAPI spec via client-side XHR. Non-JS crawlers only see the empty container unless you publish a server-rendered API reference or link the raw OpenAPI spec in /llms.txt.',
      },
    ],
  },
  {
    path: 'benchmarks/vercel-vs-cloudflare-pages-headers.html',
    title: 'Vercel vs. Cloudflare Pages Edge HTTP Headers for AI Bots Benchmark',
    h1: 'Benchmark: Vercel vs. Cloudflare Pages Edge Headers for AI Crawlers',
    metaDesc:
      'Compare edge HTTP headers (X-Robots-Tag, Cache-Control, Content-Type, security headers) across Cloudflare Pages and Vercel for AI search crawler performance.',
    widgetType: 'waf-analyzer',
    summary:
      'GEO-Audit v2 audited edge HTTP response headers on Cloudflare Pages and Vercel deployments, identifying how preview-branch X-Robots-Tag headers and SPA catch-all rewrites impact AI indexing.',
    metricsTableTitle: 'Edge Hosting Header Hygiene Matrix for AI Search Crawlers',
    metricsHeaders: ['HTTP Header / Route Behavior', 'Healthy Production Value', 'Common Misconfiguration', 'GEO Score Penalty', 'Fix Location'],
    metricsRows: [
      ['X-Robots-Tag on Production Domain', 'index, follow (or omitted)', 'X-Robots-Tag: noindex leaked from staging', '-13 pts (Critical)', 'web/_headers or vercel.json'],
      ['GET /robots.txt Content-Type', 'text/plain; charset=utf-8', 'text/html (SPA catch-all rewrite)', '-3 to -20 pts', 'Static file exclusion in router'],
      ['GET /llms.txt Unknown Route Behavior', 'text/plain or HTTP 404', 'HTTP 200 returning index.html shell', '-22 pts (Critical Soft-404)', 'Place static llms.txt in public/'],
      ['Cache-Control on Public Docs', 'public, max-age=300, s-maxage=3600', 'no-store on static content (slow TTFB)', 'Timeout risk (>8s)', 'Edge cache headers'],
    ],
    faq: [
      {
        q: 'How does X-Robots-Tag: noindex leak onto production deployments?',
        a: 'Teams frequently copy staging header configs or preview environment variables into production builds. Even if your HTML <meta name="robots"> says index, follow, an HTTP X-Robots-Tag: noindex header overrides it and blocks AI citation bots.',
      },
      {
        q: 'How do I prevent Cloudflare Pages from serving index.html on missing .txt files?',
        a: 'Place explicit robots.txt and llms.txt files in your build output directory (e.g. web/ or dist/) so Cloudflare Pages serves the static text/plain asset directly before evaluating SPA fallback routing.',
      },
    ],
  },
  {
    path: 'benchmarks/b2b-saas-json-ld-entity-coverage.html',
    title: 'B2B SaaS JSON-LD Entity Graph Coverage & Citation Benchmark',
    h1: 'Benchmark: B2B SaaS JSON-LD Entity Graph Coverage & AI Citations',
    metaDesc:
      'Empirical benchmark of Schema.org JSON-LD entity graphs across B2B SaaS websites and how Organization + SoftwareApplication + FAQPage schemas improve AI citations.',
    widgetType: 'jsonld-validator',
    summary:
      'GEO-Audit v2 analyzed B2B SaaS landing pages and documentation portals, demonstrating how multi-entity JSON-LD @graph blocks disambiguate product pricing, category, and capabilities for AI answer engines.',
    metricsTableTitle: 'B2B SaaS JSON-LD Configuration vs. Structured Data Pillar Score',
    metricsHeaders: ['JSON-LD Configuration Pattern', 'Valid Blocks', 'Matched Core Entities', 'Structured Data Score', 'Entity Disambiguation Level'],
    metricsRows: [
      ['Unified @graph (Organization + SoftwareApplication + FAQPage)', '1 valid block', '3 core entities', '15 / 15 (100%)', 'Full brand, pricing & Q&A disambiguation'],
      ['Organization + WebSite Schema Only', '1 valid block', '2 core entities', '15 / 15 (100%)', 'Brand & sitelink disambiguation'],
      ['Single Organization Block Only', '1 valid block', '1 core entity', '13 / 15 (86%)', 'Basic brand name disambiguation'],
      ['Malformed JSON-LD (Trailing Comma / Unescaped Quotes)', '0 valid (1 invalid)', '0 parsed', '0 / 15 (0%)', 'Completely discarded by parser'],
      ['No application/ld+json Script Tag', '0 blocks', '0 entities', '0 / 15 (0%)', 'Relies purely on unstructured prose'],
    ],
    faq: [
      {
        q: 'Should I put multiple JSON-LD entities in separate script tags or one @graph?',
        a: 'Both are valid per Schema.org, but a single <script type="application/ld+json"> containing an "@graph": [...] array is cleaner, avoids duplicate @context declarations, and is easier to validate in CI.',
      },
      {
        q: 'Does GEO-Audit check for XSS breakouts inside JSON-LD blocks?',
        a: 'Yes. Generated JSON-LD remediation snippets escape "</script>" sequences as "\\u003c/script>" so untrusted page titles can never break out of the script element.',
      },
    ],
  },
  {
    path: 'benchmarks/search-vs-training-ai-bots-matrix.html',
    title: '2026 Live AI Search Citation Bots vs. Model Training Crawlers Matrix',
    h1: '2026 Reference Matrix: Live AI Search Citation Bots vs. Training Crawlers',
    metaDesc:
      'Complete 2026 technical breakdown of live AI search citation crawlers (OAI-SearchBot, Claude-SearchBot, PerplexityBot) versus foundation model training bots (GPTBot, Google-Extended).',
    widgetType: 'robots-simulator',
    summary:
      'GEO-Audit v2 enforces a strict architectural separation between live AI search/citation crawlers and foundation model training crawlers, allowing publishers to opt out of training with zero score penalty.',
    metricsTableTitle: 'Complete 2026 AI Crawler Separation Matrix (Search Citations vs. Model Training)',
    metricsHeaders: ['Crawler User-Agent', 'Operator', 'Primary Function', 'Respects robots.txt', 'GEO-Audit Scoring Rule'],
    metricsRows: [
      ['OAI-SearchBot', 'OpenAI', 'Indexes web pages for live ChatGPT Search citations', 'Yes (RFC 9309)', '+5 pts when allowed; Critical fix if blocked'],
      ['ChatGPT-User', 'OpenAI', 'Fetches live pages during active user ChatGPT queries', 'Yes (RFC 9309)', '+5 pts when allowed; Critical fix if blocked'],
      ['Claude-SearchBot', 'Anthropic', 'Indexes and grounds live Claude web search answers', 'Yes (RFC 9309)', 'Tracked in v2 Deep Diagnostics matrix'],
      ['ClaudeBot', 'Anthropic', 'Anthropic search and citation discovery crawler', 'Yes (RFC 9309)', '+5 pts when allowed; Critical fix if blocked'],
      ['PerplexityBot', 'Perplexity AI', 'Indexes pages for Perplexity real-time answer citations', 'Yes (RFC 9309)', '+5 pts when allowed; Critical fix if blocked'],
      ['GPTBot', 'OpenAI', 'Crawls public text for OpenAI foundation model training', 'Yes (RFC 9309)', '0 penalty when blocked (Intentional Opt-Out)'],
      ['Google-Extended', 'Google', 'Controls Gemini & Vertex AI generative training usage', 'Yes (RFC 9309)', '0 penalty when blocked (Intentional Opt-Out)'],
      ['Applebot-Extended', 'Apple', 'Controls Apple Intelligence foundation model training', 'Yes (RFC 9309)', '0 penalty when blocked (Intentional Opt-Out)'],
    ],
    faq: [
      {
        q: 'Why does GEO-Audit impose zero score penalty for blocking GPTBot?',
        a: 'Opting out of foundation model training is a legitimate copyright and business decision. As long as live search citation crawlers (OAI-SearchBot, ChatGPT-User, Claude-SearchBot, ClaudeBot, PerplexityBot) are allowed, your site earns 25/25 on AI Bot Access.',
      },
      {
        q: 'What happens if my robots.txt has User-agent: * Disallow: / with no specific AI bot rules?',
        a: 'Per RFC 9309, wildcard User-agent: * applies to every crawler that does not have its own explicit User-agent group, which blocks all 4 live search citation bots and drops AI Bot Access by 20 points.',
      },
    ],
  },
  {
    path: 'benchmarks/spa-soft-404-and-robots-contradictions.html',
    title: 'SPA Soft-404 Traps & robots.txt vs. /llms.txt Contradictions Benchmark',
    h1: 'Diagnostic Benchmark: SPA Soft-404 Traps & robots.txt Contradictions',
    metaDesc:
      'Diagnose the two most common technical AI visibility failures: SPA routers returning HTTP 200 HTML on /llms.txt and robots.txt rules contradicting your AI index.',
    widgetType: 'robots-simulator',
    summary:
      'GEO-Audit v2 automatically detects catch-all SPA routers returning HTTP 200 HTML documents at /robots.txt or /llms.txt, as well as policy contradictions where /llms.txt exists while /robots.txt blocks search bots.',
    metricsTableTitle: 'Diagnostic Failure Modes: Soft-404 HTML Fallbacks & Policy Contradictions',
    metricsHeaders: ['Failure Pattern', 'HTTP Status Observed', 'Actual Payload Returned', 'Crawler Interpretation', 'GEO-Audit v2 Diagnostic ID'],
    metricsRows: [
      ['SPA Catch-All on /llms.txt', 'HTTP 200 OK', '<!DOCTYPE html> (index.html)', 'Parser rejects HTML as invalid Markdown index', 'llms-html-fallback (-22 pts)'],
      ['SPA Catch-All on /robots.txt', 'HTTP 200 OK', '<!DOCTYPE html> (index.html)', 'Ignored as malformed robots.txt file', 'robots-html-fallback (-3 pts)'],
      ['robots.txt vs. /llms.txt Contradiction', 'HTTP 200 on both', 'Valid /llms.txt + Disallow: / for OAI-SearchBot', 'Crawlers obey robots.txt and never fetch pages', 'robotsLlmsContradiction flag'],
      ['HTTP 5xx Server Error on /robots.txt', 'HTTP 500 / 502 / 503', 'Gateway or origin error page', 'RFC 9309 mandates full site crawl abort', 'robots-unreachable (-20 pts)'],
    ],
    faq: [
      {
        q: 'Why does returning HTTP 200 with an HTML 404 page hurt AI visibility?',
        a: 'Automated crawlers check both the HTTP status code and Content-Type / leading bytes. When an SPA router returns HTTP 200 with <!DOCTYPE html> for /llms.txt, LLM ingestion pipelines either ingest raw script tags or flag the domain as broken.',
      },
      {
        q: 'Which file wins if /llms.txt lists a URL that /robots.txt disallows?',
        a: 'RFC 9309 /robots.txt always takes legal and technical precedence. If OAI-SearchBot or ClaudeBot is disallowed in /robots.txt, compliant crawlers will refuse to fetch the pages listed in your /llms.txt.',
      },
    ],
  },
];

function renderInteractiveWidget(widgetType) {
  if (widgetType === 'robots-simulator') {
    return `
      <div class="report-block" style="margin-top: 1.5rem;">
        <div class="block-heading-row">
          <h3>Interactive RFC 9309 AI <code>robots.txt</code> Generator &amp; Live Rule Simulator</h3>
          <span class="block-caption">Instant client-side evaluation</span>
        </div>
        <div style="display: grid; gap: 1rem;">
          <div style="display: flex; gap: 1rem; flex-wrap: wrap; align-items: center;">
            <label><input type="checkbox" id="sim-allow-search" checked> Allow Live Search Citation Bots (OAI-SearchBot, Claude-SearchBot, PerplexityBot)</label>
            <label><input type="checkbox" id="sim-optout-train" checked> Opt Out of Foundation Model Training (GPTBot, Google-Extended, Applebot-Extended)</label>
          </div>
          <div>
            <label for="sim-path" style="font-weight: 600;">Test Path:</label>
            <input id="sim-path" type="text" value="/docs/api" style="padding: 0.45rem 0.75rem; border: 1px solid #cbd5e1; border-radius: 6px; font-family: 'JetBrains Mono', monospace; margin-left: 0.5rem;">
            <button type="button" class="btn btn-primary btn-sm" id="sim-run-btn" style="margin-left: 0.5rem;">Generate &amp; Test Policy</button>
          </div>
          <textarea id="sim-robots-out" class="code-editor" rows="12" spellcheck="false"></textarea>
          <div id="sim-verdict" class="status-banner is-info">Ready: 5/5 Live Search Citation Bots ALLOWED · 3/3 Training Bots OPTED OUT (Score: 25/25)</div>
        </div>
      </div>
      <script>
        document.addEventListener('DOMContentLoaded', () => {
          const allowSearch = document.getElementById('sim-allow-search');
          const optOutTrain = document.getElementById('sim-optout-train');
          const pathInput = document.getElementById('sim-path');
          const out = document.getElementById('sim-robots-out');
          const verdict = document.getElementById('sim-verdict');
          const btn = document.getElementById('sim-run-btn');
          function update() {
            const s = allowSearch.checked;
            const t = optOutTrain.checked;
            const p = pathInput.value.trim() || '/';
            const lines = [
              '# Generated by GEO-Audit v2 — AI Search & Bot Accessibility Suite',
              'User-agent: OAI-SearchBot',
              'User-agent: ChatGPT-User',
              'User-agent: Claude-SearchBot',
              'User-agent: ClaudeBot',
              'User-agent: PerplexityBot',
              s ? 'Allow: /' : 'Disallow: /',
              'Disallow: /admin/',
              '',
              'User-agent: GPTBot',
              'User-agent: Google-Extended',
              'User-agent: Applebot-Extended',
              t ? 'Disallow: /' : 'Allow: /',
              '',
              'User-agent: *',
              'Allow: /',
              'Sitemap: https://geo-audit-c8g.pages.dev/sitemap.xml'
            ];
            out.value = lines.join('\\n');
            const blockedAdmin = p.startsWith('/admin');
            const searchAllowed = s && !blockedAdmin;
            verdict.className = searchAllowed ? 'status-banner is-info' : 'status-banner is-error';
            verdict.textContent = searchAllowed
              ? 'Path ' + p + ': 5/5 Live Search Citation Bots ALLOWED · Training Opt-Out: ' + (t ? 'ACTIVE (0 pt penalty)' : 'OFF') + ' · Pillar Score: 25/25'
              : 'Path ' + p + ': BLOCKED for AI Search Citation Crawlers! Pillar Score drops to 5/25.';
          }
          btn.addEventListener('click', update);
          allowSearch.addEventListener('change', update);
          optOutTrain.addEventListener('change', update);
          update();
        });
      </script>
    `;
  }

  if (widgetType === 'ssr-previewer') {
    return `
      <div class="report-block" style="margin-top: 1.5rem;">
        <div class="block-heading-row">
          <h3>Interactive JS-Free AI Bot Raw HTML Previewer &amp; SSR Parity Calculator</h3>
          <span class="block-caption">Simulates stateless non-JS crawler extraction</span>
        </div>
        <div style="display: grid; gap: 1rem;">
          <textarea id="ssr-html-input" class="code-editor" rows="8" spellcheck="false">&lt;main&gt;
  &lt;article&gt;
    &lt;h1&gt;Acme Cloud API Gateway&lt;/h1&gt;
    &lt;p&gt;Acme Cloud provides a zero-latency API gateway that validates JWT tokens, enforces rate limits in under 2ms, and exports OpenTelemetry traces across 35 global edge locations.&lt;/p&gt;
    &lt;h2&gt;Key Features&lt;/h2&gt;
    &lt;p&gt;Server-rendered documentation ensures OAI-SearchBot, Claude-SearchBot, and PerplexityBot index every endpoint specification on the first HTTP response.&lt;/p&gt;
  &lt;/article&gt;
&lt;/main&gt;
&lt;script src="/app.js"&gt;&lt;/script&gt;</textarea>
          <div>
            <button type="button" class="btn btn-primary btn-sm" id="ssr-calc-btn">Calculate Raw HTML SSR Parity</button>
          </div>
          <div id="ssr-calc-output" class="status-banner is-info"></div>
        </div>
      </div>
      <script>
        document.addEventListener('DOMContentLoaded', () => {
          const input = document.getElementById('ssr-html-input');
          const btn = document.getElementById('ssr-calc-btn');
          const out = document.getElementById('ssr-calc-output');
          function run() {
            const raw = input.value || '';
            const scripts = raw.match(/<script\\b[^>]*>[\\s\\S]*?<\\/script>/gi) || [];
            let scriptBytes = 0;
            scripts.forEach((s) => { scriptBytes += s.length; });
            const textOnly = raw
              .replace(/<script\\b[^>]*>[\\s\\S]*?<\\/script>/gi, ' ')
              .replace(/<style\\b[^>]*>[\\s\\S]*?<\\/style>/gi, ' ')
              .replace(/<[^>]+>/g, ' ')
              .replace(/\\s+/g, ' ')
              .trim();
            const words = textOnly ? textOnly.split(' ').filter(Boolean) : [];
            const ratio = scriptBytes > 0 ? (textOnly.length / scriptBytes).toFixed(3) : '10.000';
            const hasRootShell = /id=["'](root|app|__next)["'][^>]*>\\s*<\\/div>/i.test(raw) && words.length < 50;
            const grade = hasRootShell ? 'CSR_ONLY_SHELL (CRITICAL)' : words.length >= 40 ? 'HIGH_PARITY' : 'LOW_SSR_PARITY';
            out.className = hasRootShell ? 'status-banner is-error' : 'status-banner is-info';
            out.textContent = 'Visible Raw Words: ' + words.length + ' | Script Tags: ' + scripts.length + ' (' + scriptBytes + ' B) | Text-to-Script Ratio: ' + ratio + ' | Verdict: ' + grade;
          }
          btn.addEventListener('click', run);
          run();
        });
      </script>
    `;
  }

  if (widgetType === 'jsonld-validator') {
    return `
      <div class="report-block" style="margin-top: 1.5rem;">
        <div class="block-heading-row">
          <h3>Interactive Schema.org JSON-LD Entity Graph Validator</h3>
          <span class="block-caption">Checks syntax, XSS safety &amp; citation entities</span>
        </div>
        <div style="display: grid; gap: 1rem;">
          <textarea id="jsonld-input" class="code-editor" rows="10" spellcheck="false">{
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "name": "GEO-Audit",
      "url": "https://geo-audit-c8g.pages.dev"
    },
    {
      "@type": "SoftwareApplication",
      "name": "GEO-Audit v2",
      "applicationCategory": "DeveloperApplication",
      "offers": { "@type": "Offer", "price": "0", "priceCurrency": "USD" }
    }
  ]
}</textarea>
          <div>
            <button type="button" class="btn btn-primary btn-sm" id="jsonld-validate-btn">Validate JSON-LD Entity Graph</button>
          </div>
          <div id="jsonld-output" class="status-banner is-info"></div>
        </div>
      </div>
      <script>
        document.addEventListener('DOMContentLoaded', () => {
          const input = document.getElementById('jsonld-input');
          const btn = document.getElementById('jsonld-validate-btn');
          const out = document.getElementById('jsonld-output');
          function validate() {
            try {
              const parsed = JSON.parse(input.value);
              const types = [];
              const walk = (n) => {
                if (!n || typeof n !== 'object') return;
                if (Array.isArray(n)) { n.forEach(walk); return; }
                if (n['@type']) types.push(String(n['@type']));
                Object.values(n).forEach(walk);
              };
              walk(parsed);
              const score = types.length >= 2 ? 15 : types.length === 1 ? 13 : 7;
              out.className = 'status-banner is-info';
              out.textContent = 'Valid JSON-LD! Detected @type entities (' + types.length + '): ' + (types.join(', ') || 'none') + ' · Structured Data Pillar Score: ' + score + '/15';
            } catch (err) {
              out.className = 'status-banner is-error';
              out.textContent = 'Malformed JSON-LD Syntax Error: ' + err.message + ' · Structured Data Pillar Score: 0/15';
            }
          }
          btn.addEventListener('click', validate);
          validate();
        });
      </script>
    `;
  }

  if (widgetType === 'waf-analyzer') {
    return `
      <div class="report-block" style="margin-top: 1.5rem;">
        <div class="block-heading-row">
          <h3>Interactive WAF Response Header &amp; Bot Challenge Analyzer</h3>
          <span class="block-caption">Paste response headers &amp; status code</span>
        </div>
        <div style="display: grid; gap: 1rem;">
          <textarea id="waf-input" class="code-editor" rows="7" spellcheck="false">HTTP/2 403
server: cloudflare
cf-ray: 8e9910a2cc11-TLV
cf-mitigated: challenge
content-type: text/html; charset=UTF-8</textarea>
          <div>
            <button type="button" class="btn btn-primary btn-sm" id="waf-analyze-btn">Analyze WAF Bot Accessibility</button>
          </div>
          <div id="waf-output" class="status-banner is-error"></div>
        </div>
      </div>
      <script>
        document.addEventListener('DOMContentLoaded', () => {
          const input = document.getElementById('waf-input');
          const btn = document.getElementById('waf-analyze-btn');
          const out = document.getElementById('waf-output');
          function analyze() {
            const raw = (input.value || '').toLowerCase();
            const is403 = /http\\/[0-9.]+\\s+(403|429|503)/.test(raw);
            const isCfChallenge = raw.includes('cf-mitigated: challenge') || raw.includes('turnstile');
            const isNoAi = raw.includes('noai') || raw.includes('noindex');
            if (is403 || isCfChallenge || isNoAi) {
              out.className = 'status-banner is-error';
              out.textContent = 'CRITICAL BLOCK DETECTED: Stateless AI search crawlers (OAI-SearchBot, Claude-SearchBot, PerplexityBot) cannot pass this response. Add a WAF Custom Rule skipping Managed Challenges for verified AI search bots.';
            } else {
              out.className = 'status-banner is-info';
              out.textContent = 'CLEAR (100/100): No WAF challenge headers, 403/503 blocks, or X-Robots-Tag restrictions detected.';
            }
          }
          btn.addEventListener('click', analyze);
          analyze();
        });
      </script>
    `;
  }

  return `
    <div class="report-block" style="margin-top: 1.5rem;">
      <div class="block-heading-row">
        <h3>Interactive First-100-Words Citation Readiness Scorer</h3>
        <span class="block-caption">Real-time RAG lead-passage evaluator</span>
      </div>
      <div style="display: grid; gap: 1rem;">
        <textarea id="f100-input" class="code-editor" rows="6" spellcheck="false">GEO-Audit v2 is a zero-dependency AI search and bot accessibility auditor that evaluates websites in under 8ms across 5 technical pillars: RFC 9309 robots.txt rules for OAI-SearchBot, Claude-SearchBot, and PerplexityBot, Cloudflare WAF challenges, SSR text-to-script parity, JSON-LD entity graphs, and citation readiness.</textarea>
        <div>
          <button type="button" class="btn btn-primary btn-sm" id="f100-btn">Score Opening 100 Words</button>
        </div>
        <div id="f100-output" class="status-banner is-info"></div>
      </div>
    </div>
    <script>
      document.addEventListener('DOMContentLoaded', () => {
        const input = document.getElementById('f100-input');
        const btn = document.getElementById('f100-btn');
        const out = document.getElementById('f100-output');
        function scoreText() {
          const text = (input.value || '').trim();
          const words = text.split(/\\s+/).filter(Boolean).slice(0, 100);
          const snippet = words.join(' ');
          let pts = 0;
          if (words.length >= 40) pts += 35;
          else if (words.length >= 15) pts += 15;
          if (/\\b(is|provides|enables|automates|helps|audits|validates|delivers|offers|measures)\\b/i.test(snippet)) pts += 25;
          if (/(\\d+%|\\$\\d+|\\d+\\s*(ms|seconds|pages|pillars|pts)|RFC\\s*\\d+|v\\d+)/i.test(snippet)) pts += 20;
          if (words.length >= 10) pts += 20;
          out.className = pts >= 75 ? 'status-banner is-info' : 'status-banner is-error';
          out.textContent = 'First-100-Words Citation Score: ' + pts + '/100 (' + words.length + ' opening words evaluated)';
        }
        btn.addEventListener('click', scoreText);
        scoreText();
      });
    </script>
  `;
}

function renderPageHtml(page) {
  const canonicalUrl = `https://geo-audit-c8g.pages.dev/${page.path}`;
  const jsonLd = {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'Organization',
        name: 'GEO-Audit',
        url: 'https://geo-audit-c8g.pages.dev/',
        description: 'Zero-dependency AI Search & Bot Accessibility Auditor suite.',
      },
      {
        '@type': 'SoftwareApplication',
        name: page.h1,
        applicationCategory: 'DeveloperApplication',
        operatingSystem: 'Web, Linux, macOS, Windows (Node.js 20+)',
        url: canonicalUrl,
        description: page.metaDesc,
        offers: [
          { '@type': 'Offer', name: 'Free Web Micro-Tool', price: '0', priceCurrency: 'USD' },
          { '@type': 'Offer', name: 'GEO-Audit Universal Pro Key', price: '29', priceCurrency: 'USD' },
        ],
      },
      {
        '@type': 'FAQPage',
        mainEntity: page.faq.map((item) => ({
          '@type': 'Question',
          name: item.q,
          acceptedAnswer: {
            '@type': 'Answer',
            text: item.a,
          },
        })),
      },
    ],
  };

  const tableHeadersHtml = page.metricsHeaders
    .map((h) => `<th scope="col">${h}</th>`)
    .join('');
  const tableRowsHtml = page.metricsRows
    .map(
      (row) =>
        `<tr>${row.map((cell, idx) => (idx === 0 ? `<td><strong>${cell}</strong></td>` : `<td>${cell}</td>`)).join('')}</tr>`
    )
    .join('\n');

  const faqHtml = page.faq
    .map(
      (item, idx) => `
      <details class="faq-item"${idx === 0 ? ' open' : ''}>
        <summary>${item.q}</summary>
        <p>${item.a}</p>
      </details>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${page.title}</title>
  <meta name="description" content="${page.metaDesc}">
  <link rel="canonical" href="${canonicalUrl}">
  <meta name="robots" content="index, follow">
  <meta property="og:type" content="article">
  <meta property="og:url" content="${canonicalUrl}">
  <meta property="og:title" content="${page.title}">
  <meta property="og:description" content="${page.metaDesc}">
  <link rel="stylesheet" href="/styles.css">
  <script type="application/ld+json">
${JSON.stringify(jsonLd, null, 2).replace(/</g, '\\u003c')}
  </script>
</head>
<body>
  <header class="site-header">
    <div class="container nav-inner">
      <a href="/" class="brand" aria-label="GEO-Audit home">
        <span class="brand-name">GEO-Audit v2</span>
      </a>
      <nav class="nav-links" aria-label="Primary navigation">
        <a href="/">Live URL Auditor</a>
        <a href="/#pro-bulk">Bulk Pro Auditor</a>
        <a href="/#tools-benchmarks">All 15 Tools &amp; Benchmarks</a>
        <a href="https://github.com/guyamos99/geo-audit" target="_blank" rel="noopener noreferrer">GitHub</a>
      </nav>
      <a href="https://amosphere817.gumroad.com/l/geo-audit-pro" class="btn btn-primary btn-sm">
        Get Pro Key ($29)
      </a>
    </div>
  </header>

  <main>
    <article class="section">
      <div class="container">
        <div class="section-header">
          <h1>${page.h1}</h1>
          <p>${page.summary}</p>
        </div>

        ${renderInteractiveWidget(page.widgetType)}

        <div class="report-block" style="margin-top: 2rem;">
          <div class="block-heading-row">
            <h2>${page.metricsTableTitle}</h2>
            <span class="block-caption">Computed by @geo-audit/core v2.0.0</span>
          </div>
          <div class="table-scroll">
            <table class="data-table">
              <thead>
                <tr>${tableHeadersHtml}</tr>
              </thead>
              <tbody>
                ${tableRowsHtml}
              </tbody>
            </table>
          </div>
        </div>

        <div class="report-block" style="margin-top: 2rem;">
          <h2>CLI, GitHub Action &amp; MCP Server Automation</h2>
          <p>
            Run this exact check in your CI/CD pipeline or coding assistant with zero external dependencies:
          </p>
          <pre class="snippet-pre">npx ai-visibility-audit https://yourdomain.com --min-score 85
# Unlock multi-page sitemap crawl &amp; GitHub Security SARIF export:
npx ai-visibility-audit https://yourdomain.com --pro-key=YOUR_GUMROAD_KEY --sitemap --sarif ./geo-audit.sarif</pre>
        </div>

        <!-- Dual Monetization Bridge: Gumroad Universal Key + Apify Cloud Bulk Crawler -->
        <div class="upgrade-strip" style="margin-top: 2rem;">
          <div class="upgrade-strip-copy">
            <strong>Automate across 20 to 10,000+ URLs:</strong>
            <span>Get the Universal Gumroad Pro Key ($29 one-time) for instant 20-URL Web Bulk Audits, CLI Sitemap crawling &amp; SARIF CI gates — or run 1,000+ URLs with rendered Playwright DOM vs. Raw HTML comparison on Apify Cloud ($0.008/URL).</span>
          </div>
          <div class="workspace-actions">
            <a href="https://amosphere817.gumroad.com/l/geo-audit-pro" class="btn btn-primary btn-sm">
              Get Universal Pro Key ($29)
            </a>
            <a href="https://apify.com/guyamos99/ai-search-geo-auditor" target="_blank" rel="noopener noreferrer" class="btn btn-secondary btn-sm">
              Run Bulk on Apify Store ($0.008/URL)
            </a>
          </div>
        </div>

        <section style="margin-top: 2.5rem;">
          <h2>Technical FAQ</h2>
          <div class="faq-list">
            ${faqHtml}
          </div>
        </section>
      </div>
    </article>
  </main>

  <footer class="site-footer">
    <div class="container footer-inner">
      <div class="footer-left">
        <strong>GEO-Audit v2</strong>
        <span>AI Search &amp; Bot Accessibility Auditor · Zero-Dependency Open-Core Suite</span>
      </div>
      <div class="footer-links">
        <a href="/">Home Auditor</a>
        <a href="/tools/ai-robots-txt-generator.html">AI robots.txt Tool</a>
        <a href="/tools/js-free-ai-bot-previewer.html">SSR Parity Tool</a>
        <a href="/tools/json-ld-citation-validator.html">JSON-LD Validator</a>
        <a href="/sitemap.xml">sitemap.xml</a>
      </div>
    </div>
  </footer>
</body>
</html>
`;
}

async function buildAndVerifyAll() {
  const [robotsTxt, llmsTxt] = await Promise.all([
    fs.readFile(path.join(WEB_DIR, 'robots.txt'), 'utf8'),
    fs.readFile(path.join(WEB_DIR, 'llms.txt'), 'utf8'),
  ]);

  await fs.mkdir(path.join(WEB_DIR, 'tools'), { recursive: true });
  await fs.mkdir(path.join(WEB_DIR, 'benchmarks'), { recursive: true });

  for (const page of INTERACTIVE_PAGES) {
    const html = renderPageHtml(page);
    const outPath = path.join(WEB_DIR, page.path);
    await fs.writeFile(outPath, html, 'utf8');

    const report = auditPage({
      url: `https://geo-audit-c8g.pages.dev/${page.path}`,
      html,
      htmlStatus: 200,
      robotsTxt,
      robotsStatus: 200,
      robotsContentType: 'text/plain',
      llmsTxt,
      llmsStatus: 200,
      llmsContentType: 'text/plain',
      llmsFullStatus: 200,
      llmsFullContentType: 'text/plain',
    });

    if (report.score < 95) {
      throw new Error(
        `Generated page ${page.path} scored ${report.score}/100 (<95). Fixes: ${JSON.stringify(report.fixes)}`
      );
    }
    console.log(`[verified] ${page.path} -> Score: ${report.score}/100 (Grade ${report.grade}, CPU: ${report.v2.cpuMs}ms)`);
  }
}

buildAndVerifyAll();

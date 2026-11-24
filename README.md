# GEO-Audit

**Zero-dependency CLI & web auditor for AI search crawlability, raw HTML readability, structured data, and `llms.txt` compliance.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](#license)
[![Node.js 20+](https://img.shields.io/badge/Node.js-20%2B-339933.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-blue.svg)](#quickstart-cli)
[![Cloudflare Pages](https://img.shields.io/badge/Hosting-Cloudflare%20Pages%20%240%2Fmo-F38020.svg)](#self-host-on-cloudflare-pages-0mo)

**Live Free Web Auditor:** [https://geo-audit-c8g.pages.dev](https://geo-audit-c8g.pages.dev)

Traditional SEO crawlers assume full headless browser rendering and ignore how AI search engines actually fetch pages. **GEO-Audit** inspects any URL in seconds across 5 verifiable technical pillars (scored 0–100) and generates an instant downloadable `llms.txt` draft — with zero external `npm` dependencies and zero signup walls.

---

## What GEO-Audit Checks (5 Pillars, 0–100 Score)

| # | Pillar | What It Audits |
| :-: | :--- | :--- |
| **1** | **AI Bot Access (`robots.txt`)** | Parses `robots.txt` rules for `GPTBot`, `OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, and `Applebot-Extended` so you can separate training crawlers from live citation bots. |
| **2** | **`/llms.txt` & `/llms-full.txt` Compliance** | Verifies presence, `Content-Type`, and Markdown structure — and catches sneaky SPA catch-all routes returning `HTTP 200 OK` with `index.html` instead of a real `llms.txt` file. |
| **3** | **SSR / Raw HTML Readability** | Inspects the initial raw HTML payload without executing client-side JavaScript to detect empty SPA shells (`<div id="root"></div>`) invisible to lightweight AI fetchers. |
| **4** | **Structured Data (`JSON-LD`)** | Extracts and validates `<script type="application/ld+json">` blocks for syntax errors and entity coverage (`Organization`, `SoftwareApplication`, `Article`, `FAQPage`, etc.). |
| **5** | **Citability & Metadata Signals** | Audits canonical tags, heading hierarchy, title/meta descriptions, and OpenGraph metadata — and outputs an instant starter `llms.txt` draft. |

---

## Quickstart (CLI)

Requires **Node.js 20+** (zero `npm install` needed).

```bash
git clone https://github.com/guyamos99/geo-audit.git
cd geo-audit
node cli/geo-audit.mjs https://example.com
```

### Example CLI Output

```text
GEO-Audit Report — https://acme.example.com/
────────────────────────────────────────────────────────────────────
Overall Score: 49/100 (Grade F)   HTTP 200

Pillar Breakdown
  AI Bot Access        ██████████████░░░░ 20/25  3/4 live search bots allowed (1 training opt-out)
  llms.txt Readiness   ░░░░░░░░░░░░░░░░░░  0/25  HTML 404 fallback returned at /llms.txt
  SSR & Raw HTML       ██████████████████ 20/20  177 visible words, 1 H1
  Structured Data      ░░░░░░░░░░░░░░░░░░  0/15  No JSON-LD detected
  Citability & Meta    ███████████░░░░░░░  9/15  Title, Meta desc, Canonical

AI Crawler Access Matrix
  OAI-SearchBot       [search]    BLOCKED   Disallow: /
  ChatGPT-User        [search]    ALLOWED   Allow: /
  ClaudeBot           [search]    ALLOWED   Allow: /
  PerplexityBot       [search]    ALLOWED   Allow: /
  GPTBot              [training]  OPT-OUT   Disallow: /
  Google-Extended     [training]  ALLOWED   Allow: /
  Applebot-Extended   [training]  ALLOWED   Allow: /

Prioritized Fixes (7)
  [CRITICAL] Fix /llms.txt returning an HTML SPA fallback page (+22 pts)
  [CRITICAL] Unblock 1 live AI search crawler in /robots.txt (+5 pts)
  [WARNING]  Add Schema.org JSON-LD structured data (+15 pts)
  [INFO]     Publish /llms-full.txt for full-context AI ingestion (+3 pts)
  [INFO]     Add OpenGraph og:title and og:description tags (+3 pts)
  [INFO]     Structure sections with <h2> subheadings under your <h1> (+2 pts)
  [INFO]     Model training opt-out detected (GPTBot) (+0 pts)

Tip: Run with --generate-llms ./llms.txt to export a spec-compliant draft.
```

---

## Self-Host on Cloudflare Pages ($0/mo)

This repository includes `wrangler.toml`, the static frontend in `web/`, and the Cloudflare Pages Function in `functions/` (`/api/audit`), so you can host your own global instance for free:

1. Fork or push this repository to GitHub.
2. Open the [Cloudflare Dashboard](https://dash.cloudflare.com/) → **Workers & Pages** → **Create** → **Pages** → **Connect to Git**.
3. Select your `geo-audit` repository and use these exact build settings:
   - **Build command:** *(leave empty)*
   - **Build output directory:** `web`
4. Click **Save and Deploy**. Your web UI and `/api/audit` endpoint go live automatically.

*(Optional local preview: `npx wrangler pages dev web` — run the test suite with `npm test`.)*

---

## Project Structure

```text
geo-audit/
├── cli/
│   └── geo-audit.mjs          # Zero-dependency single-URL CLI auditor (Node 20+)
├── core/                      # Shared zero-dependency audit engine
├── functions/                 # Cloudflare Pages Function (/api/audit)
├── web/                       # Static web auditor UI (Cloudflare Pages output dir)
├── tests/                     # Built-in Node test suite (`npm test`)
├── wrangler.toml              # Cloudflare Pages configuration
└── README.md
```

---

## Need Full-Site Crawling, GitHub Actions & Client HTML Reports?

The MIT open-core CLI and web auditor handle single-URL checks completely for free.

If you maintain a multi-page docs site or deliver technical audits for clients, **[GEO-Audit Pro ($29 one-time — zero subscriptions)](https://amosphere817.gumroad.com/l/geo-audit-pro)** extends the toolkit locally on your machine:

- **Local Multi-Page Sitemap & Link Crawler (`geo-audit-pro`):** Audits up to 500 pages locally with zero cloud rate limits, zero per-page fees, and zero external dependencies.
- **Auto-Generated Site-Wide `llms.txt` & `llms-full.txt`:** Grouped navigation sections plus a clean Markdown digest with token estimates.
- **Agency-Grade Printable HTML Report (`geo-audit-report.html`):** Executive summary and per-page fix list with `--brand "Your Agency"` white-label support.
- **Drop-in GitHub Action (`geo-audit-sync.yml`):** Auto-regenerates `llms.txt` / `llms-full.txt` on `git push` or weekly schedule, enforces `--min-score` CI checks, and opens a PR automatically.
- **Commercial License:** Unlimited personal & client sites, one-time `$29` payment, free v1.x updates.

→ **[Get GEO-Audit Pro ($29 One-Time)](https://amosphere817.gumroad.com/l/geo-audit-pro)**

---

## License

The open-core **GEO-Audit** CLI and web auditor in this repository are released under the **MIT License**.

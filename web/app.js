/**
 * GEO-Audit Web App Client (Vanilla JS, zero external dependencies).
 */

// 1-line Founder Setup: replace with your Gumroad product URL before publishing.
const GUMROAD_PRO_URL = 'https://amosphere817.gumroad.com/l/geo-audit-pro';

const RING_CIRCUMFERENCE = 2 * Math.PI * 50; // r = 50 -> 314.159

const DEMO_PRESETS = {
  healthy: {
    url: 'https://linear-docs.example.com/',
    httpStatus: 200,
    auditedAt: new Date().toISOString(),
    score: 96,
    grade: 'A',
    isDemo: true,
    pillars: {
      aiBotAccess: {
        label: 'AI Bot Access',
        score: 25,
        max: 25,
        summary: '4/4 live search bots allowed',
      },
      llmsTxt: {
        label: 'llms.txt Readiness',
        score: 25,
        max: 25,
        summary: 'Valid /llms.txt (8 links) + /llms-full.txt',
      },
      ssrReadability: {
        label: 'SSR & Raw HTML',
        score: 20,
        max: 20,
        summary: '842 visible words, 1 H1',
      },
      structuredData: {
        label: 'Structured Data',
        score: 13,
        max: 15,
        summary: '1 valid JSON-LD (SoftwareApplication)',
      },
      citability: {
        label: 'Citability & Meta',
        score: 13,
        max: 15,
        summary: 'Title, Meta desc, Canonical',
      },
    },
    bots: [
      { name: 'OAI-SearchBot', role: 'search', vendor: 'OpenAI', purpose: 'ChatGPT Search live citations & discovery', allowed: true, matchedRule: 'Allow: /' },
      { name: 'ChatGPT-User', role: 'search', vendor: 'OpenAI', purpose: 'ChatGPT real-time user browsing & retrieval', allowed: true, matchedRule: 'Allow: /' },
      { name: 'ClaudeBot', role: 'search', vendor: 'Anthropic', purpose: 'Claude AI search indexing & citations', allowed: true, matchedRule: 'Allow: /' },
      { name: 'PerplexityBot', role: 'search', vendor: 'Perplexity', purpose: 'Perplexity AI answer engine citations', allowed: true, matchedRule: 'Allow: /' },
      { name: 'GPTBot', role: 'training', vendor: 'OpenAI', purpose: 'OpenAI foundation model training (optional)', allowed: true, matchedRule: 'Allow: /' },
      { name: 'Google-Extended', role: 'training', vendor: 'Google', purpose: 'Google Gemini & Vertex AI model training (optional)', allowed: true, matchedRule: 'Allow: /' },
      { name: 'Applebot-Extended', role: 'training', vendor: 'Apple', purpose: 'Apple Intelligence model training (optional)', allowed: true, matchedRule: 'Allow: /' },
    ],
    fixes: [
      {
        id: 'expand-json-ld-entities',
        severity: 'info',
        impact: 2,
        title: 'Enrich JSON-LD with complementary Organization + FAQPage entities',
        description: 'Detected SoftwareApplication schema. Adding Organization and FAQPage entities improves knowledge graph linking.',
        snippet: '<script type="application/ld+json">\n{\n  "@context": "https://schema.org",\n  "@type": "Organization",\n  "name": "Linear Docs",\n  "url": "https://linear-docs.example.com"\n}\n</script>',
      },
      {
        id: 'missing-opengraph',
        severity: 'info',
        impact: 2,
        title: 'Add OpenGraph og:description for citation card previews',
        description: 'og:title is present, but og:description is missing.',
        snippet: '<meta property="og:description" content="Product documentation, API reference, and developer guides for modern issue tracking.">',
      },
    ],
    generatedLlmsTxt: `# Linear Docs

> Product documentation, GraphQL API reference, and engineering workflow guides.

## Key Pages
- [Overview](https://linear-docs.example.com/): Fast issue tracking and roadmap workflows for product teams.

## Documentation
- [Getting Started](https://linear-docs.example.com/docs/quickstart): Set up workspaces, cycles, and integrations in 5 minutes.
- [GraphQL API](https://linear-docs.example.com/docs/api): Authentication, webhooks, and typed SDK reference.
- [CLI & Automation](https://linear-docs.example.com/docs/cli): Sync issues with Git branches and CI pipelines.

## Product & Pricing
- [Pricing & Plans](https://linear-docs.example.com/pricing): Transparent per-seat tiers for startups and enterprises.
`,
  },

  blocked: {
    url: 'https://acme-saas.example.com/',
    httpStatus: 200,
    auditedAt: new Date().toISOString(),
    score: 47,
    grade: 'F',
    isDemo: true,
    pillars: {
      aiBotAccess: {
        label: 'AI Bot Access',
        score: 10,
        max: 25,
        summary: '1/4 live search bots allowed (3 training opt-outs)',
      },
      llmsTxt: {
        label: 'llms.txt Readiness',
        score: 0,
        max: 25,
        summary: 'Missing /llms.txt',
      },
      ssrReadability: {
        label: 'SSR & Raw HTML',
        score: 18,
        max: 20,
        summary: '410 visible words, 1 H1',
      },
      structuredData: {
        label: 'Structured Data',
        score: 7,
        max: 15,
        summary: '1 valid JSON-LD (1 malformed block)',
      },
      citability: {
        label: 'Citability & Meta',
        score: 12,
        max: 15,
        summary: 'Title, Meta desc, No canonical',
      },
    },
    bots: [
      { name: 'OAI-SearchBot', role: 'search', vendor: 'OpenAI', purpose: 'ChatGPT Search live citations & discovery', allowed: false, matchedRule: 'Disallow: /' },
      { name: 'ChatGPT-User', role: 'search', vendor: 'OpenAI', purpose: 'ChatGPT real-time user browsing & retrieval', allowed: true, matchedRule: 'Default allow' },
      { name: 'ClaudeBot', role: 'search', vendor: 'Anthropic', purpose: 'Claude AI search indexing & citations', allowed: false, matchedRule: 'Disallow: /' },
      { name: 'PerplexityBot', role: 'search', vendor: 'Perplexity', purpose: 'Perplexity AI answer engine citations', allowed: false, matchedRule: 'Disallow: /' },
      { name: 'GPTBot', role: 'training', vendor: 'OpenAI', purpose: 'OpenAI foundation model training (optional)', allowed: false, matchedRule: 'Disallow: /' },
      { name: 'Google-Extended', role: 'training', vendor: 'Google', purpose: 'Google Gemini & Vertex AI model training (optional)', allowed: false, matchedRule: 'Disallow: /' },
      { name: 'Applebot-Extended', role: 'training', vendor: 'Apple', purpose: 'Apple Intelligence model training (optional)', allowed: false, matchedRule: 'Disallow: /' },
    ],
    fixes: [
      {
        id: 'missing-llms-txt',
        severity: 'critical',
        impact: 22,
        title: 'Publish a spec-compliant /llms.txt index at your site root',
        description: 'No /llms.txt file was found (HTTP 404). AI assistants have no curated map of your product pages.',
        snippet: '# Acme SaaS\n\n> B2B billing automation and revenue analytics for SaaS finance teams.\n\n## Key Pages\n- [Home](https://acme-saas.example.com/): Overview of billing workflows.\n- [Pricing](https://acme-saas.example.com/pricing): Transparent plans.',
      },
      {
        id: 'blocked-ai-bots',
        severity: 'critical',
        impact: 15,
        title: 'Unblock 3 live AI search crawlers in /robots.txt',
        description: 'Blocked search/citation bot(s): OAI-SearchBot, ClaudeBot, PerplexityBot. Blocking live search bots prevents ChatGPT Search, Claude, or Perplexity from citing your pages. (You can still keep training-only bots like GPTBot blocked without penalty.)',
        snippet: 'User-agent: OAI-SearchBot\nAllow: /\n\nUser-agent: ClaudeBot\nAllow: /\n\nUser-agent: PerplexityBot\nAllow: /',
      },
      {
        id: 'invalid-json-ld',
        severity: 'warning',
        impact: 3,
        title: 'Fix 1 malformed JSON-LD block',
        description: 'Schema parser error: Unexpected trailing comma in JSON-LD script block.',
        snippet: '<script type="application/ld+json">\n{\n  "@context": "https://schema.org",\n  "@type": "SoftwareApplication",\n  "name": "Acme SaaS",\n  "url": "https://acme-saas.example.com/"\n}\n</script>',
      },
      {
        id: 'missing-canonical',
        severity: 'info',
        impact: 3,
        title: 'Add a <link rel="canonical"> tag',
        description: 'Canonical URLs prevent UTM tracking links from splitting citation authority.',
        snippet: '<link rel="canonical" href="https://acme-saas.example.com/">',
      },
      {
        id: 'training-bots-opted-out',
        severity: 'info',
        impact: 0,
        title: 'Model training opt-out detected (GPTBot, Google-Extended, Applebot-Extended)',
        description: 'Blocking optional model-training crawlers is an intentional policy choice and does not reduce your GEO score as long as live search/citation bots (OAI-SearchBot, ChatGPT-User, ClaudeBot, PerplexityBot) remain allowed.',
        snippet: '# Recommended pattern: allow live AI search citations while keeping training opted out\nUser-agent: OAI-SearchBot\nAllow: /\n\nUser-agent: ChatGPT-User\nAllow: /\n\nUser-agent: ClaudeBot\nAllow: /\n\nUser-agent: PerplexityBot\nAllow: /',
      },
    ],
    generatedLlmsTxt: `# Acme SaaS

> Automated B2B invoicing, usage metering, and revenue recognition for SaaS teams.

## Key Pages
- [Acme SaaS Home](https://acme-saas.example.com/): Core overview and platform capabilities.

## Product & Pricing
- [Pricing](https://acme-saas.example.com/pricing): Startup, Growth, and Enterprise billing tiers.
- [Integrations](https://acme-saas.example.com/integrations): Native Stripe, NetSuite, and QuickBooks sync.

## Documentation
- [API Reference](https://acme-saas.example.com/docs/api): REST endpoints for metered events and invoices.
`,
  },

  spa: {
    url: 'https://react-shell.example.com/',
    httpStatus: 200,
    auditedAt: new Date().toISOString(),
    score: 31,
    grade: 'F',
    isDemo: true,
    pillars: {
      aiBotAccess: {
        label: 'AI Bot Access',
        score: 25,
        max: 25,
        summary: '4/4 live search bots allowed',
      },
      llmsTxt: {
        label: 'llms.txt Readiness',
        score: 0,
        max: 25,
        summary: 'HTML 404 fallback returned at /llms.txt',
      },
      ssrReadability: {
        label: 'SSR & Raw HTML',
        score: 0,
        max: 20,
        summary: 'SPA shell trap (8 raw words)',
      },
      structuredData: {
        label: 'Structured Data',
        score: 0,
        max: 15,
        summary: 'No JSON-LD detected',
      },
      citability: {
        label: 'Citability & Meta',
        score: 6,
        max: 15,
        summary: 'Title, Meta desc, No canonical',
      },
    },
    bots: [
      { name: 'OAI-SearchBot', role: 'search', vendor: 'OpenAI', purpose: 'ChatGPT Search live citations & discovery', allowed: true, matchedRule: 'No robots.txt (allowed)' },
      { name: 'ChatGPT-User', role: 'search', vendor: 'OpenAI', purpose: 'ChatGPT real-time user browsing & retrieval', allowed: true, matchedRule: 'No robots.txt (allowed)' },
      { name: 'ClaudeBot', role: 'search', vendor: 'Anthropic', purpose: 'Claude AI search indexing & citations', allowed: true, matchedRule: 'No robots.txt (allowed)' },
      { name: 'PerplexityBot', role: 'search', vendor: 'Perplexity', purpose: 'Perplexity AI answer engine citations', allowed: true, matchedRule: 'No robots.txt (allowed)' },
      { name: 'GPTBot', role: 'training', vendor: 'OpenAI', purpose: 'OpenAI foundation model training (optional)', allowed: true, matchedRule: 'No robots.txt (allowed)' },
      { name: 'Google-Extended', role: 'training', vendor: 'Google', purpose: 'Google Gemini & Vertex AI model training (optional)', allowed: true, matchedRule: 'No robots.txt (allowed)' },
      { name: 'Applebot-Extended', role: 'training', vendor: 'Apple', purpose: 'Apple Intelligence model training (optional)', allowed: true, matchedRule: 'No robots.txt (allowed)' },
    ],
    fixes: [
      {
        id: 'llms-html-fallback',
        severity: 'critical',
        impact: 22,
        title: 'Fix /llms.txt returning an HTML SPA fallback page',
        description: '/llms.txt returned HTTP 200 with index.html (catch-all client router fallback). Place a static plain-text llms.txt in your public/ folder.',
        snippet: '# React App\n\n> Replace with a concise product summary.\n\n## Key Pages\n- [Home](https://react-shell.example.com/): Product overview.',
      },
      {
        id: 'spa-shell-trap',
        severity: 'critical',
        impact: 16,
        title: 'Fix JS-only SPA shell invisible to AI crawlers',
        description: 'Empty client-side mount point (#root) with only 8 visible words and 4 script tags. AI crawlers do not execute React bundles and see an empty page.',
        snippet: '<!-- Prerender marketing & docs pages via SSR/SSG so primary content renders in raw HTML: -->\n<main>\n  <h1>Your Product Headline</h1>\n  <p>Clear factual product copy served directly in initial HTML.</p>\n</main>',
      },
      {
        id: 'missing-json-ld',
        severity: 'warning',
        impact: 15,
        title: 'Add Schema.org JSON-LD structured data',
        description: 'No <script type="application/ld+json"> block detected in initial HTML.',
        snippet: '<script type="application/ld+json">\n{\n  "@context": "https://schema.org",\n  "@type": "SoftwareApplication",\n  "name": "React App",\n  "url": "https://react-shell.example.com/"\n}\n</script>',
      },
    ],
    generatedLlmsTxt: `# React App

> Client-side single-page application — add server-rendered descriptions and key links below.

## Key Pages
- [Home](https://react-shell.example.com/): Primary product landing page.
- [Documentation](https://react-shell.example.com/docs): Getting started and API reference.
- [Pricing](https://react-shell.example.com/pricing): Plans and billing details.
`,
  },
};

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function estimateTokens(text) {
  if (!text) return 0;
  return Math.ceil(text.length / 4);
}

function scoreTone(score, max = 100) {
  const pct = max > 0 ? score / max : 0;
  if (pct >= 0.8) return 'pass';
  if (pct >= 0.55) return 'warn';
  return 'crit';
}

function verdictForScore(score) {
  if (score >= 90) return 'Strong AI visibility — major AI engines can crawl, parse, and cite this page cleanly.';
  if (score >= 75) return 'Good foundation with a few high-leverage gaps holding back full AI citation readiness.';
  if (score >= 55) return 'Partial AI visibility — critical crawlers, llms.txt, or metadata signals need remediation.';
  return 'Severely limited AI visibility — ChatGPT, Claude, and Perplexity likely struggle to index or cite this page.';
}

document.addEventListener('DOMContentLoaded', () => {
  const form = document.getElementById('audit-form');
  const urlInput = document.getElementById('url-input');
  const submitBtn = document.getElementById('audit-submit');
  const statusBanner = document.getElementById('form-status');
  const resultsSection = document.getElementById('results');

  const resultModeBadge = document.getElementById('result-mode-badge');
  const resultHttpStatus = document.getElementById('result-http-status');
  const resultUrl = document.getElementById('result-url');
  const resultVerdict = document.getElementById('result-verdict');
  const resultTimestamp = document.getElementById('result-timestamp');
  const scoreRingCircle = document.getElementById('score-ring-circle');
  const resultScore = document.getElementById('result-score');
  const resultGrade = document.getElementById('result-grade');

  const pillarsContainer = document.getElementById('pillars-container');
  const botsSummaryCaption = document.getElementById('bots-summary-caption');
  const botsTbody = document.getElementById('bots-tbody');
  const fixesCountCaption = document.getElementById('fixes-count-caption');
  const fixesContainer = document.getElementById('fixes-container');

  const llmsEditor = document.getElementById('llms-editor');
  const llmsTokenCount = document.getElementById('llms-token-count');
  const copyLlmsBtn = document.getElementById('copy-llms-btn');
  const downloadLlmsBtn = document.getElementById('download-llms-btn');
  const presetButtons = Array.from(document.querySelectorAll('.preset-btn'));

  // Wire Pro CTA links (supports replacing https://amosphere817.gumroad.com/l/geo-audit-pro in either web/index.html or web/app.js)
  const configuredConstUrl =
    typeof GUMROAD_PRO_URL === 'string' &&
    GUMROAD_PRO_URL.startsWith('http') &&
    !GUMROAD_PRO_URL.includes('REPLACE_WITH_YOUR_GUMROAD_URL')
      ? GUMROAD_PRO_URL
      : '';

  document.querySelectorAll('.js-pro-cta').forEach((el) => {
    const attrHref = (el.getAttribute('href') || '').trim();
    const resolvedUrl =
      configuredConstUrl ||
      (attrHref.startsWith('http') && !attrHref.includes('REPLACE_WITH_YOUR_GUMROAD_URL')
        ? attrHref
        : '');

    if (resolvedUrl) {
      el.setAttribute('href', resolvedUrl);
      el.setAttribute('target', '_blank');
      el.setAttribute('rel', 'noopener noreferrer');
    } else {
      el.setAttribute('href', '#pricing');
      el.addEventListener('click', (evt) => {
        evt.preventDefault();
        const pricingSection = document.getElementById('pricing');
        if (pricingSection) {
          pricingSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
        const note = document.getElementById('pro-cta-note');
        if (note) {
          note.classList.add('pricing-note-highlight');
          note.textContent =
            'Pro Toolkit checkout is opening soon — run unlimited free audits above or explore the MIT open-source CLI on GitHub in the meantime.';
        }
      });
    }
  });

  function setStatus(message, tone = 'info') {
    if (!message) {
      statusBanner.hidden = true;
      statusBanner.textContent = '';
      statusBanner.className = 'status-banner';
      return;
    }
    statusBanner.hidden = false;
    statusBanner.textContent = message;
    statusBanner.className = `status-banner is-${tone}`;
  }

  function setLoading(loading) {
    submitBtn.disabled = loading;
    submitBtn.classList.toggle('is-loading', loading);
    const label = submitBtn.querySelector('.btn-label');
    if (label) {
      label.textContent = loading ? 'Auditing…' : 'Run Free Audit';
    }
  }

  function updateTokenCounter() {
    const tokens = estimateTokens(llmsEditor.value);
    llmsTokenCount.textContent = `~${tokens.toLocaleString('en-US')} tokens`;
  }

  function renderAuditResult(data) {
    resultsSection.hidden = false;

    resultModeBadge.textContent = data.isDemo ? 'Interactive Demo Sample' : 'Live Audit Report';
    resultHttpStatus.textContent = `HTTP ${data.httpStatus || 200}`;
    resultUrl.textContent = data.url;
    resultVerdict.textContent = verdictForScore(data.score);
    resultTimestamp.textContent = data.auditedAt
      ? `Audited ${new Date(data.auditedAt).toLocaleString()}`
      : '';

    // Score ring & grade
    const clampedScore = Math.max(0, Math.min(100, Number(data.score) || 0));
    const tone = scoreTone(clampedScore, 100);
    const toneColor =
      tone === 'pass' ? 'var(--pass)' : tone === 'warn' ? 'var(--warn)' : 'var(--crit)';

    resultScore.textContent = String(clampedScore);
    resultGrade.textContent = `Grade ${data.grade || 'F'}`;
    resultGrade.className = `grade-pill${tone === 'pass' ? '' : ` is-${tone}`}`;

    scoreRingCircle.style.stroke = toneColor;
    scoreRingCircle.style.strokeDasharray = String(RING_CIRCUMFERENCE);
    scoreRingCircle.style.strokeDashoffset = String(RING_CIRCUMFERENCE);
    requestAnimationFrame(() => {
      const offset = RING_CIRCUMFERENCE * (1 - clampedScore / 100);
      scoreRingCircle.style.strokeDashoffset = String(offset);
    });

    // 5 Pillars
    pillarsContainer.innerHTML = '';
    const pillarEntries = Object.values(data.pillars || {});
    for (const pillar of pillarEntries) {
      const pScore = Number(pillar.score) || 0;
      const pMax = Number(pillar.max) || 0;
      const pTone = scoreTone(pScore, pMax);
      const pct = pMax > 0 ? Math.max(0, Math.min(100, Math.round((pScore / pMax) * 100))) : 0;
      const row = document.createElement('div');
      row.className = 'pillar-row';
      row.innerHTML = `
        <div class="pillar-info">
          <div class="pillar-name">${escapeHtml(pillar.label)}</div>
          <div class="pillar-summary">${escapeHtml(pillar.summary || '')}</div>
        </div>
        <div class="pillar-bar-track" role="progressbar" aria-valuenow="${pScore}" aria-valuemin="0" aria-valuemax="${pMax}">
          <div class="pillar-bar-fill is-${pTone}" data-target-width="${pct}%"></div>
        </div>
        <div class="pillar-score">${pScore} / ${pMax}</div>
      `;
      pillarsContainer.appendChild(row);
    }

    requestAnimationFrame(() => {
      pillarsContainer.querySelectorAll('.pillar-bar-fill').forEach((bar) => {
        bar.style.width = bar.dataset.targetWidth || '0%';
      });
    });

    // 7 AI Crawlers (Search/Citation vs. Optional Training)
    const bots = Array.isArray(data.bots) ? data.bots : [];
    const searchBots = bots.filter((b) => b.role !== 'training');
    const trainingBots = bots.filter((b) => b.role === 'training');
    const allowedSearchCount = searchBots.filter((b) => b.allowed).length;
    const blockedTrainingCount = trainingBots.filter((b) => !b.allowed).length;
    const optOutSuffix =
      blockedTrainingCount > 0
        ? ` · ${blockedTrainingCount} training opt-out${blockedTrainingCount === 1 ? '' : 's'}`
        : '';
    botsSummaryCaption.textContent = `${allowedSearchCount} of ${searchBots.length} live search bots allowed${optOutSuffix} (RFC 9309)`;
    botsTbody.innerHTML = bots
      .map((bot) => {
        const isTraining = bot.role === 'training';
        const roleLabel = isTraining ? 'Training' : 'Live Search';
        const roleClass = isTraining ? 'badge-muted' : 'badge-info';
        const badgeClass = bot.allowed ? 'badge-pass' : isTraining ? 'badge-info' : 'badge-crit';
        const statusText = bot.allowed ? 'Allowed' : isTraining ? 'Opted Out' : 'Blocked';
        return `
          <tr>
            <td><span class="bot-name">${escapeHtml(bot.name)}</span></td>
            <td><span class="badge ${roleClass}">${roleLabel}</span></td>
            <td>${escapeHtml(bot.vendor)}</td>
            <td>${escapeHtml(bot.purpose)}</td>
            <td><span class="badge ${badgeClass}">${statusText}</span></td>
            <td><span class="rule-code">${escapeHtml(bot.matchedRule || 'Default allow')}</span></td>
          </tr>
        `;
      })
      .join('');

    // Prioritized Fixes
    const fixes = Array.isArray(data.fixes) ? data.fixes : [];
    fixesCountCaption.textContent =
      fixes.length === 0 ? 'All checks passed' : `${fixes.length} actionable fix${fixes.length === 1 ? '' : 'es'}`;

    if (fixes.length === 0) {
      fixesContainer.innerHTML =
        '<div class="fix-empty">No critical or warning issues detected. Your page is cleanly optimized for AI crawlers and citations.</div>';
    } else {
      fixesContainer.innerHTML = fixes
        .map((fix, idx) => {
          const sev = fix.severity || 'info';
          const badgeClass =
            sev === 'critical'
              ? 'badge-crit'
              : sev === 'warning'
                ? 'badge-warn'
                : 'badge-info';
          const openAttr = idx === 0 ? ' open' : '';
          return `
            <details class="fix-item"${openAttr}>
              <summary class="fix-summary">
                <span class="fix-summary-left">
                  <span class="badge ${badgeClass}">${escapeHtml(sev.toUpperCase())}</span>
                  <span class="fix-title">${escapeHtml(fix.title)}</span>
                </span>
                <span class="fix-impact">+${Number(fix.impact) || 0} pts</span>
              </summary>
              <div class="fix-body">
                <p class="fix-desc">${escapeHtml(fix.description)}</p>
                ${
                  fix.snippet
                    ? `<div class="snippet-wrap">
                        <button type="button" class="btn btn-secondary snippet-copy-btn" data-copy-snippet>Copy</button>
                        <pre class="snippet-pre">${escapeHtml(fix.snippet)}</pre>
                      </div>`
                    : ''
                }
              </div>
            </details>
          `;
        })
        .join('');
    }

    // v2 Deep Diagnostics
    const v2Container = document.getElementById('v2-diagnostics-container');
    const v2CpuCaption = document.getElementById('v2-cpu-caption');
    const apifyBulkBtn = document.getElementById('apify-bulk-cta-btn');

    if (data.v2 && v2Container) {
      if (v2CpuCaption) {
        v2CpuCaption.textContent = `Edge CPU: ${data.v2.cpuMs || 1.2}ms`;
      }
      if (apifyBulkBtn && data.v2.apifyBulkCta?.url) {
        apifyBulkBtn.href = data.v2.apifyBulkCta.url;
        document.querySelectorAll('.js-apify-cta').forEach((el) => {
          el.setAttribute('href', data.v2.apifyBulkCta.url);
        });
      }
      const waf = data.v2.wafProbe || {};
      const parity = data.v2.ssrParity || {};
      const cit = data.v2.citationReadiness || {};
      const rows = [
        {
          label: 'Cloudflare / WAF Bot Probe',
          summary: waf.aiCrawlersLikelyBlocked
            ? `Blocked / Challenge detected (${waf.wafVendor || 'WAF'})`
            : `Clear — no bot challenge interstitial (${waf.wafVendor || 'Origin'})`,
          score: Number(waf.score ?? 100),
          max: 100,
        },
        {
          label: 'SSR Text-to-Script Parity',
          summary: `Grade: ${parity.parityGrade || 'HIGH_PARITY'} · Text/Script ratio: ${parity.textToScriptRatio ?? 1} (${parity.wordCount ?? 0} raw words)`,
          score: parity.csrOnlyDetected ? 15 : parity.parityGrade === 'HIGH_PARITY' ? 100 : 70,
          max: 100,
        },
        {
          label: 'Citation Readiness & First-100w',
          summary: `First 100 words: ${cit.first100Words?.score ?? 85}/100 · JSON-LD entities: ${(cit.jsonLd?.matchedCoreSchemas || []).join(', ') || 'none'}`,
          score: Number(cit.overallCitationScore ?? 85),
          max: 100,
        },
      ];
      v2Container.innerHTML = rows
        .map((r) => {
          const rTone = scoreTone(r.score, r.max);
          return `
            <div class="pillar-row">
              <div class="pillar-info">
                <div class="pillar-name">${escapeHtml(r.label)}</div>
                <div class="pillar-summary">${escapeHtml(r.summary)}</div>
              </div>
              <div class="pillar-bar-track">
                <div class="pillar-bar-fill is-${rTone}" style="width: ${r.score}%"></div>
              </div>
              <div class="pillar-score">${r.score} / ${r.max}</div>
            </div>
          `;
        })
        .join('');
    } else if (v2Container) {
      v2Container.innerHTML = `
        <div class="pillar-row">
          <div class="pillar-info">
            <div class="pillar-name">Cloudflare / WAF Bot Probe &amp; SSR Parity</div>
            <div class="pillar-summary">Run a live URL audit to inspect WAF challenge headers, SSR text-to-script ratio, and First-100-Words citation readiness.</div>
          </div>
          <div class="pillar-score">v2 Ready</div>
        </div>
      `;
    }

    // llms.txt workspace
    llmsEditor.value = data.generatedLlmsTxt || '';
    updateTokenCounter();

    resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // Delegate copy snippet clicks inside fixes
  fixesContainer.addEventListener('click', async (evt) => {
    const btn = evt.target.closest('[data-copy-snippet]');
    if (!btn) return;
    const pre = btn.parentElement?.querySelector('.snippet-pre');
    if (!pre) return;
    try {
      await navigator.clipboard.writeText(pre.textContent || '');
      const prev = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(() => {
        btn.textContent = prev;
      }, 1500);
    } catch {
      btn.textContent = 'Select & Copy';
    }
  });

  llmsEditor.addEventListener('input', updateTokenCounter);

  copyLlmsBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(llmsEditor.value);
      const prev = copyLlmsBtn.textContent;
      copyLlmsBtn.textContent = 'Copied!';
      setTimeout(() => {
        copyLlmsBtn.textContent = prev;
      }, 1600);
    } catch {
      llmsEditor.select();
      document.execCommand('copy');
    }
  });

  downloadLlmsBtn.addEventListener('click', () => {
    const blob = new Blob([llmsEditor.value], { type: 'text/plain;charset=utf-8' });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = 'llms.txt';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  });

  presetButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.preset;
      const sample = DEMO_PRESETS[key];
      if (!sample) return;
      presetButtons.forEach((b) => b.classList.toggle('is-active', b === btn));
      urlInput.value = sample.url;
      setStatus('');
      renderAuditResult(sample);
    });
  });

  form.addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const raw = urlInput.value.trim();
    if (!raw) {
      setStatus('Please enter a public website URL (for example, https://example.com).', 'error');
      urlInput.focus();
      return;
    }

    presetButtons.forEach((b) => b.classList.remove('is-active'));
    setStatus('Fetching raw HTML, /robots.txt, WAF probe, SSR parity, and citation signals…', 'info');
    setLoading(true);

    try {
      const response = await fetch(`/api/audit?url=${encodeURIComponent(raw)}`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });

      const payload = await response.json().catch(() => null);
      if (!response.ok || !payload) {
        const msg =
          payload?.error ||
          (response.status === 404
            ? 'Live /api/audit endpoint is available when deployed on Cloudflare Pages. Use the interactive sample presets above to preview locally.'
            : `Audit request failed (HTTP ${response.status}).`);
        setStatus(msg, 'error');
        return;
      }

      setStatus('');
      renderAuditResult({ ...payload, isDemo: false });
    } catch {
      setStatus(
        'Could not reach /api/audit. Check your connection or try one of the interactive sample audits above.',
        'error'
      );
    } finally {
      setLoading(false);
    }
  });

  // Pro Bulk Auditor & Universal License Verification
  const bulkForm = document.getElementById('bulk-audit-form');
  const licenseInput = document.getElementById('pro-license-input');
  const bulkUrlsInput = document.getElementById('bulk-urls-input');
  const bulkStatus = document.getElementById('bulk-status');
  const bulkResultsWrap = document.getElementById('bulk-results-wrap');
  const bulkTbody = document.getElementById('bulk-results-tbody');
  const bulkCsvBtn = document.getElementById('bulk-export-csv-btn');
  const bulkMdBtn = document.getElementById('bulk-export-md-btn');
  let cachedProToken = '';
  let lastBulkResults = [];

  if (bulkForm) {
    bulkForm.addEventListener('submit', async (evt) => {
      evt.preventDefault();
      const licenseKey = (licenseInput?.value || '').trim();
      const urls = (bulkUrlsInput?.value || '')
        .split(/\r?\n/)
        .map((u) => u.trim())
        .filter(Boolean);

      if (!licenseKey && !cachedProToken) {
        bulkStatus.hidden = false;
        bulkStatus.className = 'status-banner is-error';
        bulkStatus.textContent = 'Enter your Universal Gumroad Pro License Key to run Bulk Audits.';
        return;
      }
      if (urls.length === 0 || urls.length > 20) {
        bulkStatus.hidden = false;
        bulkStatus.className = 'status-banner is-error';
        bulkStatus.textContent = 'Enter between 1 and 20 URLs (one per line). For 100+ URLs, use the Apify Cloud Actor.';
        return;
      }

      bulkStatus.hidden = false;
      bulkStatus.className = 'status-banner is-info';
      bulkStatus.textContent = `Verifying Pro key and auditing ${urls.length} URL(s)…`;

      try {
        const res = await fetch('/api/audit-bulk', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            license_key: licenseKey,
            token: cachedProToken,
            urls,
          }),
        });
        const payload = await res.json().catch(() => null);
        if (!res.ok || !payload) {
          bulkStatus.className = 'status-banner is-error';
          bulkStatus.textContent = payload?.error || `Bulk audit failed (HTTP ${res.status}).`;
          return;
        }
        if (payload.token) cachedProToken = payload.token;
        lastBulkResults = payload.results || [];
        bulkStatus.className = 'status-banner is-info';
        bulkStatus.textContent = `Audited ${payload.summary.totalUrls} URLs — Average GEO Score: ${payload.summary.averageScore}/100`;
        bulkResultsWrap.hidden = false;
        if (bulkCsvBtn) bulkCsvBtn.hidden = false;
        if (bulkMdBtn) bulkMdBtn.hidden = false;

        bulkTbody.innerHTML = lastBulkResults
          .map((item) => {
            if (item.error) {
              return `<tr><td>${escapeHtml(item.url)}</td><td>0</td><td>ERR</td><td colspan="4">${escapeHtml(item.error)}</td></tr>`;
            }
            const waf = item.v2?.wafProbe?.aiCrawlersLikelyBlocked ? 'Blocked' : 'Clear';
            const parity = item.v2?.ssrParity?.parityGrade || 'OK';
            const bots = `${item.robots?.allowedSearchCount ?? 0}/${item.robots?.searchTotal ?? 4}`;
            return `<tr>
              <td>${escapeHtml(item.url)}</td>
              <td><strong>${item.score}</strong>/100</td>
              <td>${escapeHtml(item.grade)}</td>
              <td>${escapeHtml(waf)}</td>
              <td><code>${escapeHtml(parity)}</code></td>
              <td>${item.html?.wordCount ?? 0}</td>
              <td>${escapeHtml(bots)}</td>
            </tr>`;
          })
          .join('');
      } catch {
        bulkStatus.className = 'status-banner is-error';
        bulkStatus.textContent = 'Could not reach /api/audit-bulk.';
      }
    });
  }
});

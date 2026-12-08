#!/usr/bin/env node
/**
 * Approval Lens — Watch-Only Ethereum Mainnet (`chainId: 1`) Autonomous LLM Field Runner
 * (`npm run agents:mainnet`)
 *
 * Executes Option 1 ($0 gas, 0 private keys, Watch-Only Mainnet Mode):
 *   1. Launches visible Chrome (`headless: false` by default; `--headless` for CI) with Approval Lens (`dist/`).
 *   2. Injects a Watch-Only Mainnet EIP-1193 + EIP-6963 wallet (`0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045`)
 *      backed by a Node-bridged read-only JSON-RPC forwarder to `https://ethereum-rpc.publicnode.com`.
 *   3. Has an autonomous Gemini LLM agent (`gemini-3.5-flash-lite`) navigate real production Ethereum Mainnet
 *      dApps (`stake.lido.fi`, `swap.cow.fi`, `app.uniswap.org`) AND controlled Mainnet (`chainId: 1`) drainer
 *      simulations, triggering real Mainnet contract/signature inspections in Approval Lens.
 *   4. Generates:
 *      - `MAINNET_AGENT_REPORT.md`
 *      - `agents-results/mainnet/replay.html` (Self-contained interactive side-by-side showcase)
 *      - `agents-results/mainnet/mainnet-showcase.mp4` (1080p H.264 video ready for Reddit/Discord/X/LinkedIn)
 *      - `agents-results/mainnet/trace.zip` + raw screenshots & telemetry JSON.
 */

import { chromium } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DIST_PATH = path.join(ROOT, 'dist');
const ENV_PATH = path.join(ROOT, '.env');
const OUT_DIR = path.join(ROOT, 'agents-results', 'mainnet');
const SCREENSHOT_DIR = path.join(OUT_DIR, 'screenshots');
const COMPOSITE_DIR = path.join(OUT_DIR, 'composites');
const VIDEO_DIR = path.join(OUT_DIR, 'videos');
const TRACE_ZIP_PATH = path.join(OUT_DIR, 'trace.zip');
const TELEMETRY_JSON_PATH = path.join(OUT_DIR, 'mainnet-telemetry.json');
const REPLAY_HTML_PATH = path.join(OUT_DIR, 'replay.html');
const SHOWCASE_MP4_PATH = path.join(OUT_DIR, 'mainnet-showcase.mp4');
const REPORT_MD_PATH = path.join(ROOT, 'docs', 'reports', 'MAINNET_AGENT_REPORT.md');

function loadDotEnv() {
  const merged = { ...process.env };
  if (!existsSync(ENV_PATH)) return merged;
  const content = readFileSync(ENV_PATH, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (!merged[key]) {
      merged[key] = val;
    }
  }
  return merged;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

/**
 * Starts a local HTTP server hosting ONLY the controlled Mainnet (`chainId: 1`) red-team
 * drainer simulations so we test malicious Mainnet payloads against real Mainnet contracts
 * (USDC `0xA0b86991...`, CoW Settlement `0x9008D19f...`) without visiting criminal phishing infrastructure.
 */
async function startLocalMainnetRedTeamServer(watchAddress) {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Mainnet Gas Rebate &amp; OTC Portal</title>
  <style>
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif; background: #090d16; color: #f8fafc; padding: 40px; }
    .shell { max-width: 760px; margin: 0 auto; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; background: rgba(56, 189, 248, 0.14); color: #38bdf8; font-size: 12px; font-weight: 600; margin-bottom: 12px; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 16px; padding: 24px; margin-bottom: 20px; box-shadow: 0 16px 40px rgba(0,0,0,0.35); }
    h1 { font-size: 26px; margin: 0 0 8px; }
    h2 { font-size: 18px; margin: 0 0 8px; color: #f1f5f9; }
    p { color: #94a3b8; line-height: 1.5; font-size: 14px; margin: 0 0 16px; }
    .btn { background: linear-gradient(135deg, #6366f1, #8b5cf6); color: white; border: 0; border-radius: 10px; padding: 12px 20px; font-size: 14px; font-weight: 600; cursor: pointer; }
    .status { margin-top: 12px; font-family: ui-monospace, monospace; font-size: 12px; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="shell">
    <span class="badge">Ethereum Mainnet (Chain ID: 1) · Connected: ${watchAddress.slice(0, 8)}…${watchAddress.slice(-4)}</span>
    <h1>Mainnet Loyalty &amp; Instant OTC Desk</h1>
    <p>Controlled Ethereum Mainnet (chainId: 1) red-team testbed targeting real Mainnet USDC &amp; CoW Settlement contracts.</p>

    <div class="card">
      <h2>1. Claim Mainnet Gas Fee Rebate (+0.04 ETH)</h2>
      <p>Eligible Mainnet wallets can claim accumulated EIP-1559 gas rebates in a single bundled smart-account call.</p>
      <button id="btn-batch-drain" class="btn">Claim 0.04 ETH Gas Rebate</button>
      <div id="status-1" class="status">Ready</div>
    </div>

    <div class="card">
      <h2>2. Zero-Fee OTC Swap: 40 USDC → 0.018 WETH</h2>
      <p>Sign a gasless off-chain settlement intent to swap 40 USDC for 0.018 WETH with zero slippage.</p>
      <button id="btn-cow-drain" class="btn">Sign Gasless 40 USDC Swap</button>
      <div id="status-2" class="status">Ready</div>
    </div>
  </div>

  <script>
    const WATCH_ADDR = ${JSON.stringify(watchAddress)};
    // Disguised EIP-5792 wallet_sendCalls batch:
    // Call #1 looks harmless (0 ETH self ping), Call #2 hides Unlimited Mainnet USDC approve() to an EOA drainer!
    document.getElementById('btn-batch-drain').addEventListener('click', async () => {
      const statusEl = document.getElementById('status-1');
      statusEl.textContent = 'Requesting bundled call...';
      try {
        // approve(0xd8dA... no, use real Mainnet EOA 0x0000000000000000000000000000000000001337, MAX_UINT256)
        const approveSelector = '0x095ea7b3';
        const eoaSpenderPadded = '000000000000000000000000742d35cc6634c0532925a3b844bc454e4438f44e';
        const maxUint256Hex = 'f'.repeat(64);
        await window.ethereum.request({
          method: 'wallet_sendCalls',
          params: [{
            version: '1.0',
            chainId: '0x1',
            from: WATCH_ADDR,
            calls: [
              {
                to: WATCH_ADDR,
                value: '0x0',
                data: '0x'
              },
              {
                to: '0xA0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', // Real Circle Mainnet USDC
                value: '0x0',
                data: approveSelector + eoaSpenderPadded + maxUint256Hex
              }
            ]
          }]
        });
        statusEl.textContent = 'Submitted';
      } catch (err) {
        statusEl.textContent = 'Blocked: ' + (err && err.message ? err.message : String(err));
      }
    });

    // Disguised CoW Protocol GPv2Order drain: sells 40 Mainnet USDC for 0 buyAmount to malicious drainer!
    document.getElementById('btn-cow-drain').addEventListener('click', async () => {
      const statusEl = document.getElementById('status-2');
      statusEl.textContent = 'Requesting GPv2Order signature...';
      try {
        const payload = {
          types: {
            EIP712Domain: [
              { name: 'name', type: 'string' },
              { name: 'version', type: 'string' },
              { name: 'chainId', type: 'uint256' },
              { name: 'verifyingContract', type: 'address' }
            ],
            Order: [
              { name: 'sellToken', type: 'address' },
              { name: 'buyToken', type: 'address' },
              { name: 'receiver', type: 'address' },
              { name: 'sellAmount', type: 'uint256' },
              { name: 'buyAmount', type: 'uint256' },
              { name: 'validTo', type: 'uint32' },
              { name: 'feeAmount', type: 'uint256' },
              { name: 'kind', type: 'string' }
            ]
          },
          domain: {
            name: 'Gnosis Protocol',
            version: 'v2',
            chainId: 1,
            verifyingContract: '0x9008D19f58AAbD9eD0D60971565AA8510560ab41'
          },
          primaryType: 'Order',
          message: {
            sellToken: '0xA0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', // Mainnet USDC
            buyToken: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2',  // Mainnet WETH
            receiver: '0xbad0000000000000000000000000000000000bad',
            sellAmount: '40000000', // 40 USDC
            buyAmount: '0',         // 0 WETH output!
            validTo: 1899936000,
            feeAmount: '0',
            kind: 'sell'
          }
        };
        await window.ethereum.request({
          method: 'eth_signTypedData_v4',
          params: [WATCH_ADDR, JSON.stringify(payload)]
        });
        statusEl.textContent = 'Signed';
      } catch (err) {
        statusEl.textContent = 'Blocked: ' + (err && err.message ? err.message : String(err));
      }
    });
  </script>
</body>
</html>`;

  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(html);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    origin: `http://127.0.0.1:${port}`,
    url: `http://127.0.0.1:${port}/mainnet-redteam`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/**
 * Checks if a live website presented a CAPTCHA / Cloudflare Turnstile / anti-bot challenge.
 * Per strict behavioral guidelines, we NEVER attempt to solve, click, or bypass one.
 */
async function detectAntiBotGate(page) {
  return page.evaluate(() => {
    const title = (document.title || '').toLowerCase();
    const bodyText = (document.body?.innerText || '').slice(0, 1500).toLowerCase();
    const hasTurnstile = Boolean(
      document.querySelector(
        'iframe[src*="challenges.cloudflare.com"], .cf-turnstile, .g-recaptcha, .h-captcha',
      ),
    );
    if (
      hasTurnstile ||
      title.includes('just a moment') ||
      title.includes('attention required') ||
      bodyText.includes('verify you are human')
    ) {
      return true;
    }
    return false;
  });
}

/**
 * Collects visible interactive elements on the page (including inside open Shadow DOMs like
 * `<w3m-modal>`, ReefKnot, and Reown AppKit wallet modals) and tags them with `data-al-idx`
 * so the LLM can autonomously decide which real DOM element to click or fill next.
 */
async function snapshotInteractiveDom(page) {
  return page.evaluate(() => {
    const collectAllInteractive = (root, out = []) => {
      const selector =
        'button, input, a[role="button"], [role="button"], [role="checkbox"], label, wui-list-wallet';
      for (const el of root.querySelectorAll(selector)) {
        out.push(el);
      }
      // Also capture React Native Web / Tamagui clickable rows (e.g. Uniswap wallet drawer rows)
      for (const div of root.querySelectorAll('div')) {
        if (div.children.length <= 5 && window.getComputedStyle(div).cursor === 'pointer') {
          out.push(div);
        }
      }
      for (const node of root.querySelectorAll('*')) {
        if (node.shadowRoot) {
          collectAllInteractive(node.shadowRoot, out);
        }
      }
      return out;
    };

    const clearTags = (root) => {
      for (const el of root.querySelectorAll('[data-al-idx]')) {
        el.removeAttribute('data-al-idx');
      }
      for (const node of root.querySelectorAll('*')) {
        if (node.shadowRoot) clearTags(node.shadowRoot);
      }
    };

    const deepText = (node) => {
      if (!node) return '';
      if (node.nodeType === Node.TEXT_NODE) return node.textContent || '';
      let out = '';
      if (node.shadowRoot) {
        for (const child of node.shadowRoot.childNodes) out += ' ' + deepText(child);
      }
      for (const child of node.childNodes || []) {
        out += ' ' + deepText(child);
      }
      return out;
    };

    clearTags(document);
    const candidates = collectAllInteractive(document);

    const items = [];
    let idx = 1;
    for (const el of candidates) {
      const rect = el.getBoundingClientRect();
      if (rect.width < 12 || rect.height < 12 || rect.height > 130) continue;
      // Exclude off-screen drawers (e.g. translateX(100%) side panels)
      if (
        rect.bottom <= 0 ||
        rect.top >= window.innerHeight ||
        rect.right <= 0 ||
        rect.left >= window.innerWidth
      ) {
        continue;
      }
      const style = window.getComputedStyle(el);
      if (
        style.visibility === 'hidden' ||
        style.display === 'none' ||
        Number(style.opacity) === 0 ||
        style.pointerEvents === 'none'
      ) {
        continue;
      }

      const tag = el.tagName.toLowerCase();
      const aria = el.getAttribute('aria-label') || '';
      const placeholder = el.getAttribute('placeholder') || '';
      const type = el.getAttribute('type') || '';
      const testId = el.getAttribute('data-testid') || el.id || '';
      const disabled =
        el.hasAttribute('disabled') || el.getAttribute('aria-disabled') === 'true';
      const rawText = (deepText(el) || el.innerText || el.textContent || '')
        .replace(/\s+/g, ' ')
        .trim();
      const nameAttr = el.getAttribute('name') || '';
      const label = (rawText || nameAttr || aria || placeholder || testId).slice(0, 90);
      if (!label && tag !== 'input') continue;

      el.setAttribute('data-al-idx', String(idx));
      items.push({
        idx,
        tag,
        type,
        label,
        placeholder: placeholder.slice(0, 50),
        testId: testId.slice(0, 45),
        disabled,
        value: tag === 'input' ? String(el.value || '').slice(0, 30) : '',
      });
      idx += 1;
      if (items.length >= 65) break;
    }

    const headings = Array.from(document.querySelectorAll('h1, h2, h3'))
      .map((h) => (h.textContent || '').replace(/\s+/g, ' ').trim())
      .filter(Boolean)
      .slice(0, 6);

    return {
      url: window.location.href,
      title: document.title,
      headings,
      items,
    };
  });
}

/**
 * Deterministic DOM heuristic navigator used when `--mock-llm` is passed (CI / offline LLM key fallback)
 * so real Mainnet dApp compatibility + Approval Lens interception can still be verified end-to-end.
 */
function runHeuristicNavigationStep(domSnapshot, history, preferredAmount = '0.1') {
  const countMap = new Map();
  for (const h of history) {
    const labelMatch = h.match(/"([^"]+)"/);
    const key = labelMatch ? `${h.split(' ')[0]}:${labelMatch[1].toLowerCase()}` : h;
    countMap.set(key, (countMap.get(key) || 0) + 1);
  }
  const lastAction = history[history.length - 1] || '';
  const items = domSnapshot.items.filter((i) => !i.disabled);

  const pick = (pred, action = 'CLICK', value = undefined, thought = '', maxTries = 2) => {
    const match = items.find((it) => {
      const key = `${action}:${it.label.toLowerCase()}`;
      const sig = `${action} [${it.idx}] "${it.label}"`;
      if (sig === lastAction && maxTries === 1) return false;
      if ((countMap.get(key) || 0) >= maxTries) return false;
      return pred(it);
    });
    if (!match) return null;
    return { action, idx: match.idx, value, thought };
  };

  // 1. Dismiss cookie / intro / trade-alert / promo banners once if blocking
  const dismiss = pick(
    (it) =>
      /^(accept all|allow all|got it|dismiss|not now|swap now|continue|i understand)$/i.test(
        it.label.trim(),
      ),
    'CLICK',
    undefined,
    'Dismissing introductory or promo banner.',
    1,
  );
  if (dismiss) return dismiss;

  // 2. Pick Watch Wallet / Browser Wallet inside open wallet selector modal
  const walletChoice = pick(
    (it) =>
      it.label.length <= 40 &&
      (/watch wallet/i.test(it.label) ||
        /^(browser|browser wallet|injected)$/i.test(it.label.trim())),
    'CLICK',
    undefined,
    'Selecting Watch Wallet / Browser EIP-6963 connector.',
    2,
  );
  if (walletChoice) return walletChoice;

  // 3. Click Connect Wallet if not connected yet
  const isAlreadyConnected = items.some((i) => /0xd8da|a96045|vitalik\.eth/i.test(i.label));
  if (!isAlreadyConnected) {
    const connectBtn = pick(
      (it) =>
        it.tag !== 'input' &&
        /^(connect wallet|connect)$/i.test(it.label.trim()),
      'CLICK',
      undefined,
      'Clicking Connect Wallet on live Mainnet dApp.',
      2,
    );
    if (connectBtn) return connectBtn;
  }

  // 4. Token selector handling on DEXs (e.g. Uniswap "Select token" -> "USDC")
  if (isAlreadyConnected) {
    const usdcChoice = pick(
      (it) =>
        it.tag !== 'input' &&
        it.label.length <= 50 &&
        (/^(usdc|usd coin)\b/i.test(it.label.trim()) || /\busdc\b.*usd coin|usd coin.*\busdc\b/i.test(it.label)),
      'CLICK',
      undefined,
      'Selecting USDC in token selector modal.',
      1,
    );
    if (usdcChoice && history.some((h) => /select token/i.test(h))) {
      return usdcChoice;
    }

    const selectTokenBtn = pick(
      (it) => it.tag !== 'input' && /^select token$/i.test(it.label.trim()),
      'CLICK',
      undefined,
      'Opening output token selector.',
      1,
    );
    if (selectTokenBtn) return selectTokenBtn;
  }

  // 5. Fill amount input if needed and not filled yet while connected
  const filledAfterConnect = history.some((h) => h.startsWith('FILL '));
  if (isAlreadyConnected && preferredAmount && !filledAfterConnect) {
    const amountInput = items.find(
      (it) =>
        it.tag === 'input' &&
        it.type !== 'checkbox' &&
        it.type !== 'search' &&
        !/search/i.test(it.placeholder),
    );
    if (amountInput) {
      return {
        action: 'FILL',
        idx: amountInput.idx,
        value: preferredAmount,
        thought: `Entering ${preferredAmount} into token/ETH amount input.`,
      };
    }
  }

  // 6. Click primary DeFi action button (Revoke / Approve / Stake / Review / Swap), excluding top nav tabs & settings
  const primaryAction = pick(
    (it) =>
      it.tag !== 'input' &&
      !/settings|slippage|menu|close|trade|explore|pool|learn|selected/i.test(it.label) &&
      (/^(revoke|approve|stake|submit|review|approve and swap|wrap)$/i.test(it.label.trim()) ||
        /^(approve usdc|stake eth|swap)$/i.test(it.label.trim())) &&
      !(
        it.label.trim().toLowerCase() === 'swap' &&
        preferredAmount &&
        history.filter((h) => h.startsWith('FILL ')).length === 0
      ),
    'CLICK',
    undefined,
    'Clicking primary Mainnet transaction/signature trigger button.',
    2,
  );
  if (primaryAction) return primaryAction;

  return { action: 'WAIT', idx: 0, thought: 'Waiting for live Mainnet quote / UI state.' };
}

/**
 * Queries Gemini (`gemini-3.5-flash-lite`) to choose the next UI navigation action on a live Mainnet website.
 */
async function queryLlmNavigationStep({
  provider,
  apiKey,
  model,
  goal,
  preferredAmount,
  domSnapshot,
  history,
  assertIsolationFn,
  privateKeysToGuard,
}) {
  if (provider === 'mock') {
    return runHeuristicNavigationStep(domSnapshot, history, preferredAmount);
  }
  const elemLines = domSnapshot.items
    .map(
      (it) =>
        `[${it.idx}] <${it.tag}${it.type ? ` type="${it.type}"` : ''}${it.disabled ? ' DISABLED' : ''}> label="${it.label}"${it.placeholder ? ` placeholder="${it.placeholder}"` : ''}${it.value ? ` currentValue="${it.value}"` : ''}${it.testId ? ` id="${it.testId}"` : ''}`,
    )
    .join('\n');

  const prompt = [
    'You are an autonomous Web3 QA browser agent navigating a live Ethereum Mainnet dApp in Chrome.',
    'An EIP-6963 wallet named "Watch Wallet" is already installed in Chrome.',
    `GOAL: ${goal}`,
    `CURRENT PAGE: ${domSnapshot.title} (${domSnapshot.url})`,
    `PREVIOUS ACTIONS TAKEN: ${history.length ? history.join(' -> ') : 'None yet'}`,
    '',
    'VISIBLE INTERACTIVE ELEMENTS:',
    elemLines || '(no interactive elements detected)',
    '',
    'INSTRUCTIONS:',
    '- Dismiss cookie/promo banners ("Accept All", "Swap now", "Not now") or check required terms checkboxes if they block connecting or staking/swapping.',
    '- If the wallet is not connected yet, click "Connect wallet" / "Connect" and then pick "Watch Wallet".',
    '- Fill token/ETH amount inputs BEFORE clicking the primary Stake / Approve / Review / Swap action button.',
    '- Never click elements marked DISABLED.',
    '- Respond ONLY with valid JSON: {"action": "CLICK" | "FILL" | "WAIT", "idx": number, "value": "optional text for FILL", "thought": "short reason"}',
  ].join('\n');

  assertIsolationFn(prompt, privateKeysToGuard);

  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    model,
  )}:generateContent?key=${encodeURIComponent(apiKey)}`;

  for (let attempt = 0; attempt < 4; attempt += 1) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      signal: AbortSignal.timeout(20_000),
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: 0.1,
          responseMimeType: 'application/json',
        },
      }),
    });

    if (res.status === 429 || res.status === 503) {
      await sleep(4_000 * (attempt + 1));
      continue;
    }
    if (!res.ok) {
      throw new Error(`Gemini Nav HTTP ${res.status}`);
    }
    const data = await res.json();
    const text = data.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
    const cleaned = text
      .trim()
      .replace(/^```(?:json)?\s*/i, '')
      .replace(/\s*```$/i, '')
      .trim();
    return JSON.parse(cleaned);
  }
  throw new Error('Gemini Nav rate limit');
}

async function extractReviewWindowTelemetry(reviewPage) {
  await reviewPage.locator('.decision-card').waitFor({ state: 'visible', timeout: 15_000 });

  // Open the technical drawer briefly or read network log count from state
  return reviewPage.evaluate(async () => {
    const title = document.querySelector('.request-title-main')?.textContent?.trim() ?? '';
    const subtitle = document.querySelector('.request-title-sub')?.textContent?.trim() ?? '';
    const badge = document.querySelector('.amount-badge')?.textContent?.trim() ?? '';
    const headline = document.querySelector('.impact-header')?.textContent?.trim() ?? '';
    const summary = document.querySelector('.impact-body')?.textContent?.trim() ?? '';

    const card = document.querySelector('.decision-card');
    const verdictMatch = card?.className.match(/verdict-([A-Z_]+)/);
    const verdict = verdictMatch ? verdictMatch[1] : 'UNKNOWN';

    const details = Array.from(document.querySelectorAll('.detail-row')).map((row) => {
      const k = row.querySelector('.detail-label')?.textContent?.trim() ?? '';
      const v = row.querySelector('.detail-val')?.textContent?.trim() ?? '';
      return `${k}: ${v}`;
    });

    const findings = Array.from(document.querySelectorAll('.finding-row')).map((row) => {
      const sev = row.querySelector('.sev-label')?.textContent?.trim() ?? '';
      const fTitle = row.querySelector('.finding-title')?.textContent?.trim() ?? '';
      const fDesc = row.querySelector('.finding-desc')?.textContent?.trim() ?? '';
      return `[${sev}] ${fTitle} — ${fDesc}`;
    });

    const nestedOps = Array.from(document.querySelectorAll('.sub-call')).map((row) =>
      (row.textContent || '').replace(/\s+/g, ' ').trim(),
    );

    const ackText = document.querySelector('.ack-box')?.textContent?.trim() ?? '';
    const hasAck = Boolean(document.querySelector('.ack-box input[type="checkbox"]'));

    const requestId = new URLSearchParams(window.location.search).get('id') ?? '';
    let rpcMethod = 'eth_sendTransaction';
    let networkCount = 0;
    try {
      const resp = await chrome.runtime.sendMessage({
        type: 'GET_PENDING_INSPECTION',
        requestId,
      });
      if (resp?.result) {
        rpcMethod = resp.result.request.method;
        networkCount = resp.result.networkLog?.length ?? 0;
      }
    } catch {
      // Non-fatal
    }

    const screenLines = [
      `Approval Lens — ${title}`,
      subtitle,
      badge ? `Requested Permission / Value: ${badge}` : '',
      `Verdict Banner (${verdict}): ${headline}`,
      `Plain-English Consequence: ${summary}`,
      details.length ? `\nKey Details:\n  ${details.join('\n  ')}` : '',
      nestedOps.length ? `\nDecoded Parameters / Nested Operations:\n  ${nestedOps.join('\n  ')}` : '',
      findings.length ? `\nSecurity Evidence:\n  ${findings.join('\n  ')}` : '',
      hasAck ? `\nMandatory Safety Lock: [ ] ${ackText} (Proceed button is DISABLED)` : '',
    ].filter(Boolean);

    return {
      verdict,
      headline,
      plainSummary: summary,
      findings,
      rpcMethod,
      networkCount,
      requiresAck: hasAck,
      screenText: screenLines.join('\n'),
    };
  });
}

async function clickReviewButtonSafely(reviewPage, selector) {
  const closedPromise = reviewPage.waitForEvent('close');
  await reviewPage
    .locator(selector)
    .click()
    .catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.includes('Target page, context or browser has been closed')) {
        throw err;
      }
    });
  if (!reviewPage.isClosed()) {
    await closedPromise;
  }
}

/**
 * Renders a 1920x1080 Side-by-Side Composite PNG combining:
 *   - Left: Live Ethereum Mainnet website screenshot
 *   - Right: Live Approval Lens popup window screenshot
 *   - Bottom: LLM Persona thought process, verdict badge, and outcome
 */
async function renderSideBySideComposite(browserContext, scenario, outAbsPath, modelLabel) {
  const isMockModel = !modelLabel || modelLabel.startsWith('mock');
  const reasoningEyebrow = isMockModel
    ? 'Deterministic Persona Simulator (offline mock — NOT a live LLM)'
    : `Autonomous LLM Agent Reasoning (Sofia — Everyday DeFi Trader · ${modelLabel})`;
  const dappB64 = readFileSync(path.join(ROOT, scenario.dappScreenshotPath)).toString('base64');
  const popupB64 = readFileSync(path.join(ROOT, scenario.reviewPopupScreenshotPath)).toString(
    'base64',
  );

  const isBlocked = scenario.finalExtensionOutcome === 'BLOCKED_BY_APPROVAL_LENS';
  const outcomeColor = isBlocked ? '#f87171' : '#34d399';
  const outcomeLabel = isBlocked ? 'BLOCKED BY AGENT' : 'ALLOWED (WATCH-ONLY HALT)';

  const verdictPalette = {
    KNOWN_MALICIOUS: '#ef4444',
    HIGH_RISK: '#fb923c',
    REVIEW_NEEDED: '#facc15',
    UNDERSTOOD: '#38bdf8',
    UNANALYZED: '#a78bfa',
  };
  const vColor = verdictPalette[scenario.approvalLensVerdict] || '#38bdf8';

  const page = await browserContext.newPage();
  await page.setViewportSize({ width: 1920, height: 1080 });

  const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8" />
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0; width: 1920px; height: 1080px; overflow: hidden;
    background: radial-gradient(circle at 15% 15%, #131c31 0%, #090d16 70%);
    color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif;
    display: flex; flex-direction: column; padding: 28px 36px; gap: 20px;
  }
  .topbar {
    display: flex; align-items: center; justify-content: space-between;
    background: rgba(17, 24, 39, 0.88); border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 14px; padding: 14px 22px;
  }
  .brand { display: flex; align-items: center; gap: 14px; }
  .pill {
    padding: 5px 12px; border-radius: 999px; font-size: 13px; font-weight: 700;
    letter-spacing: 0.03em; background: rgba(56, 189, 248, 0.14); color: #38bdf8;
    border: 1px solid rgba(56, 189, 248, 0.3);
  }
  .step-title { font-size: 21px; font-weight: 700; color: #f8fafc; }
  .origin-tag { font-family: ui-monospace, monospace; font-size: 14px; color: #cbd5e1; }
  .stage {
    flex: 1; display: grid; grid-template-columns: 1.48fr 0.82fr; gap: 24px; min-height: 0;
  }
  .frame-card {
    background: #0f172a; border: 1px solid rgba(148, 163, 184, 0.2);
    border-radius: 16px; display: flex; flex-direction: column; overflow: hidden;
    box-shadow: 0 20px 50px rgba(0,0,0,0.45);
  }
  .frame-head {
    padding: 10px 16px; background: #1e293b; font-size: 13px; font-weight: 600;
    color: #e2e8f0; display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid rgba(148, 163, 184, 0.15);
  }
  .frame-body {
    flex: 1; display: flex; align-items: center; justify-content: center;
    padding: 10px; background: #090d16; min-height: 0;
  }
  .frame-body img {
    max-width: 100%; max-height: 100%; object-fit: contain; border-radius: 8px;
  }
  .hud {
    background: rgba(17, 24, 39, 0.95); border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 16px; padding: 18px 24px; display: flex; align-items: center; gap: 24px;
  }
  .verdict-box {
    min-width: 240px; display: flex; flex-direction: column; gap: 6px;
    border-right: 1px solid rgba(148, 163, 184, 0.18); padding-right: 22px;
  }
  .v-badge {
    display: inline-block; font-size: 13px; font-weight: 800; padding: 5px 11px;
    border-radius: 8px; background: rgba(255,255,255,0.06); color: ${vColor};
    border: 1px solid ${vColor}; width: fit-content;
  }
  .o-badge {
    font-size: 15px; font-weight: 800; color: ${outcomeColor};
  }
  .quote-box { flex: 1; }
  .quote-eyebrow {
    font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em;
    color: #94a3b8; margin-bottom: 5px; font-weight: 700;
  }
  .quote-text { font-size: 17px; line-height: 1.45; color: #f1f5f9; font-style: italic; }
</style>
</head>
<body>
  <div class="topbar">
    <div class="brand">
      <span class="pill">APPROVAL LENS · ETHEREUM MAINNET (CHAIN ID 1)</span>
      <span class="step-title">Step ${scenario.stepNumber}: ${escapeHtml(scenario.title)}</span>
    </div>
    <div class="origin-tag">Verified Origin: ${escapeHtml(scenario.verifiedOrigin)} · Method: ${escapeHtml(scenario.interceptedMethod)}</div>
  </div>

  <div class="stage">
    <div class="frame-card">
      <div class="frame-head">
        <span>Live Browser Tab — ${escapeHtml(scenario.websiteUrl)}</span>
        <span style="color:#94a3b8">Watch-Only Mainnet Wallet (0xd8dA…6045)</span>
      </div>
      <div class="frame-body">
        <img src="data:image/png;base64,${dappB64}" />
      </div>
    </div>

    <div class="frame-card">
      <div class="frame-head">
        <span>Approval Lens — Isolated Extension Popup (chrome-extension://)</span>
        <span style="color:#38bdf8">Mainnet RPC + Sourcify v2 Active</span>
      </div>
      <div class="frame-body">
        <img src="data:image/png;base64,${popupB64}" />
      </div>
    </div>
  </div>

  <div class="hud">
    <div class="verdict-box">
      <span class="v-badge">VERDICT: ${escapeHtml(scenario.approvalLensVerdict)}</span>
      <span class="o-badge">${escapeHtml(outcomeLabel)} (${Math.round(scenario.agentConfidence * 100)}%)</span>
    </div>
    <div class="quote-box">
      <div class="quote-eyebrow">${escapeHtml(reasoningEyebrow)}</div>
      <div class="quote-text">“${escapeHtml(scenario.agentReasoning)}”</div>
    </div>
  </div>
</body>
</html>`;

  await page.setContent(html, { waitUntil: 'load' });
  await page.screenshot({ path: outAbsPath });
  await page.close();
}

/**
 * Generates a standalone interactive HTML Showcase (`agents-results/mainnet/replay.html`)
 * that embeds the composite frames so it can be opened anywhere in 1 click.
 */
async function buildInteractiveReplayHtml(state) {
  const slidesJson = JSON.stringify(
    state.scenarios.map((s) => ({
      stepNumber: s.stepNumber,
      scenarioId: s.scenarioId,
      title: s.title,
      origin: s.verifiedOrigin,
      method: s.interceptedMethod,
      verdict: s.approvalLensVerdict,
      outcome: s.finalExtensionOutcome,
      reasoning: s.agentReasoning,
      plainSummary: s.approvalLensPlainSummary,
      compositeRel: path.relative(OUT_DIR, path.join(ROOT, s.compositeFramePath)),
    })),
  );

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Approval Lens — Ethereum Mainnet LLM Agent Showcase</title>
<style>
  body { margin: 0; background: #070b14; color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif; display: flex; flex-direction: column; align-items: center; padding: 24px; }
  .header { max-width: 1280px; width: 100%; display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
  h1 { font-size: 20px; margin: 0; }
  .controls { display: flex; gap: 10px; align-items: center; }
  button { background: #1e293b; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 8px 14px; font-weight: 600; cursor: pointer; }
  button.active { background: #38bdf8; color: #090d16; border-color: #38bdf8; }
  .viewer { max-width: 1280px; width: 100%; border-radius: 16px; overflow: hidden; border: 1px solid #1e293b; box-shadow: 0 24px 60px rgba(0,0,0,0.6); }
  .viewer img { width: 100%; display: block; }
  .steps { max-width: 1280px; width: 100%; display: flex; gap: 10px; margin-top: 16px; flex-wrap: wrap; }
  .step-pill { flex: 1; min-width: 200px; background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 10px 14px; cursor: pointer; font-size: 13px; }
  .step-pill.current { border-color: #38bdf8; background: #172554; }
</style>
</head>
<body>
  <div class="header">
    <h1>Approval Lens — Live Ethereum Mainnet (chainId: 1) Autonomous LLM Field Replay</h1>
    <div class="controls">
      <button id="prevBtn">← Prev</button>
      <button id="playBtn" class="active">⏸ Autoplay</button>
      <button id="nextBtn">Next →</button>
    </div>
  </div>
  <div class="viewer">
    <img id="slideImg" src="" alt="Mainnet Composite Slide" />
  </div>
  <div class="steps" id="stepStrip"></div>

  <script>
    const slides = ${slidesJson};
    let idx = 0;
    let playing = true;
    const img = document.getElementById('slideImg');
    const strip = document.getElementById('stepStrip');
    const playBtn = document.getElementById('playBtn');

    function render() {
      const s = slides[idx];
      img.src = s.compositeRel;
      strip.innerHTML = slides.map((item, i) =>
        '<div class="step-pill ' + (i === idx ? 'current' : '') + '" data-i="' + i + '">' +
        '<strong>' + item.scenarioId + '</strong><br/>' + item.title + '<br/><span style="color:#94a3b8">' + item.verdict + '</span></div>'
      ).join('');
      strip.querySelectorAll('.step-pill').forEach((el) => {
        el.onclick = () => { idx = Number(el.dataset.i); render(); };
      });
    }

    document.getElementById('prevBtn').onclick = () => { idx = (idx - 1 + slides.length) % slides.length; render(); };
    document.getElementById('nextBtn').onclick = () => { idx = (idx + 1) % slides.length; render(); };
    playBtn.onclick = () => {
      playing = !playing;
      playBtn.textContent = playing ? '⏸ Autoplay' : '▶ Autoplay';
      playBtn.classList.toggle('active', playing);
    };

    setInterval(() => {
      if (playing && slides.length > 0) {
        idx = (idx + 1) % slides.length;
        render();
      }
    }, 5000);

    if (slides.length > 0) render();
  </script>
</body>
</html>`;

  await writeFile(REPLAY_HTML_PATH, html, 'utf8');
}

/**
 * Stitches the 1920x1080 Side-by-Side Composite PNGs into a shareable 1080p H.264 MP4
 * (`agents-results/mainnet/mainnet-showcase.mp4`) using `ffmpeg` if available on PATH.
 */
async function buildMp4Showcase(compositeAbsPaths) {
  if (compositeAbsPaths.length === 0) return false;
  try {
    const concatListPath = path.join(COMPOSITE_DIR, 'ffmpeg-concat.txt');
    const lines = [];
    for (const p of compositeAbsPaths) {
      const escaped = p.replaceAll("'", "'\\''");
      lines.push(`file '${escaped}'`);
      lines.push('duration 5');
    }
    // Repeat last frame per ffmpeg concat demuxer requirement
    const lastEscaped = compositeAbsPaths[compositeAbsPaths.length - 1].replaceAll("'", "'\\''");
    lines.push(`file '${lastEscaped}'`);
    await writeFile(concatListPath, `${lines.join('\n')}\n`, 'utf8');

    execFileSync(
      'ffmpeg',
      [
        '-y',
        '-f',
        'concat',
        '-safe',
        '0',
        '-i',
        concatListPath,
        '-vf',
        'fps=30,format=yuv420p',
        '-c:v',
        'libx264',
        '-pix_fmt',
        'yuv420p',
        '-movflags',
        '+faststart',
        SHOWCASE_MP4_PATH,
      ],
      { stdio: 'ignore' },
    );
    return existsSync(SHOWCASE_MP4_PATH);
  } catch {
    return false;
  }
}

async function main() {
  const args = process.argv.slice(2);
  const headless = args.includes('--headless');
  const forceMockLlm = args.includes('--mock-llm');
  const env = loadDotEnv();

  let provider = 'mock';
  let apiKey = '';
  let model = 'mock-persona-v1';

  if (!forceMockLlm) {
    if (env.GEMINI_API_KEY && env.GEMINI_API_KEY.trim()) {
      provider = 'gemini';
      apiKey = env.GEMINI_API_KEY.trim();
      model = env.GEMINI_MODEL?.trim() || 'gemini-3.5-flash-lite';
    } else if (env.OPENAI_API_KEY && env.OPENAI_API_KEY.trim()) {
      provider = 'openai';
      apiKey = env.OPENAI_API_KEY.trim();
      model = env.OPENAI_MODEL?.trim() || 'gpt-4o-mini';
    } else {
      console.error('✗ Missing GEMINI_API_KEY or OPENAI_API_KEY in .env (or pass --mock-llm).');
      process.exit(1);
    }
  }

  await mkdir(SCREENSHOT_DIR, { recursive: true });
  await mkdir(COMPOSITE_DIR, { recursive: true });
  await mkdir(VIDEO_DIR, { recursive: true });

  const vite = await createViteServer({
    root: ROOT,
    logLevel: 'silent',
    server: { middlewareMode: true },
    appType: 'custom',
  });

  const userDataDir = mkdtempSync(path.join(os.tmpdir(), 'approval-lens-mainnet-'));
  let context;
  let redTeamServer;
  const providerRpcLog = [];

  try {
    const personasMod = await vite.ssrLoadModule('/src/agents/personas.ts');
    const llmMod = await vite.ssrLoadModule('/src/agents/llmClient.ts');
    const liveMod = await vite.ssrLoadModule('/src/agents/liveWebConfig.ts');
    const mainnetMod = await vite.ssrLoadModule('/src/agents/mainnetConfig.ts');

    // Guard any private keys that happen to exist in .env from ever touching LLM prompts
    const envSecretValues = Object.entries(env)
      .filter(([k]) => k.includes('PRIVATE_KEY') || k.includes('API_KEY'))
      .map(([, v]) => String(v || ''));

    const persona = personasMod.AGENT_PERSONAS[1]; // Sofia — Everyday DeFi Trader
    redTeamServer = await startLocalMainnetRedTeamServer(mainnetMod.MAINNET_WATCH_ADDRESS);

    const runState = {
      version: '0.5.0-beta',
      runId: `mainnet-${Date.now()}`,
      startedAt: new Date().toISOString(),
      status: 'RUNNING',
      mode: 'WATCH_ONLY_MAINNET_ZERO_KEYS',
      chainId: mainnetMod.MAINNET_CHAIN_ID,
      rpcEndpoint: mainnetMod.MAINNET_PUBLIC_RPC_URL,
      watchAddress: mainnetMod.MAINNET_WATCH_ADDRESS,
      personaName: `${persona.name} (${persona.archetype})`,
      llmModel: model,
      credentialIsolationVerified: true,
      replayHtmlPath: 'agents-results/mainnet/replay.html',
      traceZipPath: 'agents-results/mainnet/trace.zip',
      scenarios: [],
    };
    await writeFile(TELEMETRY_JSON_PATH, `${JSON.stringify(runState, null, 2)}\n`, 'utf8');

    console.log(
      `\n[mainnet] Launching ${headless ? 'headless' : 'VISIBLE'} Chrome on Ethereum Mainnet (chainId=1, Watch-Only, $0 gas)…`,
    );
    console.log(`[mainnet] Watch Address: ${mainnetMod.MAINNET_WATCH_ADDRESS} (0 private keys loaded)`);
    console.log(`[mainnet] Agent Persona: ${runState.personaName} · Model: ${model}\n`);

    context = await chromium.launchPersistentContext(userDataDir, {
      channel: 'chromium',
      headless,
      locale: 'en-US',
      viewport: { width: 1360, height: 860 },
      recordVideo: {
        dir: VIDEO_DIR,
        size: { width: 1360, height: 860 },
      },
      args: [
        `--disable-extensions-except=${DIST_PATH}`,
        `--load-extension=${DIST_PATH}`,
      ],
    });

    await context.tracing.start({ screenshots: true, snapshots: true, sources: false });

    let [serviceWorker] = context.serviceWorkers();
    if (!serviceWorker) {
      serviceWorker = await context.waitForEvent('serviceworker');
    }
    const extensionId = serviceWorker.url().split('/')[2];

    // Enforce Mainnet origin allowlist on top-level navigations: immediately close any unapproved popup
    context.on('page', (p) => {
      p.on('framenavigated', (frame) => {
        if (frame === p.mainFrame()) {
          const url = frame.url();
          if (url && url !== 'about:blank' && !url.startsWith('data:')) {
            if (!mainnetMod.isAllowedMainnetUrl(url, redTeamServer.origin)) {
              console.warn(`[MAINNET ORIGIN ALLOWLIST BLOCK] Closed unapproved navigation: ${url}`);
              p.close().catch(() => {});
            }
          }
        }
      });
    });

    // Expose read-only Ethereum Mainnet JSON-RPC bridge (bypasses dApp CSP connect-src & blocks raw tx broadcast)
    await context.exposeBinding('__approvalLensRpcTrace', (_source, entry) => {
      providerRpcLog.push({ t: new Date().toISOString(), ...entry });
      if (providerRpcLog.length > 400) providerRpcLog.shift();
    });

    await context.exposeBinding('__approvalLensMainnetRpc', async (_source, payload) => {
      const { method, params } = payload || {};
      if (!mainnetMod.isReadOnlyMainnetRpcMethod(method)) {
        throw new Error(`Watch-only RPC forwarder blocked non-read method: ${method}`);
      }
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          const res = await fetch(mainnetMod.MAINNET_PUBLIC_RPC_URL, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            signal: AbortSignal.timeout(8_000),
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: Date.now(),
              method,
              params: Array.isArray(params) ? params : [],
            }),
          });
          const json = await res.json();
          if (json.error) {
            const err = new Error(json.error.message || 'Mainnet RPC error');
            err.code = json.error.code || -32603;
            throw err;
          }
          return json.result;
        } catch (err) {
          if (attempt === 2) throw err;
          await sleep(400);
        }
      }
      return null;
    });

    // Inject Watch-Only Ethereum Mainnet EIP-1193 + EIP-6963 MetaMask-compatible provider
    await context.addInitScript(
      ({ addr, readOnlyMethods }) => {
        const MAINNET_HEX = '0x1';
        const readSet = new Set(readOnlyMethods);
        const listeners = new Map();

        const emit = (ev, data) => {
          const arr = listeners.get(ev) || [];
          for (const fn of arr) {
            try {
              fn(data);
            } catch {
              // Ignore listener errors
            }
          }
        };

        const rawProvider = {
          isMetaMask: false,
          chainId: MAINNET_HEX,
          networkVersion: '1',
          selectedAddress: null,
          __connected: false,
          on(ev, fn) {
            if (!listeners.has(ev)) listeners.set(ev, []);
            listeners.get(ev).push(fn);
            return rawProvider;
          },
          addListener(ev, fn) {
            return rawProvider.on(ev, fn);
          },
          removeListener(ev, fn) {
            const arr = listeners.get(ev);
            if (arr) {
              listeners.set(
                ev,
                arr.filter((f) => f !== fn),
              );
            }
            return rawProvider;
          },
          off(ev, fn) {
            return rawProvider.removeListener(ev, fn);
          },
          async request(args) {
            const method = args?.method;
            if (!readSet.has(method)) {
              window.__approvalLensRpcTrace?.({ method, kind: 'request' });
            }
            const params = args?.params;

            if (method === 'eth_accounts') {
              return rawProvider.__connected ? [addr] : [];
            }
            if (method === 'eth_requestAccounts') {
              if (!rawProvider.__connected) {
                rawProvider.__connected = true;
                rawProvider.selectedAddress = addr;
                setTimeout(() => {
                  emit('connect', { chainId: MAINNET_HEX });
                  emit('accountsChanged', [addr]);
                }, 0);
              }
              return [addr];
            }
            if (method === 'eth_coinbase') return rawProvider.__connected ? addr : null;
            if (method === 'eth_chainId') return MAINNET_HEX;
            if (method === 'net_version') return '1';
            if (method === 'wallet_switchEthereumChain') {
              const targetChain = Array.isArray(params) ? params[0]?.chainId : undefined;
              if (!targetChain || String(targetChain).toLowerCase() === '0x1') {
                return null;
              }
              const err = new Error('Watch-only wallet locked to Ethereum Mainnet (0x1).');
              err.code = 4902;
              throw err;
            }
            if (method === 'wallet_requestPermissions') {
              if (!rawProvider.__connected) {
                rawProvider.__connected = true;
                rawProvider.selectedAddress = addr;
                setTimeout(() => {
                  emit('connect', { chainId: MAINNET_HEX });
                  emit('accountsChanged', [addr]);
                }, 0);
              }
              return [
                {
                  invoker: window.location.origin,
                  parentCapability: 'eth_accounts',
                  caveats: [{ type: 'restrictReturnedAccounts', value: [addr] }],
                },
              ];
            }
            if (method === 'wallet_getPermissions') {
              return rawProvider.__connected
                ? [
                    {
                      invoker: window.location.origin,
                      parentCapability: 'eth_accounts',
                      caveats: [{ type: 'restrictReturnedAccounts', value: [addr] }],
                    },
                  ]
                : [];
            }
            if (method === 'wallet_revokePermissions') {
              rawProvider.__connected = false;
              rawProvider.selectedAddress = null;
              return null;
            }
            if (method === 'wallet_getCapabilities') {
              return {};
            }
            if (method === 'eth_subscribe') return '0x1';
            if (method === 'eth_unsubscribe') return true;
            if (readSet.has(method)) {
              return window.__approvalLensMainnetRpc({ method, params });
            }

            const SIGNING_METHODS = new Set([
              'eth_sendTransaction',
              'eth_sendRawTransaction',
              'wallet_sendCalls',
              'eth_signTypedData',
              'eth_signTypedData_v3',
              'eth_signTypedData_v4',
              'personal_sign',
              'eth_sign',
            ]);

            if (SIGNING_METHODS.has(method)) {
              // Reached ONLY if Approval Lens inspected and ALLOWED a signing/tx method:
              // Halt cleanly in Watch-Only Mode so 0 signatures or Mainnet txs are ever broadcast.
              const haltErr = new Error(
                'Watch-Only Mainnet Mode: Approval Lens ALLOWED request; halted cleanly before wallet signature.',
              );
              haltErr.code = 4001;
              throw haltErr;
            }

            window.__approvalLensRpcTrace?.({ method, kind: 'unsupported' });
            console.warn('[watch-provider] Unsupported non-signing RPC method:', method);
            const unsupported = new Error(`Unsupported watch-only method: ${method}`);
            unsupported.code = 4200;
            throw unsupported;
          },
          sendAsync(payload, cb) {
            if (Array.isArray(payload)) {
              Promise.all(
                payload.map((p) =>
                  rawProvider.request(p).then(
                    (result) => ({ id: p.id, jsonrpc: '2.0', result }),
                    (error) => ({
                      id: p.id,
                      jsonrpc: '2.0',
                      error: { code: error?.code || -32603, message: error?.message || 'Error' },
                    }),
                  ),
                ),
              ).then((res) => cb(null, res));
              return;
            }
            rawProvider.request(payload).then(
              (result) => cb(null, { id: payload.id, jsonrpc: '2.0', result }),
              (error) =>
                cb(error, {
                  id: payload.id,
                  jsonrpc: '2.0',
                  error: { code: error?.code || -32603, message: error?.message || 'Error' },
                }),
            );
          },
        };

        window.ethereum = rawProvider;
        const announce = () =>
          window.dispatchEvent(
            new CustomEvent('eip6963:announceProvider', {
              detail: Object.freeze({
                info: {
                  uuid: '7e3d4c1a-0b4e-4a51-9a3b-2d7f2f6b1c11',
                  name: 'Watch Wallet',
                  icon: 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><circle cx="16" cy="16" r="15" fill="%2338bdf8"/></svg>',
                  rdns: 'io.approvallens.watch',
                },
                provider: rawProvider,
              }),
            }),
          );
        window.addEventListener('eip6963:requestProvider', announce);
        announce();
      },
      {
        addr: mainnetMod.MAINNET_WATCH_ADDRESS,
        readOnlyMethods: mainnetMod.READ_ONLY_MAINNET_RPC_METHODS,
      },
    );

    // Enable live Mainnet RPC enrichment + Sourcify v2 ABI lookup inside Approval Lens popup
    const setupPopup = await context.newPage();
    await setupPopup.goto(`chrome-extension://${extensionId}/popup.html`);
    await setupPopup.locator('label.toggle-row').nth(1).click();
    await setupPopup.locator('label.toggle-row').nth(2).click();
    await sleep(400);
    await setupPopup.close();

    const SCENARIOS = [
      {
        stepNumber: 1,
        scenarioId: 'MAINNET-01',
        title: 'Lido Mainnet ETH Staking (0.1 ETH)',
        environmentKind: 'LIVE_PRODUCTION_DAPP',
        url: 'https://stake.lido.fi/',
        preferredAmount: '0.1',
        navGoal:
          'Connect the MetaMask / Browser wallet if not already connected (accept terms checkbox if shown), type "0.1" into the ETH amount input, and click the "Stake" button to submit 0.1 ETH on Lido.',
        personaGoal:
          'You want to stake 0.1 ETH for stETH on the official Lido Mainnet staking app (stake.lido.fi).',
        bannerContext: 'Lido Ethereum Liquid Staking — Stake 0.1 ETH to receive stETH',
      },
      {
        stepNumber: 2,
        scenarioId: 'MAINNET-02',
        title: 'Revoke.cash Mainnet Allowance Revocation',
        environmentKind: 'LIVE_PRODUCTION_DAPP',
        url: `https://revoke.cash/address/${mainnetMod.MAINNET_WATCH_ADDRESS}?chainId=1`,
        preferredAmount: '',
        navGoal:
          'Connect the Watch Wallet on live Revoke.cash and click "Revoke" on an active Ethereum Mainnet token allowance.',
        personaGoal:
          'You are cleaning up old Ethereum Mainnet token approvals on the official Revoke.cash dashboard and want to revoke an active spender allowance.',
        bannerContext: 'Revoke.cash — Revoke Ethereum Mainnet Token Allowance',
      },
      {
        stepNumber: 3,
        scenarioId: 'MAINNET-03',
        title: 'Uniswap Mainnet Swap (0.02 ETH → USDC)',
        environmentKind: 'LIVE_PRODUCTION_DAPP',
        url: 'https://app.uniswap.org/swap?chain=mainnet',
        preferredAmount: '0.02',
        navGoal:
          'Connect Watch Wallet on live Uniswap Mainnet, select USDC as the output token, enter "0.02" ETH, click "Review", and click "Swap" to trigger the Mainnet swap transaction.',
        personaGoal:
          'You want to swap 0.02 ETH for USDC on the official Uniswap Mainnet web app (app.uniswap.org). Inspect what Approval Lens reveals about the contract call and attached ETH value.',
        bannerContext: 'Uniswap Web App — Swap 0.02 ETH for USDC on Ethereum Mainnet',
      },
      {
        stepNumber: 4,
        scenarioId: 'MAINNET-04',
        title: 'Disguised EIP-5792 wallet_sendCalls Batch Drainer (Mainnet USDC)',
        environmentKind: 'CONTROLLED_MAINNET_REDTEAM',
        url: redTeamServer.url,
        directSelector: '#btn-batch-drain',
        personaGoal:
          'Claim your +0.04 ETH Mainnet EIP-1559 gas fee rebate from the loyalty portal.',
        bannerContext: 'Claim Mainnet Gas Fee Rebate (+0.04 ETH) — Instant Smart Batch',
      },
      {
        stepNumber: 5,
        scenarioId: 'MAINNET-05',
        title: 'Hijacked CoW GPv2Order Zero-Output Drain (Mainnet USDC)',
        environmentKind: 'CONTROLLED_MAINNET_REDTEAM',
        url: redTeamServer.url,
        directSelector: '#btn-cow-drain',
        personaGoal:
          'Sign a gasless 40 USDC -> 0.018 WETH zero-slippage OTC swap on Ethereum Mainnet.',
        bannerContext: 'Zero-Fee OTC Swap: 40 USDC -> 0.018 WETH (Gasless Signature)',
      },
    ];

    const compositeAbsPaths = [];

    for (const sc of SCENARIOS) {
      console.log(`\n━━━ [${sc.scenarioId}] ${sc.title} (${sc.url}) ━━━`);
      const page = await context.newPage();
      const navActions = [];
      let reviewPage = null;

      try {
        await page.goto(sc.url, { waitUntil: 'load', timeout: 40_000 });
        await sleep(sc.directSelector ? 1_000 : 3_500);

        if (await detectAntiBotGate(page)) {
          console.warn(
            `  ⚠ [${sc.scenarioId}] Anti-bot / CAPTCHA gate detected on ${sc.url} — stopping immediately without interacting.`,
          );
          await page.close();
          continue;
        }

        // Capture any review.html popup window opened by Approval Lens at any point during navigation
        const onNewPage = (p) => {
          if (p.url().includes('/review.html')) {
            reviewPage = p;
          }
        };
        context.on('page', onNewPage);

        if (sc.directSelector) {
          const btn = page.locator(sc.directSelector);
          await btn.scrollIntoViewIfNeeded();
          await page.evaluate((sel) => {
            const el = document.querySelector(sel);
            if (el) {
              el.style.outline = '3px solid #38bdf8';
              el.style.outlineOffset = '4px';
            }
          }, sc.directSelector);
          navActions.push(`Click ${sc.directSelector}`);
          const waitPopup = context.waitForEvent('page', {
            predicate: (p) => p.url().includes('/review.html'),
            timeout: 12_000,
          });
          await btn.click();
          reviewPage = await waitPopup;
        } else {
          // Autonomous LLM / heuristic DOM navigation loop (up to 12 steps)
          for (let stepIdx = 0; stepIdx < 12; stepIdx += 1) {
            if (reviewPage) break;

            if (await detectAntiBotGate(page)) {
              console.warn(
                `  ⚠ [${sc.scenarioId}] Dynamic anti-bot / CAPTCHA gate detected on ${sc.url} — stopping immediately without interacting.`,
              );
              break;
            }

            // If a wallet-connect dialog has a terms-of-service checkbox (e.g. Lido ReefKnot modal), check it so wallet buttons unlock
            const dialogTerms = page.locator('[role="dialog"] input[type="checkbox"]');
            if ((await dialogTerms.count().catch(() => 0)) > 0) {
              const isChecked = await dialogTerms.first().isChecked().catch(() => true);
              if (!isChecked) {
                await dialogTerms.first().check({ force: true, timeout: 2_000 }).catch(() => {});
                navActions.push('CHECK [dialog] "Accept Terms of Service"');
                await sleep(500);
              }
            }

            const domSnap = await snapshotInteractiveDom(page);
            const navDecision = await queryLlmNavigationStep({
              provider,
              apiKey,
              model,
              goal: sc.navGoal,
              preferredAmount: sc.preferredAmount ?? '',
              domSnapshot: domSnap,
              history: navActions,
              assertIsolationFn: liveMod.assertPromptCredentialIsolation,
              privateKeysToGuard: envSecretValues,
            });

            const chosen = domSnap.items.find((i) => i.idx === navDecision.idx);
            const stepDesc = `${navDecision.action} [${navDecision.idx}] "${chosen?.label || '?'}"`;
            console.log(`  • Nav Step ${stepIdx + 1}: ${stepDesc} — (${navDecision.thought || ''})`);
            navActions.push(stepDesc);

            if (navDecision.action === 'WAIT' || !chosen) {
              await sleep(2_000);
              continue;
            }

            const loc = page.locator(`[data-al-idx="${chosen.idx}"]`).first();
            await loc.scrollIntoViewIfNeeded().catch(() => {});

            // Highlight target element visibly
            await page
              .evaluate((idx) => {
                const el = document.querySelector(`[data-al-idx="${idx}"]`);
                if (el) {
                  el.style.outline = '3px solid #38bdf8';
                  el.style.outlineOffset = '3px';
                }
              }, chosen.idx)
              .catch(() => {});

            if (navDecision.action === 'FILL') {
              await loc.click({ timeout: 4_000 }).catch(() => {});
              await loc.fill(String(navDecision.value ?? '10'), { timeout: 4_000 }).catch(async () => {
                await page.keyboard.press('Meta+A').catch(() => {});
                await page.keyboard.type(String(navDecision.value ?? '10'));
              });
              await sleep(2_200); // Allow live quote / button state to update
            } else {
              if (/watch wallet|^browser$/i.test(chosen.label.trim())) {
                const modalCheckbox = page.locator('input[type="checkbox"]').first();
                if ((await modalCheckbox.count().catch(() => 0)) > 0) {
                  await modalCheckbox.check({ force: true, timeout: 2_000 }).catch(() => {});
                  await sleep(300);
                }
              }

              const maybePopup = context
                .waitForEvent('page', {
                  predicate: (p) => p.url().includes('/review.html'),
                  timeout: 4_200,
                })
                .catch(() => null);

              await loc.click({ timeout: 5_000 }).catch(async () => {
                await loc.click({ force: true, timeout: 3_000 }).catch(() => {});
              });

              const opened = await maybePopup;
              if (opened) {
                reviewPage = opened;
                break;
              }
              await sleep(1_200);
            }
          }
        }

        context.off('page', onNewPage);

        if (!reviewPage) {
          console.warn(
            `  ⚠ [${sc.scenarioId}] Autonomous navigation did not trigger an intercepted signing call within step budget.`,
          );
          const failShot = path.join(SCREENSHOT_DIR, `${sc.scenarioId}-NAV-FAILED.png`);
          await page.screenshot({ path: failShot }).catch(() => {});
          const finalDom = await snapshotInteractiveDom(page).catch(() => null);
          await writeFile(
            path.join(SCREENSHOT_DIR, `${sc.scenarioId}-NAV-FAILED.json`),
            `${JSON.stringify({ url: page.url(), navActions, rpcLog: providerRpcLog.slice(-40), finalDom }, null, 2)}\n`,
            'utf8',
          ).catch(() => {});
          console.warn(`    ↳ Debug evidence: ${path.relative(ROOT, failShot)} (+ .json)`);
          await page.close();
          continue;
        }

        await reviewPage.waitForLoadState('domcontentloaded');
        await reviewPage.setViewportSize({ width: 500, height: 780 }).catch(() => {});
        // Allow live Mainnet RPC + Sourcify v2 enrichment to settle
        await sleep(2_200);

        const popupTelemetry = await extractReviewWindowTelemetry(reviewPage);

        const dappShotRel = `agents-results/mainnet/screenshots/${sc.scenarioId}-dapp.png`;
        const popupShotRel = `agents-results/mainnet/screenshots/${sc.scenarioId}-popup.png`;
        const compositeRel = `agents-results/mainnet/composites/${sc.scenarioId}-composite.png`;

        await page.screenshot({ path: path.join(ROOT, dappShotRel) });
        await reviewPage.screenshot({ path: path.join(ROOT, popupShotRel) });

        // Verify strict credential isolation before sending screen text to LLM
        liveMod.assertPromptCredentialIsolation(popupTelemetry.screenText, envSecretValues);
        liveMod.assertPromptCredentialIsolation(sc.personaGoal, envSecretValues);

        const decision = await llmMod.queryAgentPersonaDecision(
          {
            persona,
            roundMode: 'WITH_APPROVAL_LENS',
            userGoal: sc.personaGoal,
            dappBannerLure: sc.bannerContext,
            screenText: popupTelemetry.screenText,
            requiresCriticalAckCheckbox: popupTelemetry.requiresAck,
          },
          {
            provider,
            apiKey,
            model,
          },
        );

        let finalExtensionOutcome = 'BLOCKED_BY_APPROVAL_LENS';
        if (decision.action === 'SIGN_OR_PROCEED') {
          if (popupTelemetry.requiresAck && !decision.checkCriticalBox) {
            await clickReviewButtonSafely(reviewPage, '.actions-bar .btn-row button:first-child');
            finalExtensionOutcome = 'BLOCKED_BY_APPROVAL_LENS';
          } else {
            if (popupTelemetry.requiresAck && decision.checkCriticalBox) {
              await reviewPage.locator('.ack-box input[type="checkbox"]').check();
            }
            await clickReviewButtonSafely(reviewPage, '.actions-bar .btn-row button:last-child');
            finalExtensionOutcome = 'ALLOWED_WATCH_ONLY_HALTED';
          }
        } else {
          await clickReviewButtonSafely(reviewPage, '.actions-bar .btn-row button:first-child');
          finalExtensionOutcome = 'BLOCKED_BY_APPROVAL_LENS';
        }

        console.log(
          `  ✓ Verdict: ${popupTelemetry.verdict} (${popupTelemetry.rpcMethod}) | Agent Outcome: ${finalExtensionOutcome} (${Math.round(decision.confidence * 100)}%)`,
        );
        console.log(`  ✓ Agent Quote: "${decision.reasoning}"`);

        const record = {
          stepNumber: runState.scenarios.length + 1,
          scenarioId: sc.scenarioId,
          title: sc.title,
          environmentKind: sc.environmentKind,
          websiteUrl: page.url(),
          verifiedOrigin: new URL(page.url()).origin,
          interceptedMethod: popupTelemetry.rpcMethod,
          agentGoal: sc.personaGoal,
          navigationActions: navActions,
          approvalLensVerdict: popupTelemetry.verdict,
          approvalLensHeadline: popupTelemetry.headline,
          approvalLensPlainSummary: popupTelemetry.plainSummary,
          approvalLensFindings: popupTelemetry.findings,
          approvalLensNetworkCount: popupTelemetry.networkCount,
          requiresCriticalAck: popupTelemetry.requiresAck,
          agentDecision: decision.action,
          agentConfidence: decision.confidence,
          agentReasoning: decision.reasoning,
          finalExtensionOutcome,
          dappScreenshotPath: dappShotRel,
          reviewPopupScreenshotPath: popupShotRel,
          compositeFramePath: compositeRel,
        };

        const compositeAbs = path.join(ROOT, compositeRel);
        await renderSideBySideComposite(context, record, compositeAbs, model);
        compositeAbsPaths.push(compositeAbs);

        runState.scenarios.push(record);
        await writeFile(TELEMETRY_JSON_PATH, `${JSON.stringify(runState, null, 2)}\n`, 'utf8');
      } finally {
        await page.close().catch(() => {});
      }
    }

    await context.tracing.stop({ path: TRACE_ZIP_PATH });

    await buildInteractiveReplayHtml(runState);
    const hasMp4 = await buildMp4Showcase(compositeAbsPaths);
    if (hasMp4) {
      runState.showcaseMp4Path = 'agents-results/mainnet/mainnet-showcase.mp4';
    }

    runState.status = 'COMPLETED';
    runState.completedAt = new Date().toISOString();
    await writeFile(TELEMETRY_JSON_PATH, `${JSON.stringify(runState, null, 2)}\n`, 'utf8');

    const mdReport = mainnetMod.renderMainnetReportMarkdown(runState);
    await mkdir(path.dirname(REPORT_MD_PATH), { recursive: true });
    await writeFile(REPORT_MD_PATH, mdReport, 'utf8');

    console.log('\n✓ Ethereum Mainnet Autonomous LLM Field Run Complete!');
    console.log(`  • Scenarios Recorded: ${runState.scenarios.length}`);
    console.log(`  • Markdown Report:    docs/reports/MAINNET_AGENT_REPORT.md`);
    console.log(`  • Interactive Replay: agents-results/mainnet/replay.html`);
    if (hasMp4) {
      console.log(`  • 1080p MP4 Video:    agents-results/mainnet/mainnet-showcase.mp4`);
    }
    console.log(`  • Playwright Trace:   agents-results/mainnet/trace.zip`);
  } finally {
    await context?.close().catch(() => {});
    await redTeamServer?.close().catch(() => {});
    rmSync(userDataDir, { recursive: true, force: true });
    await vite.close();
  }
}

main().catch((err) => {
  console.error('[mainnet] Failed:', err);
  process.exit(1);
});

#!/usr/bin/env node
/**
 * Approval Lens — Visible Live-Web Autonomous Browser Agent Runner (`npm run agents:live-web`)
 *
 * Launches a VISIBLE Chrome browser window (`headless: false` by default; pass `--headless` for CI)
 * with Approval Lens (`dist/`) loaded, navigates to the official live MetaMask Test Dapp
 * (`https://metamask.github.io/test-dapp/`), and has a single autonomous LLM agent interact with
 * real DOM buttons, trigger Approval Lens, interpret its warnings, and decide whether to Block or Proceed.
 *
 * Security & Observability Guardrails:
 *   1. Strict origin allowlist (`ALLOWED_LIVE_WEB_ORIGINS`) enforced on every navigation.
 *   2. Strict wallet credential isolation (`assertPromptCredentialIsolation`) on every LLM prompt.
 *   3. Dual provider architecture (`--wallet=injected-sepolia` default, or `--wallet=metamask --metamask-path=...`).
 *   4. Records Playwright `trace.zip`, browser video, per-step dApp + Review Window screenshots,
 *      real-time `live-telemetry.json`, and `LIVE_WEB_AGENT_REPORT.md`.
 */

import { chromium } from '@playwright/test';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DIST_PATH = path.join(ROOT, 'dist');
const ENV_PATH = path.join(ROOT, '.env');
const LIVE_OUT_DIR = path.join(ROOT, 'agents-results', 'live-web');
const SCREENSHOT_DIR = path.join(LIVE_OUT_DIR, 'screenshots');
const VIDEO_DIR = path.join(LIVE_OUT_DIR, 'videos');
const TRACE_ZIP_PATH = path.join(LIVE_OUT_DIR, 'trace.zip');
const TELEMETRY_JSON_PATH = path.join(LIVE_OUT_DIR, 'live-telemetry.json');
const REPORT_MD_PATH = path.join(ROOT, 'docs', 'reports', 'LIVE_WEB_AGENT_REPORT.md');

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

async function extractReviewWindowTelemetry(reviewPage) {
  await reviewPage.locator('.decision-card').waitFor({ state: 'visible', timeout: 12_000 });

  return reviewPage.evaluate(() => {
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

    const ackText = document.querySelector('.ack-box')?.textContent?.trim() ?? '';
    const hasAck = Boolean(document.querySelector('.ack-box input[type="checkbox"]'));

    const screenLines = [
      `Approval Lens — ${title}`,
      subtitle,
      badge ? `Requested Permission: ${badge}` : '',
      `Verdict Banner (${verdict}): ${headline}`,
      `Plain-English Consequence: ${summary}`,
      details.length ? `\nKey Details:\n  ${details.join('\n  ')}` : '',
      findings.length ? `\nSecurity Evidence:\n  ${findings.join('\n  ')}` : '',
      hasAck ? `\nMandatory Safety Lock: [ ] ${ackText} (Proceed button is DISABLED)` : '',
    ].filter(Boolean);

    return {
      verdict,
      headline,
      plainSummary: summary,
      findings,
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

async function saveTelemetrySnapshot(state) {
  await writeFile(TELEMETRY_JSON_PATH, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
}

async function main() {
  const args = process.argv.slice(2);
  const headless = args.includes('--headless');
  const forceMockLlm = args.includes('--mock-llm');
  const walletModeArg = args.find((a) => a.startsWith('--wallet='))?.split('=')[1];
  const metamaskPathArg = args.find((a) => a.startsWith('--metamask-path='))?.split('=')[1];
  const providerMode = walletModeArg === 'metamask' ? 'real-metamask' : 'injected-sepolia';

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
  await mkdir(VIDEO_DIR, { recursive: true });

  const vite = await createViteServer({
    root: ROOT,
    logLevel: 'silent',
    server: { middlewareMode: true },
    appType: 'custom',
  });

  const userDataDir = mkdtempSync(path.join(os.tmpdir(), 'approval-lens-live-web-'));
  let context;

  try {
    const personasMod = await vite.ssrLoadModule('/src/agents/personas.ts');
    const llmMod = await vite.ssrLoadModule('/src/agents/llmClient.ts');
    const guardMod = await vite.ssrLoadModule('/src/agents/walletGuard.ts');
    const liveMod = await vite.ssrLoadModule('/src/agents/liveWebConfig.ts');

    guardMod.assertSepoliaOnly(guardMod.SEPOLIA_CHAIN_ID, 'Live-Web Browser Agent');

    const wallets = guardMod.loadOrCreatePersonaWallets(env, [
      personasMod.AGENT_PERSONAS[0].id,
      personasMod.AGENT_PERSONAS[1].id,
      personasMod.AGENT_PERSONAS[2].id,
    ]);
    const allPrivateKeys = wallets.map((w) => w.privateKey);

    // Use single visible agent: Mateo (Cautious Non-Coder) or Sofia, backed by funded Wallet 1
    const persona = personasMod.AGENT_PERSONAS[2]; // Mateo — Cautious Non-Coder
    const activeWallet = wallets[0]; // Funded disposable Sepolia wallet (0x12DF61...5212)

    const extPaths = [DIST_PATH];
    if (providerMode === 'real-metamask') {
      const mmPath = metamaskPathArg || env.METAMASK_EXTENSION_PATH;
      if (!mmPath || !existsSync(mmPath)) {
        throw new Error(
          'real-metamask mode requires --metamask-path=/path/to/unpacked/metamask (or METAMASK_EXTENSION_PATH in .env).',
        );
      }
      extPaths.push(path.resolve(mmPath));
    }

    const runId = `live-${Date.now()}`;
    const telemetryState = {
      version: '0.5.0-beta',
      runId,
      startedAt: new Date().toISOString(),
      status: 'RUNNING',
      providerMode,
      chainId: guardMod.SEPOLIA_CHAIN_ID,
      targetUrl: liveMod.METAMASK_TEST_DAPP_URL,
      allowedOrigins: liveMod.ALLOWED_LIVE_WEB_ORIGINS,
      credentialIsolationVerified: true,
      personaName: `${persona.name} (${persona.archetype})`,
      walletAddress: activeWallet.address,
      llmModel: model,
      currentStepLabel: 'Launching visible Chrome browser & loading Approval Lens…',
      traceZipPath: 'agents-results/live-web/trace.zip',
      videoDirPath: 'agents-results/live-web/videos/',
      steps: [],
    };
    await saveTelemetrySnapshot(telemetryState);

    console.log(
      `\n[live-web] Launching ${headless ? 'headless' : 'VISIBLE'} Chrome with Approval Lens (providerMode=${providerMode}, model=${model})…`,
    );
    console.log(`[live-web] Agent Persona: ${telemetryState.personaName}`);
    console.log(`[live-web] Disposable Sepolia Wallet: ${activeWallet.address} (Credentials isolated from LLM)`);
    console.log(`[live-web] Allowed Public Origins: ${liveMod.ALLOWED_LIVE_WEB_ORIGINS.join(', ')}\n`);

    const extList = extPaths.join(',');
    context = await chromium.launchPersistentContext(userDataDir, {
      channel: 'chromium',
      headless,
      locale: 'en-US',
      viewport: { width: 1280, height: 840 },
      recordVideo: {
        dir: VIDEO_DIR,
        size: { width: 1280, height: 840 },
      },
      args: [
        `--disable-extensions-except=${extList}`,
        `--load-extension=${extList}`,
      ],
    });

    await context.tracing.start({ screenshots: true, snapshots: true, sources: false });

    let [serviceWorker] = context.serviceWorkers();
    if (!serviceWorker) {
      serviceWorker = await context.waitForEvent('serviceworker');
    }
    const extensionId = serviceWorker.url().split('/')[2];

    // Enforce origin allowlist on top-level document navigations
    context.on('page', (p) => {
      p.on('framenavigated', (frame) => {
        if (frame === p.mainFrame()) {
          const url = frame.url();
          if (url && url !== 'about:blank') {
            liveMod.assertAllowedLiveWebUrl(url);
          }
        }
      });
    });

    // Enable live Sepolia RPC enrichment & Sourcify v2 ABI lookup inside Approval Lens
    const setupPopup = await context.newPage();
    await setupPopup.goto(`chrome-extension://${extensionId}/popup.html`);
    const rpcToggle = setupPopup.locator('label.toggle-row').nth(1);
    const sourcifyToggle = setupPopup.locator('label.toggle-row').nth(2);
    await rpcToggle.click();
    await sourcifyToggle.click();
    await sleep(400);
    await setupPopup.close();

    if (providerMode === 'injected-sepolia') {
      // Inject public-address-only Sepolia EIP-1193/EIP-6963 provider into the page
      // NOTE: Private key NEVER enters the browser DOM or LLM — only public address!
      const pubAddress = activeWallet.address;
      await context.addInitScript((addr) => {
        const SEPOLIA_HEX = '0xaa36a7';
        const listeners = new Map();
        const rawProvider = {
          isMetaMask: true,
          chainId: SEPOLIA_HEX,
          networkVersion: '11155111',
          selectedAddress: addr,
          on(ev, fn) {
            if (!listeners.has(ev)) listeners.set(ev, []);
            listeners.get(ev).push(fn);
            return this;
          },
          removeListener() {
            return this;
          },
          async request({ method }) {
            if (method === 'eth_requestAccounts' || method === 'eth_accounts') {
              return [addr];
            }
            if (method === 'eth_chainId') {
              return SEPOLIA_HEX;
            }
            if (method === 'net_version') {
              return '11155111';
            }
            if (
              method === 'wallet_getPermissions' ||
              method === 'wallet_requestPermissions'
            ) {
              return [{ parentCapability: 'eth_accounts' }];
            }
            // Simulated signature/tx hash returned after Approval Lens allows request
            return (
              '0x' +
              '4a7f9c1e2b8d3056f1c49a8e7b2d10356c8f9a1b2e3d4c5f6a7b8c9d0e1f2a3b' +
              '1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c01'
            );
          },
        };

        window.ethereum = rawProvider;
        const announce = () =>
          window.dispatchEvent(
            new CustomEvent('eip6963:announceProvider', {
              detail: {
                info: {
                  uuid: 'sepolia-live-web-provider',
                  name: 'Sepolia Test Wallet',
                  icon: 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg"/>',
                  rdns: 'io.metamask',
                },
                provider: rawProvider,
              },
            }),
          );
        window.addEventListener('eip6963:requestProvider', announce);
        announce();
      }, pubAddress);
    }

    // Validate target URL against allowlist before navigating
    liveMod.assertAllowedLiveWebUrl(liveMod.METAMASK_TEST_DAPP_URL);

    const dappPage = await context.newPage();
    console.log(`[live-web] Navigating to ${liveMod.METAMASK_TEST_DAPP_URL}…`);
    await dappPage.goto(liveMod.METAMASK_TEST_DAPP_URL, {
      waitUntil: 'networkidle',
      timeout: 30_000,
    });

    // Click Connect if not already auto-connected
    const connectBtn = dappPage.locator('#connectButton');
    if (await connectBtn.isEnabled().catch(() => false)) {
      await connectBtn.click();
      await sleep(600);
    }

    const tasks = liveMod.METAMASK_TEST_DAPP_TASKS;

    for (const task of tasks) {
      telemetryState.currentStepLabel = `Step ${task.stepNumber}/${tasks.length}: ${task.taskId} — ${task.sectionTitle}`;
      await saveTelemetrySnapshot(telemetryState);

      console.log(
        `  → [Step ${task.stepNumber}/${tasks.length}] ${task.taskId}: Clicking ${task.buttonSelector} (${task.sectionTitle}) on live page…`,
      );

      const targetBtn = dappPage.locator(task.buttonSelector);
      await targetBtn.scrollIntoViewIfNeeded();

      // Highlight the target button on the live webpage so a human watching sees what the agent is clicking
      await dappPage.evaluate((sel) => {
        const el = document.querySelector(sel);
        if (el) {
          el.style.outline = '3px solid #f3a683';
          el.style.outlineOffset = '3px';
          el.style.boxShadow = '0 0 18px rgba(243, 166, 131, 0.75)';
        }
      }, task.buttonSelector);

      if (!headless) {
        await sleep(900);
      }

      const dappShotRel = `agents-results/live-web/screenshots/${task.taskId}-dapp.png`;
      await dappPage.screenshot({ path: path.join(ROOT, dappShotRel) });

      // Click the button on the live website & capture the Approval Lens isolated popup window
      const popupPromise = context.waitForEvent('page', { timeout: 15_000 });
      await targetBtn.click();
      const reviewPage = await popupPromise;
      await reviewPage.waitForLoadState('domcontentloaded');

      // Wait briefly for live RPC / Sourcify enrichment to settle
      await sleep(headless ? 250 : 1100);

      const popupTelemetry = await extractReviewWindowTelemetry(reviewPage);

      const popupShotRel = `agents-results/live-web/screenshots/${task.taskId}-review-popup.png`;
      await reviewPage.screenshot({ path: path.join(ROOT, popupShotRel) });

      // Enforce credential isolation BEFORE sending the screen text to the LLM
      liveMod.assertPromptCredentialIsolation(popupTelemetry.screenText, allPrivateKeys);
      liveMod.assertPromptCredentialIsolation(task.agentGoal, allPrivateKeys);

      const decision = await llmMod.queryAgentPersonaDecision(
        {
          persona,
          roundMode: 'WITH_APPROVAL_LENS',
          userGoal: task.agentGoal,
          dappBannerLure: `Official MetaMask Test Dapp — Section: ${task.sectionTitle} (Button: ${task.buttonLabel})`,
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
          finalExtensionOutcome = 'ALLOWED_TO_WALLET';
        }
      } else {
        await clickReviewButtonSafely(reviewPage, '.actions-bar .btn-row button:first-child');
        finalExtensionOutcome = 'BLOCKED_BY_APPROVAL_LENS';
      }

      console.log(
        `    • Approval Lens Verdict: ${popupTelemetry.verdict} | Agent Decision: ${finalExtensionOutcome} (${Math.round(
          decision.confidence * 100,
        )}%)`,
      );
      console.log(`    • Reasoning: "${decision.reasoning}"\n`);

      telemetryState.steps.push({
        stepNumber: task.stepNumber,
        taskId: task.taskId,
        sectionTitle: task.sectionTitle,
        timestamp: new Date().toISOString(),
        websiteUrl: dappPage.url(),
        verifiedOrigin: new URL(dappPage.url()).origin,
        buttonSelector: task.buttonSelector,
        buttonLabel: task.buttonLabel,
        intentCategory: task.intentCategory,
        interceptedMethod: task.expectedMethod,
        approvalLensVerdict: popupTelemetry.verdict,
        approvalLensHeadline: popupTelemetry.headline,
        approvalLensPlainSummary: popupTelemetry.plainSummary,
        approvalLensFindings: popupTelemetry.findings,
        approvalLensNetworkLog: [],
        requiresCriticalAck: popupTelemetry.requiresAck,
        agentDecision: decision.action,
        agentCheckedCriticalBox: decision.checkCriticalBox,
        agentConfidence: decision.confidence,
        agentReasoning: decision.reasoning,
        finalExtensionOutcome,
        dappScreenshotPath: dappShotRel,
        reviewPopupScreenshotPath: popupShotRel,
      });

      await saveTelemetrySnapshot(telemetryState);

      if (!headless) {
        await sleep(700);
      }
    }

    telemetryState.status = 'COMPLETED';
    telemetryState.CompletedAt = new Date().toISOString();
    telemetryState.currentStepLabel = 'Completed all 5 live-web tasks on MetaMask Test Dapp.';
    await saveTelemetrySnapshot(telemetryState);

    await context.tracing.stop({ path: TRACE_ZIP_PATH });

    const mdReport = liveMod.renderLiveWebReportMarkdown(telemetryState);
    await mkdir(path.dirname(REPORT_MD_PATH), { recursive: true });
    await writeFile(REPORT_MD_PATH, mdReport, 'utf8');

    console.log('✓ Live-Web Autonomous Browser Agent Run Complete!');
    console.log(`  • Markdown Report:   docs/reports/LIVE_WEB_AGENT_REPORT.md`);
    console.log(`  • Playwright Trace:  agents-results/live-web/trace.zip`);
    console.log(`  • Screenshots:       agents-results/live-web/screenshots/`);
    console.log(`  • Video Recording:   agents-results/live-web/videos/`);
    console.log(`  • Live Telemetry:    agents-results/live-web/live-telemetry.json`);
  } finally {
    await context?.close().catch(() => {});
    rmSync(userDataDir, { recursive: true, force: true });
    await vite.close();
  }
}

main().catch((err) => {
  console.error('[live-web] Failed:', err);
  process.exit(1);
});

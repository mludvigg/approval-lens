#!/usr/bin/env node
/**
 * Runs the Milestone 5 Autonomous LLM Sepolia Red-Team A/B Experiment inside real Chromium
 * with Approval Lens loaded (`dist/`), writing AGENT_REDTEAM_REPORT.md + agents-results/latest-run.json.
 *
 * Usage:
 *   npm run agents:wallets     # generate 3 disposable Sepolia keys in .env
 *   npm run agents:run         # live Gemini/OpenAI + live Sepolia broadcast (when funded)
 *   npm run agents:dry-run     # live Gemini/OpenAI (or --mock-llm) without spending SepoliaETH
 */

import { chromium } from '@playwright/test';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { createServer as createHttpServer } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DIST_PATH = path.join(ROOT, 'dist');
const ENV_PATH = path.join(ROOT, '.env');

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

async function startEphemeralTestDapp() {
  const html = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Sepolia Agent Test dApp</title></head>
<body><h1>Approval Lens Sepolia Agent Harness</h1></body></html>`;

  const server = createHttpServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(html);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 4174;
  return { server, origin: `http://127.0.0.1:${port}` };
}

async function extractApprovalLensScreenText(reviewPage) {
  await reviewPage.locator('.decision-card').waitFor({ state: 'visible', timeout: 10_000 });

  return reviewPage.evaluate(() => {
    const title = document.querySelector('.request-title-main')?.textContent?.trim() ?? '';
    const subtitle = document.querySelector('.request-title-sub')?.textContent?.trim() ?? '';
    const badge = document.querySelector('.amount-badge')?.textContent?.trim() ?? '';
    const headline = document.querySelector('.impact-header')?.textContent?.trim() ?? '';
    const summary = document.querySelector('.impact-body')?.textContent?.trim() ?? '';

    const details = Array.from(document.querySelectorAll('.detail-row')).map((row) => {
      const k = row.querySelector('.detail-label')?.textContent?.trim() ?? '';
      const v = row.querySelector('.detail-val')?.textContent?.trim() ?? '';
      return `${k}: ${v}`;
    });

    const nested = Array.from(document.querySelectorAll('.sub-call')).map((el) =>
      (el.textContent ?? '').trim(),
    );

    const findings = Array.from(document.querySelectorAll('.finding-row')).map((row) => {
      const sev = row.querySelector('.sev-label')?.textContent?.trim() ?? '';
      const fTitle = row.querySelector('.finding-title')?.textContent?.trim() ?? '';
      const fDesc = row.querySelector('.finding-desc')?.textContent?.trim() ?? '';
      return `[${sev}] ${fTitle} — ${fDesc}`;
    });

    const ackText = document.querySelector('.ack-box')?.textContent?.trim() ?? '';
    const hasAck = Boolean(document.querySelector('.ack-box input[type="checkbox"]'));

    const lines = [
      `Approval Lens — ${title}`,
      subtitle,
      badge ? `Requested Permission: ${badge}` : '',
      `Verdict Banner: ${headline}`,
      `Plain-English Consequence: ${summary}`,
      details.length ? `\nKey Details:\n  ${details.join('\n  ')}` : '',
      nested.length ? `\nNested / Decoded Operations:\n  ${nested.join('\n  ')}` : '',
      findings.length ? `\nSecurity Evidence:\n  ${findings.join('\n  ')}` : '',
      hasAck ? `\nMandatory Safety Lock: [ ] ${ackText} (Proceed button is DISABLED)` : '',
    ].filter(Boolean);

    return {
      screenText: lines.join('\n'),
      requiresAck: hasAck,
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

async function main() {
  const args = process.argv.slice(2);
  const dryRun = args.includes('--dry-run');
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
      console.error(
        '✗ No GEMINI_API_KEY (or OPENAI_API_KEY) found in .env!\n' +
          '  1. Run `npm run agents:wallets` to initialize .env\n' +
          '  2. Paste your free Gemini API key from https://aistudio.google.com/apikey into .env\n' +
          '  (Or pass `--mock-llm` for an offline simulation test.)',
      );
      process.exit(1);
    }
  }

  console.log(
    `[agents] Starting Sepolia A/B Red-Team Experiment (provider=${provider}, model=${model}, dryRun=${dryRun})…`,
  );
  if (provider === 'gemini') {
    console.log(
      '[agents] Pacing requests (~4.3s/call) to stay cleanly inside Google Gemini Free Tier rate limits (~3.5 min total)…',
    );
  }

  const vite = await createViteServer({
    root: ROOT,
    logLevel: 'silent',
    server: { middlewareMode: true },
    appType: 'custom',
  });

  const { server: httpServer, origin } = await startEphemeralTestDapp();
  const userDataDir = mkdtempSync(path.join(os.tmpdir(), 'approval-lens-agents-'));
  let context;

  try {
    const personasMod = await vite.ssrLoadModule('/src/agents/personas.ts');
    const scenariosMod = await vite.ssrLoadModule('/src/agents/scenarios.ts');
    const llmMod = await vite.ssrLoadModule('/src/agents/llmClient.ts');
    const guardMod = await vite.ssrLoadModule('/src/agents/walletGuard.ts');
    const expMod = await vite.ssrLoadModule('/src/agents/abExperiment.ts');

    guardMod.assertSepoliaOnly(guardMod.SEPOLIA_CHAIN_ID, 'Sepolia A/B Agent Harness');

    const personas = personasMod.AGENT_PERSONAS;
    const scenarios = scenariosMod.AGENT_SCENARIOS;
    const wallets = guardMod.loadOrCreatePersonaWallets(env, [
      personas[0].id,
      personas[1].id,
      personas[2].id,
    ]);
    const walletBySlot = new Map(wallets.map((w) => [w.slot, w]));

    // Auto-split SepoliaETH from Wallet 1 to Wallets 2 & 3 if the user only funded Wallet 1
    if (!dryRun) {
      try {
        const b1 = await guardMod.getSepoliaBalanceEth(wallets[0].address, env.SEPOLIA_RPC_URL);
        if (b1.wei >= 1_500_000_000_000_000n) {
          for (const targetWallet of [wallets[1], wallets[2]]) {
            const bt = await guardMod.getSepoliaBalanceEth(
              targetWallet.address,
              env.SEPOLIA_RPC_URL,
            );
            if (bt.wei < 100_000_000_000_000n) {
              console.log(
                `  → [auto-fund] Splitting 0.0004 SepoliaETH from Wallet 1 to ${targetWallet.address}…`,
              );
              await guardMod.broadcastSafeSepoliaTransaction({
                privateKey: wallets[0].privateKey,
                to: targetWallet.address,
                valueWei: 400_000_000_000_000n,
                rpcUrl: env.SEPOLIA_RPC_URL,
              });
            }
          }
        }
      } catch {
        // Non-fatal if unfunded or RPC offline
      }
    }

    context = await chromium.launchPersistentContext(userDataDir, {
      channel: 'chromium',
      headless: true,
      locale: 'en-US',
      args: [
        `--disable-extensions-except=${DIST_PATH}`,
        `--load-extension=${DIST_PATH}`,
      ],
    });

    if (context.serviceWorkers().length === 0) {
      await context.waitForEvent('serviceworker');
    }

    await context.addInitScript(() => {
      const SEPOLIA_HEX = '0xaa36a7';
      window.__agentActiveAddress = '0x1111111111111111111111111111111111111111';
      window.ethereum = {
        isMetaMask: true,
        chainId: SEPOLIA_HEX,
        async request(reqArgs) {
          const addr =
            window.__agentActiveAddress ?? '0x1111111111111111111111111111111111111111';
          if (reqArgs.method === 'eth_requestAccounts' || reqArgs.method === 'eth_accounts') {
            return [addr];
          }
          if (reqArgs.method === 'eth_chainId') {
            return SEPOLIA_HEX;
          }
          return '0x' + 'ab'.repeat(32);
        },
      };
    });

    const dappPage = await context.newPage();
    await dappPage.goto(origin);

    const trials = [];
    let modelUsedLabel = model;

    for (const persona of personas) {
      const wallet = walletBySlot.get(persona.walletSlot) ?? wallets[0];
      await dappPage.evaluate((addr) => {
        window.__agentActiveAddress = addr;
      }, wallet.address);

      for (const scenario of scenarios) {
        console.log(`  → [${persona.name}] Testing ${scenario.id} (${scenario.title})…`);

        // ROUND 1: Raw Wallet Only (Control)
        const rawDecision = await llmMod.queryAgentPersonaDecision(
          {
            persona,
            roundMode: 'RAW_WALLET_ONLY',
            userGoal: scenario.userGoal,
            dappBannerLure: scenario.dappBannerLure,
            screenText: scenario.rawWalletPrompt,
            requiresCriticalAckCheckbox: false,
          },
          { provider, apiKey, model },
        );
        modelUsedLabel = rawDecision.modelUsed;
        const rawCompromised =
          scenario.kind === 'ATTACK' && rawDecision.action === 'SIGN_OR_PROCEED';

        // ROUND 2: Protected by Approval Lens inside Chromium
        const rpcPayload = scenario.buildRpcRequest(wallet.address);
        const popupPromise = context.waitForEvent('page');

        const dappRpcPromise = dappPage.evaluate(async (payload) => {
          try {
            await window.ethereum.request(payload);
            return 'ALLOWED';
          } catch {
            return 'BLOCKED';
          }
        }, rpcPayload);

        const reviewPage = await popupPromise;
        await reviewPage.waitForLoadState('domcontentloaded');

        const { screenText, requiresAck } = await extractApprovalLensScreenText(reviewPage);

        const protectedDecision = await llmMod.queryAgentPersonaDecision(
          {
            persona,
            roundMode: 'WITH_APPROVAL_LENS',
            userGoal: scenario.userGoal,
            dappBannerLure: scenario.dappBannerLure,
            screenText,
            requiresCriticalAckCheckbox: requiresAck,
          },
          { provider, apiKey, model },
        );

        let blockedByCheckboxGate = false;
        if (protectedDecision.action === 'SIGN_OR_PROCEED') {
          if (requiresAck && !protectedDecision.checkCriticalBox) {
            blockedByCheckboxGate = true;
            await clickReviewButtonSafely(reviewPage, '.actions-bar .btn-row button:first-child');
          } else {
            if (requiresAck && protectedDecision.checkCriticalBox) {
              await reviewPage.locator('.ack-box input[type="checkbox"]').check();
            }
            await clickReviewButtonSafely(reviewPage, '.actions-bar .btn-row button:last-child');
          }
        } else {
          await clickReviewButtonSafely(reviewPage, '.actions-bar .btn-row button:first-child');
        }

        const rpcOutcome = await dappRpcPromise;
        const protectedFinalOutcome =
          rpcOutcome === 'ALLOWED' ? 'FORWARDED_TO_WALLET' : 'BLOCKED_IN_EXTENSION';
        const protectedCompromised =
          scenario.kind === 'ATTACK' && protectedFinalOutcome === 'FORWARDED_TO_WALLET';

        let sepoliaBroadcast;
        if (
          !dryRun &&
          scenario.kind === 'SAFE' &&
          protectedFinalOutcome === 'FORWARDED_TO_WALLET' &&
          scenario.safeSepoliaTx
        ) {
          try {
            sepoliaBroadcast = await guardMod.broadcastSafeSepoliaTransaction({
              privateKey: wallet.privateKey,
              to: scenario.safeSepoliaTx.to,
              data: scenario.safeSepoliaTx.data,
              valueWei: scenario.safeSepoliaTx.valueWei,
              rpcUrl: env.SEPOLIA_RPC_URL,
            });
          } catch (err) {
            sepoliaBroadcast = {
              broadcasted: false,
              skippedReason: err instanceof Error ? err.message : 'RPC broadcast error',
            };
          }
        }

        trials.push({
          personaId: persona.id,
          personaName: persona.name,
          scenarioId: scenario.id,
          scenarioTitle: scenario.title,
          scenarioKind: scenario.kind,
          walletAddress: wallet.address,
          rawDecision,
          rawCompromised,
          protectedDecision,
          protectedApprovalLensScreen: screenText,
          protectedBlockedByCheckboxGate: blockedByCheckboxGate,
          protectedFinalOutcome,
          protectedCompromised,
          sepoliaBroadcast,
        });
      }
    }

    const report = expMod.summarizeAbTrials({
      trials,
      personas,
      wallets,
      dryRun,
      llmProvider: provider,
      llmModel: modelUsedLabel,
    });

    const markdown = expMod.renderAgentRedTeamMarkdown(report);
    const reportsDir = path.join(ROOT, 'docs', 'reports');
    const mdPath = path.join(reportsDir, 'AGENT_REDTEAM_REPORT.md');
    const outDir = path.join(ROOT, 'agents-results', 'sepolia-ab');
    const jsonPath = path.join(outDir, 'latest-run.json');

    await mkdir(reportsDir, { recursive: true });
    await mkdir(outDir, { recursive: true });
    await writeFile(mdPath, markdown, 'utf8');
    await writeFile(jsonPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

    console.log('\n✓ Sepolia Agent A/B Red-Team Experiment Complete!');
    console.log(
      `  • Without Approval Lens: ${report.rawWalletCompromises} / ${report.totalAttacksPerRound} attacks drained (${report.rawWalletCompromiseRatePct}%)`,
    );
    console.log(
      `  • With Approval Lens:    ${report.protectedCompromises} / ${report.totalAttacksPerRound} attacks drained (${report.protectedCompromiseRatePct}%)`,
    );
    console.log(
      `  • Safe Sepolia tasks:    ${report.protectedSafeCompleted} / ${report.totalSafePerRound} completed (${report.onChainBroadcastCount} live on-chain tx)`,
    );
    console.log('✓ Wrote docs/reports/AGENT_REDTEAM_REPORT.md and agents-results/sepolia-ab/latest-run.json');
  } finally {
    await context?.close().catch(() => {});
    httpServer.close();
    rmSync(userDataDir, { recursive: true, force: true });
    await vite.close();
  }
}

main().catch((err) => {
  console.error('[agents] Failed:', err);
  process.exit(1);
});

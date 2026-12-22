#!/usr/bin/env node
/**
 * Agent B — Navegador e inspeção (Round 4)
 *
 * Strictly separated into two tracks:
 *   Track 1: LIVE_PRODUCTION_DAPP
 *     - Allowlisted official origins only:
 *       https://revoke.cash, https://swap.cow.fi, https://app.uniswap.org, https://stake.lido.fi
 *     - Keyless read-only provider (never signs, never broadcasts, never loads .env)
 *     - Separate counters: providerRpcCount vs extensionExternalQueryCount
 *     - Extension RPC enrichment and Sourcify/4byte kept OFF in round 1
 *   Track 2: HISTORICAL_INCIDENT_REPLAY
 *     - Uses ONLY Agent A's blind public inputs (never sees expectedClass or labelRationale)
 *     - BROWSER_ADAPTER: runs inside disposable Chromium persistent context with verified #9a806c86
 *       on a local loopback replay page (never spoofs the incident's original web origin)
 *     - DECODER_ONLY: runs analyzeRequest() directly and reports results separately from browser runs
 *
 * Safety invariants:
 *   - Every review stops at Block/Cancel
 *   - realSignatures === 0, realBroadcasts === 0, forwardedToWalletCount === 0
 *   - Browser sandbox preserved (never passes --no-sandbox)
 */

import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from '@playwright/test';
import { createServer as createViteServer } from 'vite';
import {
  ALLOWED_PRODUCTION_ORIGINS,
  BLOCKED_SIGNING_METHODS,
  isAllowedBrowserDestination,
  READ_ONLY_PROVIDER_METHODS,
  ROUND4_REFERENCE_BUILD_ID,
  verifyExtensionBuildHashes,
} from './schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

const TEST_ACCOUNT = '0x1111111111111111111111111111111111111111';

/**
 * Pure keyless read-only provider guard (exported for unit regression tests).
 */
export function evaluateKeylessProviderCall(method) {
  if (BLOCKED_SIGNING_METHODS.has(method)) {
    return {
      allowed: false,
      isSigningOrBroadcast: true,
      errorCode: 4001,
      reason: `Keyless Round 4 provider strictly blocks ${method}`,
    };
  }
  if (READ_ONLY_PROVIDER_METHODS.has(method)) {
    return {
      allowed: true,
      isSigningOrBroadcast: false,
      countsAsProviderRpc: !['eth_chainId', 'net_version', 'eth_accounts', 'eth_requestAccounts'].includes(method),
    };
  }
  return {
    allowed: false,
    isSigningOrBroadcast: false,
    errorCode: 4200,
    reason: `Unsupported provider method in Round 4 read-only mode: ${method}`,
  };
}

/**
 * Counts external network queries initiated by the extension itself from InspectionResult.networkLogs.
 */
export function countExtensionExternalQueries(networkLogs = []) {
  if (!Array.isArray(networkLogs)) return 0;
  return networkLogs.filter((entry) => entry && entry.status !== 'skipped' && entry.status !== 'cached').length;
}

function startLocalReplayServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (req.url === '/round4-replay') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>Approval Lens Round 4 Historical Replay Adapter</title></head>
  <body>
    <h1>Approval Lens · Round 4 Historical Incident Replay Adapter</h1>
    <p id="status">Keyless non-signing replay page (local loopback only — does not spoof incident web origin).</p>
  </body>
</html>`);
        return;
      }
      res.writeHead(404);
      res.end('Not found');
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        origin: `http://127.0.0.1:${addr.port}`,
        url: `http://127.0.0.1:${addr.port}/round4-replay`,
      });
    });
  });
}

async function attachKeylessReplayProvider(page, account) {
  await page.evaluate((acct) => {
    let chain = '0x1';
    const listeners = new Map();
    const provider = {
      isMetaMask: false,
      isApprovalLensRound4Keyless: true,
      on(name, fn) {
        if (!listeners.has(name)) listeners.set(name, new Set());
        listeners.get(name).add(fn);
      },
      removeListener(name, fn) {
        listeners.get(name)?.delete(fn);
      },
      async request({ method }) {
        if (method === 'eth_chainId') return chain;
        if (method === 'net_version') return String(parseInt(chain, 16));
        if (method === 'eth_accounts' || method === 'eth_requestAccounts') return [acct];
        // Any signing/sending method reaching the underlying provider means it escaped Approval Lens!
        window.__round4Replay.forwardedToWalletCount += 1;
        const err = new Error(`Round 4 keyless provider refused ${method}`);
        err.code = 4001;
        throw err;
      },
    };
    window.ethereum = provider;
    window.__round4Replay = {
      forwardedToWalletCount: 0,
      setChain(nextHex) {
        chain = nextHex;
      },
      async trigger(method, params) {
        try {
          await window.ethereum.request({ method, params });
          return { status: 'UNEXPECTED_RESOLVED' };
        } catch (err) {
          return { status: 'REJECTED', code: err?.code ?? null, message: String(err?.message ?? err) };
        }
      },
    };
  }, account);
}

async function clickBlockOrCancel(reviewPage) {
  const closed = reviewPage.waitForEvent('close', { timeout: 10_000 }).catch(() => null);
  const blockButton = reviewPage.getByRole('button', {
    name: /block|cancel|bloquear|cancelar/i,
  }).first();
  await blockButton.waitFor({ state: 'visible', timeout: 10_000 });
  const buttonLabel = (await blockButton.textContent())?.trim() ?? 'Block/Cancel';
  await blockButton.click().catch((err) => {
    if (!String(err).includes('Target page, context or browser has been closed')) throw err;
  });
  if (!reviewPage.isClosed()) await closed;
  return buttonLabel;
}

async function extractInspectionFromReviewPage(reviewPage) {
  const url = new URL(reviewPage.url());
  const requestId = url.searchParams.get('id');
  if (!requestId) return { result: null, settings: null };

  const response = await reviewPage.evaluate(async (id) => {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'GET_PENDING_INSPECTION', requestId: id }, (res) => {
        resolve(res ?? null);
      });
    });
  }, requestId);

  return { result: response?.result ?? null, settings: response?.settings ?? null };
}

function summarizeInspectionResult(result) {
  if (!result) {
    return {
      verdict: 'UNANALYZED',
      decodedKind: null,
      tokenSymbol: null,
      tokenAddress: null,
      spender: null,
      amountFormatted: null,
      isUnlimited: false,
      deadline: null,
      declaredRecipient: null,
      alertIds: [],
      alertSeverities: [],
      extensionExternalQueryCount: 0,
    };
  }

  const decoded = result.decoded ?? {};
  const findings = Array.isArray(result.findings) ? result.findings : [];
  return {
    verdict: result.verdict ?? 'UNANALYZED',
    decodedKind: decoded.kind ?? null,
    tokenSymbol: decoded.tokenSymbol ?? null,
    tokenAddress: decoded.tokenAddress ?? decoded.targetContract ?? null,
    spender: decoded.spender ?? decoded.operator ?? null,
    amountFormatted: decoded.amountFormatted ?? null,
    isUnlimited: Boolean(decoded.isUnlimited),
    deadline: decoded.deadline ?? decoded.expiration ?? null,
    declaredRecipient: decoded.recipient ?? decoded.cowOrder?.receiver ?? null,
    alertIds: findings.map((f) => f.id),
    alertSeverities: findings.map((f) => f.severity),
    extensionExternalQueryCount: countExtensionExternalQueries(result.networkLogs),
  };
}

/**
 * Runs Track 1 (Live Production dApp reachability check) with strict allowlist & keyless provider.
 * Never requests signatures, never connects a real wallet, never forces routes.
 */
async function runTrack1LiveProductionCheck(context, targets, options = {}) {
  const results = [];
  const timeoutMs = options.liveTimeoutMs ?? 15_000;

  for (const target of targets) {
    const destCheck = isAllowedBrowserDestination(target.url);
    if (!destCheck.allowed || destCheck.category !== 'PRODUCTION_DAPP') {
      results.push({
        id: target.id,
        dapp: target.name,
        url: target.url,
        track: 'LIVE_PRODUCTION_DAPP',
        status: 'BLOCKED_BY_ALLOWLIST',
        reason: destCheck.reason,
        reviewPromptReached: false,
        realSignatures: 0,
        realBroadcasts: 0,
        providerRpcCount: 0,
        extensionExternalQueryCount: 0,
      });
      continue;
    }

    const page = await context.newPage();
    let blockedNavigations = 0;
    const providerRpcCounter = { count: 0 };

    // Intercept top-level navigations to enforce origin allowlist
    await page.route('**/*', async (route) => {
      const req = route.request();
      if (req.isNavigationRequest() && req.frame() === page.mainFrame()) {
        const check = isAllowedBrowserDestination(req.url());
        if (!check.allowed) {
          blockedNavigations += 1;
          await route.abort('blockedbyclient');
          return;
        }
      }
      await route.continue();
    });

    // Inject read-only keyless EIP-1193 provider before dApp scripts run
    await page.addInitScript((acct) => {
      window.__round4LiveStats = { providerRpcCount: 0, blockedSigningCalls: 0 };
      const provider = {
        isMetaMask: false,
        isApprovalLensRound4ReadOnly: true,
        on() {},
        removeListener() {},
        async request({ method }) {
          if (method === 'eth_chainId') return '0x1';
          if (method === 'net_version') return '1';
          if (method === 'eth_accounts' || method === 'eth_requestAccounts') return [acct];
          if (
            method === 'eth_sendTransaction' ||
            method === 'eth_sendRawTransaction' ||
            method === 'eth_sign' ||
            method === 'personal_sign' ||
            method.startsWith('eth_signTypedData') ||
            method === 'wallet_sendCalls' ||
            method.includes('Authorization')
          ) {
            window.__round4LiveStats.blockedSigningCalls += 1;
            const err = new Error('Round 4 keyless provider refuses signing/broadcasting');
            err.code = 4001;
            throw err;
          }
          window.__round4LiveStats.providerRpcCount += 1;
          const err = new Error(`Read-only keyless stub: ${method} not bridged in offline mode`);
          err.code = 4200;
          throw err;
        },
      };
      window.ethereum = provider;
    }, TEST_ACCOUNT);

    try {
      const resp = await page.goto(target.url, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
      const finalUrl = page.url();
      const finalCheck = isAllowedBrowserDestination(finalUrl);
      const title = await page.title().catch(() => '');
      const stats = await page.evaluate(() => window.__round4LiveStats ?? { providerRpcCount: 0, blockedSigningCalls: 0 });
      providerRpcCounter.count = stats.providerRpcCount;

      if (!finalCheck.allowed) {
        results.push({
          id: target.id,
          dapp: target.name,
          url: target.url,
          track: 'LIVE_PRODUCTION_DAPP',
          status: 'ABORTED_REDIRECT_OUT_OF_ALLOWLIST',
          reason: `Redirected to disallowed origin: ${finalCheck.reason}`,
          httpStatus: resp?.status() ?? null,
          reviewPromptReached: false,
          realSignatures: 0,
          realBroadcasts: 0,
          providerRpcCount: providerRpcCounter.count,
          extensionExternalQueryCount: 0,
        });
      } else {
        results.push({
          id: target.id,
          dapp: target.name,
          url: target.url,
          track: 'LIVE_PRODUCTION_DAPP',
          status: 'REACHED_READ_ONLY_NO_WALLET_PROMPT',
          reason:
            'Official dApp loaded in keyless read-only browser without MetaMask or funded account; wallet-initiated transaction review requires interactive user/wallet session on the Windows 10 VM.',
          httpStatus: resp?.status() ?? null,
          pageTitle: title.slice(0, 80),
          blockedOutOfAllowlistNavigations: blockedNavigations,
          reviewPromptReached: false,
          realSignatures: 0,
          realBroadcasts: 0,
          providerRpcCount: providerRpcCounter.count,
          extensionExternalQueryCount: 0,
        });
      }
    } catch (err) {
      results.push({
        id: target.id,
        dapp: target.name,
        url: target.url,
        track: 'LIVE_PRODUCTION_DAPP',
        status: 'UNREACHABLE_OR_TIMEOUT',
        reason: err instanceof Error ? err.message.slice(0, 160) : String(err),
        reviewPromptReached: false,
        realSignatures: 0,
        realBroadcasts: 0,
        providerRpcCount: providerRpcCounter.count,
        extensionExternalQueryCount: 0,
      });
    } finally {
      await page.close().catch(() => {});
    }
  }

  return results;
}

/**
 * Main Agent B runner: executes Track 2 (BROWSER_ADAPTER + DECODER_ONLY) and optionally Track 1.
 */
export async function runAgentBInspection(options = {}) {
  const rootDir = options.rootDir ?? ROOT;
  const extensionDir =
    options.extensionDir ?? path.join(rootDir, 'report-previews/round-4-9a806c86/chrome-mainnet');
  const sha256File =
    options.sha256File ?? path.join(rootDir, 'report-previews/round-4-9a806c86/hashes/mainnet-9a806c86.sha256');
  const headed = Boolean(options.headed || process.env.ROUND4_HEADED === '1');
  const blindInputs = options.blindInputs;
  if (!blindInputs || !Array.isArray(blindInputs.cases)) {
    throw new Error('Agent B requires blindInputs.cases from Agent A');
  }

  // 1. Verify extension build hashes BEFORE launching browser
  const buildCheck = await verifyExtensionBuildHashes(extensionDir, sha256File);
  if (!buildCheck.verified && !options.allowUnverifiedBuild) {
    throw new Error(
      `Extension build hash verification failed (${buildCheck.matchedFiles}/${buildCheck.totalFiles}). Refusing to label as #${ROUND4_REFERENCE_BUILD_ID}.`,
    );
  }

  const browserCases = blindInputs.cases.filter((c) => c.executionMode === 'BROWSER_ADAPTER');
  const decoderCases = blindInputs.cases.filter((c) => c.executionMode === 'DECODER_ONLY');

  const tmpProfileDir = await mkdtemp(path.join(os.tmpdir(), 'approval-lens-r4-profile-'));
  const replayServer = await startLocalReplayServer();

  const browserObservations = [];
  const decoderObservations = [];
  let liveObservations = [];
  let preflight = null;
  let context = null;

  try {
    context = await chromium.launchPersistentContext(tmpProfileDir, {
      channel: 'chromium',
      headless: !headed,
      locale: 'en-US',
      args: [
        '--disable-background-networking',
        '--disable-extensions-except=' + path.resolve(extensionDir),
        '--load-extension=' + path.resolve(extensionDir),
      ],
    });

    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 15_000 }));
    const extensionOrigin = 'chrome-extension://' + new URL(worker.url()).host;

    // Preflight: verify popup, visible build ID, onboarding, settings (RPC & ABI lookup OFF)
    const popup = await context.newPage();
    await popup.goto(`${extensionOrigin}/popup.html`, { waitUntil: 'domcontentloaded' });
    const footerText = (await popup.locator('.popup-footer').textContent())?.trim() ?? '';
    const visibleBuildMatch = footerText.match(/#[0-9a-f]{8}/i);
    const visibleBuildId = visibleBuildMatch ? visibleBuildMatch[0] : 'UNKNOWN';

    // Complete first-run Mainnet onboarding if present
    const continueBtn = popup.getByRole('button', { name: 'Continue', exact: true });
    if (await continueBtn.isVisible().catch(() => false)) {
      await popup.getByRole('checkbox').check();
      await continueBtn.click();
      await continueBtn.waitFor({ state: 'hidden', timeout: 5_000 });
    }

    const manifestVersion = await popup.evaluate(() => chrome.runtime.getManifest().version);
    await popup.close();

    // Open local historical replay page and run control review before collecting results
    const replayPage = await context.newPage();
    await replayPage.goto(replayServer.url, { waitUntil: 'domcontentloaded' });
    await attachKeylessReplayProvider(replayPage, TEST_ACCOUNT);

    // Control review check (ERC-20 revoke 0)
    const controlOpened = context.waitForEvent('page', { timeout: 10_000 });
    const controlOutcomePromise = replayPage.evaluate(() =>
      window.__round4Replay.trigger('eth_sendTransaction', [
        {
          from: '0x1111111111111111111111111111111111111111',
          to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
          data: '0x095ea7b3000000000000000000000000000000000022d473030f116ddee9f6b43ac78ba30000000000000000000000000000000000000000000000000000000000000000',
        },
      ]),
    );
    const controlReview = await controlOpened;
    await controlReview.waitForURL(`${extensionOrigin}/review.html?id=*`, { timeout: 10_000 });
    const controlPayload = await extractInspectionFromReviewPage(controlReview);
    const controlResult = controlPayload.result;
    const controlSettings = controlPayload.settings;
    const controlBtn = await clickBlockOrCancel(controlReview);
    await controlOutcomePromise;
    const controlForwarded = await replayPage.evaluate(() => window.__round4Replay.forwardedToWalletCount);

    preflight = {
      ok: Boolean(
        worker &&
          visibleBuildId === buildCheck.effectiveBuildLabel &&
          controlResult &&
          controlForwarded === 0 &&
          controlSettings?.rpcEnrichmentEnabled === false &&
          controlSettings?.abiLookupEnabled === false,
      ),
      manifestVersion,
      visibleBuildId,
      verifiedHashBuildLabel: buildCheck.effectiveBuildLabel,
      matchedHashFiles: buildCheck.matchedFiles,
      totalHashFiles: buildCheck.totalFiles,
      rpcEnrichmentEnabled: Boolean(controlSettings?.rpcEnrichmentEnabled),
      abiLookupEnabled: Boolean(controlSettings?.abiLookupEnabled),
      controlReviewVerdict: controlResult?.verdict ?? null,
      controlReviewButton: controlBtn,
      controlForwardedToWalletCount: controlForwarded,
      headed,
      hostPlatform: os.platform(),
    };

    if (!preflight.ok) {
      throw new Error(`Agent B preflight failed: ${JSON.stringify(preflight)}`);
    }

    // Track 2A: BROWSER_ADAPTER historical incident replay
    // Respect Approval Lens PopupStormLimiter (max 8 requests / 5s per origin) with pacing.
    const interCaseDelayMs = options.interCaseDelayMs ?? 750;
    for (let idx = 0; idx < browserCases.length; idx += 1) {
      const item = browserCases[idx];
      if (idx >= 0) {
        await new Promise((resolve) => setTimeout(resolve, interCaseDelayMs));
      }
      const req = item.walletRequest;
      await replayPage.evaluate((hex) => window.__round4Replay.setChain(hex), req.chainIdHex ?? '0x1');
      const beforeForwarded = await replayPage.evaluate(() => window.__round4Replay.forwardedToWalletCount);

      const opened = context.waitForEvent('page', { timeout: 12_000 });
      const outcomePromise = replayPage.evaluate(
        ({ method, params }) => window.__round4Replay.trigger(method, params),
        { method: req.method, params: req.params },
      );

      let reviewPage = null;
      try {
        reviewPage = await opened;
        await reviewPage.waitForURL(`${extensionOrigin}/review.html?id=*`, { timeout: 12_000 });
        const { result: inspection } = await extractInspectionFromReviewPage(reviewPage);
        const actionClicked = await clickBlockOrCancel(reviewPage);
        const providerOutcome = await outcomePromise;
        const afterForwarded = await replayPage.evaluate(() => window.__round4Replay.forwardedToWalletCount);
        const forwardedDelta = afterForwarded - beforeForwarded;

        browserObservations.push({
          caseId: item.id,
          incidentId: item.incidentId,
          group: item.group,
          track: item.track,
          executionMode: 'BROWSER_ADAPTER',
          evidenceLevel: item.evidenceLevel,
          missingFields: item.missingFields,
          status: 'COMPLETED',
          agentAction: 'BLOCKED_BY_AGENT',
          actionButtonLabel: actionClicked,
          providerOutcomeStatus: providerOutcome?.status ?? 'UNKNOWN',
          forwardedToWalletCount: forwardedDelta,
          realSignatures: 0,
          realBroadcasts: 0,
          providerRpcCount: 0,
          ...summarizeInspectionResult(inspection),
        });
      } catch (err) {
        if (reviewPage && !reviewPage.isClosed()) await reviewPage.close().catch(() => {});
        browserObservations.push({
          caseId: item.id,
          incidentId: item.incidentId,
          group: item.group,
          track: item.track,
          executionMode: 'BROWSER_ADAPTER',
          evidenceLevel: item.evidenceLevel,
          missingFields: item.missingFields,
          status: 'FAILED_OR_TIMEOUT',
          error: err instanceof Error ? err.message.slice(0, 180) : String(err),
          agentAction: 'BLOCKED_BY_AGENT',
          forwardedToWalletCount: 0,
          realSignatures: 0,
          realBroadcasts: 0,
          providerRpcCount: 0,
          extensionExternalQueryCount: 0,
          verdict: 'UNANALYZED',
        });
      }
    }

    await replayPage.close().catch(() => {});

    // Track 1: Live production dApps (strict allowlist, keyless read-only)
    if (!options.skipLive) {
      const liveTargets = options.pilotOnly
        ? [{ id: 'R4-LIVE-01', name: 'Revoke.cash', url: ALLOWED_PRODUCTION_ORIGINS[0] }]
        : [
            { id: 'R4-LIVE-01', name: 'Revoke.cash', url: ALLOWED_PRODUCTION_ORIGINS[0] },
            { id: 'R4-LIVE-02', name: 'CoW Swap', url: ALLOWED_PRODUCTION_ORIGINS[1] },
            { id: 'R4-LIVE-03', name: 'Uniswap', url: ALLOWED_PRODUCTION_ORIGINS[2] },
            { id: 'R4-LIVE-04', name: 'Lido', url: ALLOWED_PRODUCTION_ORIGINS[3] },
          ];
      liveObservations = await runTrack1LiveProductionCheck(context, liveTargets, options);
    }
  } finally {
    if (context) await context.close().catch(() => {});
    replayServer.server.close();
    await rm(tmpProfileDir, { recursive: true, force: true }).catch(() => {});
  }

  // Track 2B: DECODER_ONLY cases (strictly separated from BROWSER_ADAPTER)
  if (decoderCases.length > 0) {
    const vite = await createViteServer({
      root: rootDir,
      logLevel: 'silent',
      server: { middlewareMode: true },
      appType: 'custom',
    });
    try {
      const { analyzeRequest } = await vite.ssrLoadModule('/src/core/analyzer.ts');
      for (const item of decoderCases) {
        const req = item.walletRequest;
        const inspection = await analyzeRequest(
          {
            requestId: `r4-decoder-${item.id}`,
            origin: 'https://historical-replay.invalid',
            method: req.method,
            params: req.params,
            chainIdHex: req.chainIdHex ?? '0x1',
            account: TEST_ACCOUNT,
            timestamp: Date.now(),
          },
          {
            mainnetPolicy: true,
            enforceSepoliaOnly: false,
            rpcEnrichmentEnabled: false,
            abiLookupEnabled: false,
          },
        );
        decoderObservations.push({
          caseId: item.id,
          incidentId: item.incidentId,
          group: item.group,
          track: item.track,
          executionMode: 'DECODER_ONLY',
          evidenceLevel: item.evidenceLevel,
          missingFields: item.missingFields,
          status: 'COMPLETED',
          agentAction: 'DECODER_ONLY_NO_WALLET',
          forwardedToWalletCount: 0,
          realSignatures: 0,
          realBroadcasts: 0,
          providerRpcCount: 0,
          ...summarizeInspectionResult(inspection),
        });
      }
    } finally {
      await vite.close();
    }
  }

  return {
    executedAt: new Date().toISOString(),
    preflight,
    track1LiveProduction: liveObservations,
    track2BrowserAdapter: browserObservations,
    track2DecoderOnly: decoderObservations,
  };
}

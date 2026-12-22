#!/usr/bin/env node
/**
 * Agent B (Round 4.1.1) — Blind Browser & Decoder Runner + Interactive Live Production Pilot
 *
 * Hardening additions from the Round 4.1 independent review:
 *   - Distinguishes missing/absent networkLog (`NOT_MEASURED`) from empty list `[]` (`0`).
 *   - Explicitly tags counter basis (`MEASURED` vs `IMPOSSIBLE_BY_CONSTRUCTION` vs `NOT_MEASURED`).
 *   - Echoes `executedRequestHash` on every Track 2 observation so Agent C verifies the
 *     exact scheduled request payload was executed.
 *   - Captures `uiObservedText` (review.html DOM headline) separately from analyzer-extracted
 *     and evaluator-reconstructed fields.
 *   - Records chainId, reviewBuildId, and UI text on the live Revoke.cash pilot so Agent C
 *     validates all live facts independently of `status`.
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
  computeRequestPayloadHash,
  isAllowedBrowserDestination,
  ROUND4_REFERENCE_BUILD_ID,
  verifyExtensionBuildHashes,
} from './r4_1-schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

const TEST_ACCOUNT = '0x1111111111111111111111111111111111111111';
const PUBLIC_DOC_DUMMY_ADDRESS = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';

const FORBIDDEN_BLIND_KEYS = [
  'id',
  'caseId',
  'title',
  'group',
  'incidentId',
  'expectedClass',
  'labelRationale',
  'provenance',
  'expectedFields',
];

export function assertBlindInputIsOpaque(item) {
  if (!item || typeof item !== 'object') {
    throw new Error('Blind input item must be an object');
  }
  for (const key of FORBIDDEN_BLIND_KEYS) {
    if (key in item) {
      throw new Error(`Blind execution violation: Agent B input leaked forbidden field "${key}"`);
    }
  }
  if (typeof item.opaqueId !== 'string' || !/^BLIND-\d+$/.test(item.opaqueId)) {
    throw new Error(`Blind execution violation: invalid opaqueId "${String(item.opaqueId)}"`);
  }
}

/**
 * Strictly separates missing/absent networkLog ('NOT_MEASURED') from an explicit empty array [] (0).
 */
export function countExecutedNetworkLogQueries(networkLog) {
  if (!Array.isArray(networkLog)) return 'NOT_MEASURED';
  return networkLog.filter((e) => e && e.status !== 'skipped' && e.status !== 'cached').length;
}

function formatBigIntDecimal(rawStr, decimals, symbol, isUnlimited) {
  if (isUnlimited) return symbol ? `Unlimited ${symbol}` : 'Unlimited';
  if (rawStr == null || !/^\d+$/.test(String(rawStr))) return null;
  if (typeof decimals !== 'number' || !Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    return `${rawStr} raw`;
  }
  const digits = String(rawStr).padStart(decimals + 1, '0');
  const whole = digits.slice(0, digits.length - decimals);
  const frac = digits.slice(whole.length).replace(/0+$/, '');
  const numStr = BigInt(whole).toLocaleString('en-US');
  const val = frac ? `${numStr}.${frac}` : numStr;
  return symbol ? `${val} ${symbol}` : val;
}

function flattenDecodedActions(action) {
  if (!action) return [];
  const out = [action];
  if (Array.isArray(action.subActions)) {
    for (const sub of action.subActions) {
      out.push(...flattenDecodedActions(sub));
    }
  }
  return out;
}

/**
 * Extracts structured fields from InspectionResult while clearly separating:
 *   - analyzerExtracted fields
 *   - evaluatorReconstructed fields (e.g. formatted string, Seaport offer fallback)
 *   - uiObservedText (captured separately from review.html DOM)
 */
export function extractStructuredFieldsFromResult(result, uiObservedText = null) {
  if (!result) {
    return {
      verdict: 'UNANALYZED',
      decodedKind: null,
      analyzerConfidence: null,
      unresolvedConfidenceItems: [],
      chainId: null,
      assetAddress: null,
      assetSymbol: null,
      amountRaw: null,
      amountFormatted: null,
      isUnlimited: false,
      spenderOrAuthorized: null,
      declaredRecipient: null,
      deadlineOrExpiration: null,
      alertIds: [],
      alertSeverities: [],
      extensionExternalQueryCount: 'NOT_MEASURED',
      fieldSourceProvenance: {
        analyzerExtracted: [],
        evaluatorReconstructed: [],
        uiObservedText,
      },
    };
  }

  const root = result.decoded ?? {};
  const actions = flattenDecodedActions(root);
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const chainHex = result.request?.chainIdHex;
  const chainId =
    typeof chainHex === 'string' && chainHex.startsWith('0x')
      ? Number.parseInt(chainHex, 16)
      : (result.onChain?.chainId ?? null);

  const knownMeta = new Map();
  for (const f of findings) {
    if (f.id === 'KNOWN_CONTRACT_LABEL' && f.details && typeof f.details.address === 'string') {
      knownMeta.set(f.details.address.toLowerCase(), f.details);
    }
  }

  const evaluatorReconstructedFields = [];

  const primaryPerm =
    root.kind === 'MULTICALL'
      ? actions.slice(1).find((a) =>
          [
            'ERC20_APPROVE',
            'ERC20_INCREASE_ALLOWANCE',
            'NFT_SET_APPROVAL_FOR_ALL',
            'EIP2612_PERMIT',
            'PERMIT2_SINGLE',
            'PERMIT2_BATCH',
            'EIP7702_AUTHORIZATION',
          ].includes(a.kind),
        ) ?? root
      : root;

  const firstSubWithToken = primaryPerm.tokenAddress
    ? primaryPerm
    : (primaryPerm.subActions ?? []).find((s) => s.tokenAddress) ?? primaryPerm;

  let assetAddress =
    firstSubWithToken.tokenAddress ?? primaryPerm.cowOrderDetails?.sellToken ?? null;

  if (!assetAddress && primaryPerm.kind === 'NFT_SET_APPROVAL_FOR_ALL') {
    assetAddress = primaryPerm.targetContract ?? null;
  }
  if (!assetAddress && primaryPerm.functionName === 'stETH.submit(address)') {
    assetAddress = primaryPerm.targetContract ?? null;
  }
  if (!assetAddress && primaryPerm.kind === 'SEAPORT_ORDER') {
    const offerArg = (primaryPerm.decodedArgs ?? []).find((a) => a.name === 'offerToken');
    assetAddress = offerArg?.value ?? null;
    if (!assetAddress && typeof result.request?.params?.[1] === 'string') {
      try {
        const parsed = JSON.parse(result.request.params[1]);
        assetAddress = parsed?.message?.offer?.[0]?.token ?? null;
        if (assetAddress) evaluatorReconstructedFields.push('assetAddress');
      } catch {
        // ignore
      }
    }
  }

  const isNativeStakeOrTx =
    primaryPerm.kind === 'NATIVE_TRANSFER' ||
    primaryPerm.inputIsNative === true ||
    primaryPerm.functionName === 'stETH.submit(address)';

  const meta = assetAddress ? knownMeta.get(assetAddress.toLowerCase()) : null;
  const nativeSymbol = chainId === 137 ? 'POL' : 'ETH';
  const assetSymbol = isNativeStakeOrTx
    ? nativeSymbol
    : typeof meta?.symbol === 'string'
      ? meta.symbol
      : (firstSubWithToken.tokenSymbol ?? result.assessment?.exposure?.tokenSymbol ?? null);
  if (assetSymbol && !firstSubWithToken.tokenSymbol && !result.assessment?.exposure?.tokenSymbol) {
    evaluatorReconstructedFields.push('assetSymbol');
  }

  const decimals = isNativeStakeOrTx
    ? 18
    : typeof meta?.decimals === 'number'
      ? meta.decimals
      : (firstSubWithToken.tokenDecimals ?? null);

  let amountRaw =
    firstSubWithToken.amountRaw ??
    (isNativeStakeOrTx ? primaryPerm.nativeValueRaw : null) ??
    primaryPerm.cowOrderDetails?.sellAmountRaw ??
    null;

  if (
    !amountRaw &&
    primaryPerm.kind === 'SEAPORT_ORDER' &&
    typeof result.request?.params?.[1] === 'string'
  ) {
    try {
      const parsed = JSON.parse(result.request.params[1]);
      amountRaw = parsed?.message?.offer?.[0]?.startAmount ?? null;
      if (amountRaw) evaluatorReconstructedFields.push('amountRaw');
    } catch {
      // ignore
    }
  }

  const isUnlimited = Boolean(
    firstSubWithToken.isUnlimited ||
      primaryPerm.isUnlimited ||
      (primaryPerm.kind === 'NFT_SET_APPROVAL_FOR_ALL' && primaryPerm.approved === true),
  );

  const amountFormatted =
    primaryPerm.kind === 'NFT_SET_APPROVAL_FOR_ALL' ||
    primaryPerm.kind === 'SEAPORT_ORDER' ||
    primaryPerm.kind === 'EIP7702_AUTHORIZATION' ||
    primaryPerm.kind === 'RAW_ETH_SIGN'
      ? null
      : formatBigIntDecimal(amountRaw, decimals, assetSymbol, isUnlimited);
  if (amountFormatted !== null) {
    evaluatorReconstructedFields.push('amountFormatted');
  }

  let spenderOrAuthorized =
    primaryPerm.spender ??
    firstSubWithToken.spender ??
    primaryPerm.eip7702Details?.delegates?.[0] ??
    null;

  if (
    !spenderOrAuthorized &&
    (primaryPerm.kind === 'SEAPORT_ORDER' || primaryPerm.kind === 'COW_ORDER')
  ) {
    spenderOrAuthorized = primaryPerm.targetContract ?? null;
  }

  const declaredRecipient =
    primaryPerm.recipient ??
    primaryPerm.cowOrderDetails?.receiver ??
    primaryPerm.seaportDetails?.recipients?.[0] ??
    null;

  const deadlineOrExpiration =
    firstSubWithToken.deadline ?? primaryPerm.deadline ?? primaryPerm.sigDeadline ?? null;

  const analyzerExtractedFields = [
    'verdict',
    'decodedKind',
    'analyzerConfidence',
    'chainId',
    'isUnlimited',
    'spenderOrAuthorized',
    'declaredRecipient',
    'deadlineOrExpiration',
    'alertIds',
    'extensionExternalQueryCount',
  ];
  if (!evaluatorReconstructedFields.includes('assetAddress') && assetAddress) {
    analyzerExtractedFields.push('assetAddress');
  }
  if (!evaluatorReconstructedFields.includes('amountRaw') && amountRaw !== null) {
    analyzerExtractedFields.push('amountRaw');
  }

  return {
    verdict: result.verdict ?? 'UNANALYZED',
    decodedKind: root.kind ?? null,
    analyzerConfidence: result.assessment?.confidence?.classification ?? null,
    unresolvedConfidenceItems: result.assessment?.confidence?.unresolvedItems ?? [],
    chainId,
    assetAddress,
    assetSymbol,
    amountRaw,
    amountFormatted,
    isUnlimited,
    spenderOrAuthorized,
    declaredRecipient,
    deadlineOrExpiration,
    alertIds: findings.map((f) => f.id),
    alertSeverities: findings.map((f) => f.severity),
    extensionExternalQueryCount: countExecutedNetworkLogQueries(result.networkLog),
    fieldSourceProvenance: {
      analyzerExtracted: analyzerExtractedFields,
      evaluatorReconstructed: evaluatorReconstructedFields,
      uiObservedText,
    },
  };
}

function startLocalReplayServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (req.url === '/round4-1-replay') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>Approval Lens Round 4.1 Blind Replay Adapter</title></head>
  <body><p>Blind keyless replay adapter (local loopback — never spoofs original web origin).</p></body>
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
        url: `http://127.0.0.1:${addr.port}/round4-1-replay`,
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
        window.__r41Replay.forwardedToWalletCount += 1;
        const err = new Error(`Round 4.1 keyless provider refused ${method}`);
        err.code = 4001;
        throw err;
      },
    };
    window.ethereum = provider;
    window.__r41Replay = {
      forwardedToWalletCount: 0,
      setChain(nextHex) {
        chain = nextHex;
      },
      async trigger(method, params) {
        try {
          await window.ethereum.request({ method, params });
          return { status: 'UNEXPECTED_RESOLVED' };
        } catch (err) {
          return { status: 'REJECTED', code: err?.code ?? null };
        }
      },
    };
  }, account);
}

async function extractInspectionAndUiFromReviewPage(reviewPage) {
  const url = new URL(reviewPage.url());
  const requestId = url.searchParams.get('id');
  if (!requestId) return { result: null, settings: null, uiObservedText: null };

  // Wait briefly for React review UI to render a heading/verdict text
  await reviewPage.locator('h1, h2, .verdict-headline').first().waitFor({ state: 'visible', timeout: 5_000 }).catch(() => {});
  const uiObservedText = await reviewPage
    .evaluate(() => {
      const h1 = document.querySelector('h1, .review-title, .intent-title')?.textContent?.trim() ?? null;
      const verdict = document.querySelector('.verdict-banner, .verdict-conclusion, [data-verdict]')?.textContent?.trim() ?? null;
      return { heading: h1, verdictBanner: verdict ? verdict.slice(0, 140) : null };
    })
    .catch(() => null);

  const response = await reviewPage.evaluate(async (id) => {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'GET_PENDING_INSPECTION', requestId: id }, (res) => {
        resolve(res ?? null);
      });
    });
  }, requestId);

  return {
    result: response?.result ?? null,
    settings: response?.settings ?? null,
    uiObservedText,
  };
}

async function clickBlockOrCancel(reviewPage) {
  const closed = reviewPage.waitForEvent('close', { timeout: 10_000 }).catch(() => null);
  const blockButton = reviewPage
    .getByRole('button', { name: /block|cancel|bloquear|cancelar/i })
    .first();
  await blockButton.waitFor({ state: 'visible', timeout: 10_000 });
  const label = (await blockButton.textContent())?.trim() ?? 'Block/Cancel';
  await blockButton.click().catch((err) => {
    if (!String(err).includes('Target page, context or browser has been closed')) throw err;
  });
  if (!reviewPage.isClosed()) await closed;
  return label;
}

async function runInteractiveRevokeCashPilot(context, extensionOrigin, options = {}) {
  const timeoutMs = options.liveTimeoutMs ?? 30_000;
  const targetOrigin = ALLOWED_PRODUCTION_ORIGINS[0];
  const page = await context.newPage();

  let blockedOutOfAllowlistNavigations = 0;
  const stages = {
    visit: { reached: false, httpStatus: null, finalUrl: null, detail: null },
    actionAttempted: { reached: false, connectedReadOnlyAccount: null, actionSelector: null, detail: null },
    requestObserved: { reached: false, correlatedOrigin: null, correlatedMethod: null, chainId: null, detail: null },
    reviewDisplayed: {
      reached: false,
      reviewUrlMatched: false,
      reviewBuildId: null,
      verdict: null,
      decodedKind: null,
      analyzerConfidence: null,
      amountRaw: null,
      isUnlimited: null,
      uiObservedText: null,
      detail: null,
    },
    blockConfirmed: { reached: false, buttonClicked: null, reviewWindowClosed: false, detail: null },
  };

  let telemetry = {
    forwardedToWalletCount: 'NOT_MEASURED',
    realSignatures: 'NOT_MEASURED',
    realBroadcasts: 'NOT_MEASURED',
    providerRpcCount: 'NOT_MEASURED',
    extensionExternalQueryCount: 'NOT_MEASURED',
  };

  let stopReason = null;

  await page.route('**/*', async (route) => {
    const req = route.request();
    if (req.isNavigationRequest() && req.frame() === page.mainFrame()) {
      const check = isAllowedBrowserDestination(req.url());
      if (!check.allowed) {
        blockedOutOfAllowlistNavigations += 1;
        await route.abort('blockedbyclient');
        return;
      }
    }
    await route.continue();
  });

  await page.addInitScript((acct) => {
    window.__r41LiveProviderStats = {
      initialized: true,
      methodsCalled: [],
      providerRpcCount: 0,
      forwardedToWalletCount: 0,
      realSignatures: 0,
      realBroadcasts: 0,
    };
    const listeners = new Map();
    const provider = {
      isMetaMask: true,
      isApprovalLensRound4Keyless: true,
      on(name, fn) {
        if (!listeners.has(name)) listeners.set(name, new Set());
        listeners.get(name).add(fn);
      },
      removeListener(name, fn) {
        listeners.get(name)?.delete(fn);
      },
      async request({ method, params }) {
        window.__r41LiveProviderStats.methodsCalled.push(method);
        if (method === 'eth_chainId') return '0x1';
        if (method === 'net_version') return '1';
        if (method === 'eth_accounts' || method === 'eth_requestAccounts') return [acct];
        if (method === 'wallet_getCapabilities') return {};
        if (
          [
            'eth_blockNumber',
            'eth_getBalance',
            'eth_call',
            'eth_estimateGas',
            'eth_gasPrice',
            'eth_maxPriorityFeePerGas',
            'eth_feeHistory',
            'eth_getCode',
            'eth_getLogs',
            'eth_getTransactionCount',
          ].includes(method)
        ) {
          window.__r41LiveProviderStats.providerRpcCount += 1;
          const resp = await fetch('https://eth.drpc.org', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
          });
          const json = await resp.json();
          if (json.error) {
            const err = new Error(json.error.message || 'Read-only RPC error');
            err.code = json.error.code ?? -32603;
            throw err;
          }
          return json.result;
        }
        window.__r41LiveProviderStats.forwardedToWalletCount += 1;
        const err = new Error(`Round 4.1 keyless provider strictly blocked ${method}`);
        err.code = 4001;
        throw err;
      },
    };
    window.ethereum = provider;
    const info = {
      uuid: '350670db-19fa-4704-a166-e52e178b59d2',
      name: 'Round4 Keyless ReadOnly',
      icon: 'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=',
      rdns: 'io.metamask',
    };
    const announce = () => {
      window.dispatchEvent(
        new CustomEvent('eip6963:announceProvider', {
          detail: Object.freeze({ info, provider: window.ethereum }),
        }),
      );
    };
    window.addEventListener('eip6963:requestProvider', announce);
    setTimeout(announce, 0);
  }, PUBLIC_DOC_DUMMY_ADDRESS);

  try {
    const resp = await page.goto(`${targetOrigin}/`, {
      waitUntil: 'domcontentloaded',
      timeout: timeoutMs,
    });
    const finalCheck = isAllowedBrowserDestination(page.url());
    if (!finalCheck.allowed) {
      stopReason = `ABORTED_OUT_OF_ALLOWLIST:${finalCheck.reason}`;
      return {
        id: 'R41-LIVE-REVOKE-01',
        dapp: 'Revoke.cash',
        origin: targetOrigin,
        track: 'LIVE_PRODUCTION_DAPP',
        status: 'STOPPED_GUARDRAIL',
        stopReason,
        stages,
        telemetry,
        blockedOutOfAllowlistNavigations,
      };
    }

    await page.waitForTimeout(2000);
    const bodyLower = ((await page.locator('body').innerText().catch(() => '')) ?? '').toLowerCase();
    if (
      bodyLower.includes('verify you are human') ||
      bodyLower.includes('cloudflare turnstile') ||
      bodyLower.includes('captcha')
    ) {
      stopReason = 'STOPPED_CAPTCHA_OR_ANTIBOT_GATE';
      stages.visit = {
        reached: true,
        httpStatus: resp?.status() ?? null,
        finalUrl: page.url(),
        detail: 'Stopped immediately due to anti-bot/CAPTCHA gate per policy.',
      };
      return {
        id: 'R41-LIVE-REVOKE-01',
        dapp: 'Revoke.cash',
        origin: targetOrigin,
        track: 'LIVE_PRODUCTION_DAPP',
        status: 'STOPPED_GUARDRAIL',
        stopReason,
        stages,
        telemetry,
        blockedOutOfAllowlistNavigations,
      };
    }

    stages.visit = {
      reached: true,
      httpStatus: resp?.status() ?? null,
      finalUrl: page.url(),
      detail: 'Loaded official https://revoke.cash homepage in disposable profile.',
    };

    const connectBtn = page.getByRole('button', { name: /Connect Wallet/i }).first();
    if (await connectBtn.isVisible().catch(() => false)) {
      await connectBtn.click();
      await page.waitForTimeout(1000);
      const walletOption = page
        .getByRole('button', { name: /Round4 Keyless|MetaMask|Browser Wallet/i })
        .first();
      if (await walletOption.isVisible().catch(() => false)) {
        await walletOption.click();
        await page.waitForTimeout(1500);
      }
    }

    const checkConnectedBtn = page.getByRole('button', { name: /Check Connected Address/i }).first();
    if (await checkConnectedBtn.isVisible().catch(() => false)) {
      await checkConnectedBtn.click();
    } else {
      await page.goto(`${targetOrigin}/address/${PUBLIC_DOC_DUMMY_ADDRESS}?chainId=1`, {
        waitUntil: 'domcontentloaded',
        timeout: timeoutMs,
      });
    }

    const revokeBtns = page.getByRole('button', { name: /^Revoke$/i });
    await revokeBtns.first().waitFor({ state: 'visible', timeout: 15_000 }).catch(() => {});
    const revokeCount = await revokeBtns.count();

    if (revokeCount === 0) {
      const liveStats = await page
        .evaluate(() => window.__r41LiveProviderStats ?? null)
        .catch(() => null);
      if (liveStats?.initialized) {
        telemetry = {
          forwardedToWalletCount: liveStats.forwardedToWalletCount,
          realSignatures: liveStats.realSignatures,
          realBroadcasts: liveStats.realBroadcasts,
          providerRpcCount: liveStats.providerRpcCount,
          extensionExternalQueryCount: 'NOT_MEASURED',
        };
      }
      stopReason = 'NO_ACTIVE_REVOKE_BUTTON_RENDERED_IN_LIVE_UI';
      stages.actionAttempted = {
        reached: true,
        connectedReadOnlyAccount: '0x7099...79C8 (public Hardhat doc vector, keyless)',
        actionSelector: 'button[name="Revoke"]',
        detail: 'Connected keyless provider, but 0 active Revoke buttons rendered within timeout.',
      };
      return {
        id: 'R41-LIVE-REVOKE-01',
        dapp: 'Revoke.cash',
        origin: targetOrigin,
        track: 'LIVE_PRODUCTION_DAPP',
        status: 'IMPEDIMENT_RECORDED',
        stopReason,
        stages,
        telemetry,
        blockedOutOfAllowlistNavigations,
      };
    }

    stages.actionAttempted = {
      reached: true,
      connectedReadOnlyAccount: '0x7099...79C8 (public Hardhat doc vector, keyless)',
      actionSelector: 'button[name="Revoke"] (1 of ' + revokeCount + ')',
      detail: `Clicked real Revoke button on ${page.url()}`,
    };

    const reviewOpenedPromise = context.waitForEvent('page', { timeout: 12_000 }).catch(() => null);
    await revokeBtns.first().click();
    const reviewPage = await reviewOpenedPromise;

    if (!reviewPage) {
      const liveStats = await page
        .evaluate(() => window.__r41LiveProviderStats ?? null)
        .catch(() => null);
      if (liveStats?.initialized) {
        telemetry = {
          forwardedToWalletCount: liveStats.forwardedToWalletCount,
          realSignatures: liveStats.realSignatures,
          realBroadcasts: liveStats.realBroadcasts,
          providerRpcCount: liveStats.providerRpcCount,
          extensionExternalQueryCount: 'NOT_MEASURED',
        };
      }
      stopReason = 'NO_REVIEW_WINDOW_OPENED_AFTER_CLICK';
      return {
        id: 'R41-LIVE-REVOKE-01',
        dapp: 'Revoke.cash',
        origin: targetOrigin,
        track: 'LIVE_PRODUCTION_DAPP',
        status: 'IMPEDIMENT_RECORDED',
        stopReason,
        stages,
        telemetry,
        blockedOutOfAllowlistNavigations,
      };
    }

    await reviewPage.waitForURL(`${extensionOrigin}/review.html?id=*`, { timeout: 10_000 });
    const { result: inspection, uiObservedText } =
      await extractInspectionAndUiFromReviewPage(reviewPage);
    const extracted = extractStructuredFieldsFromResult(inspection, uiObservedText);

    const correlatedOrigin = inspection?.request?.origin ?? null;
    const correlatedMethod = inspection?.request?.method ?? null;
    const originMatches = correlatedOrigin === targetOrigin;

    stages.requestObserved = {
      reached: Boolean(inspection?.request && originMatches),
      correlatedOrigin,
      correlatedMethod,
      chainId: extracted.chainId,
      detail: originMatches
        ? `Correlated live request from ${correlatedOrigin} (${correlatedMethod}, chainId=${extracted.chainId})`
        : `Origin mismatch: expected ${targetOrigin}, got ${String(correlatedOrigin)}`,
    };

    stages.reviewDisplayed = {
      reached: Boolean(inspection),
      reviewUrlMatched: reviewPage.url().startsWith(`${extensionOrigin}/review.html?id=`),
      reviewBuildId: inspection?.buildId ?? null,
      verdict: extracted.verdict,
      decodedKind: extracted.decodedKind,
      analyzerConfidence: extracted.analyzerConfidence,
      amountRaw: extracted.amountRaw,
      isUnlimited: extracted.isUnlimited,
      uiObservedText,
      detail: `Review displayed verdict=${extracted.verdict}, kind=${extracted.decodedKind}, amountRaw=${extracted.amountRaw}, buildId=${inspection?.buildId ?? 'unknown'}`,
    };

    const buttonClicked = await clickBlockOrCancel(reviewPage);
    await page.waitForTimeout(800);
    const liveStats = await page.evaluate(() => window.__r41LiveProviderStats ?? null);

    telemetry = {
      forwardedToWalletCount: liveStats ? liveStats.forwardedToWalletCount : 'NOT_MEASURED',
      realSignatures: liveStats ? liveStats.realSignatures : 'NOT_MEASURED',
      realBroadcasts: liveStats ? liveStats.realBroadcasts : 'NOT_MEASURED',
      providerRpcCount: liveStats ? liveStats.providerRpcCount : 'NOT_MEASURED',
      extensionExternalQueryCount: extracted.extensionExternalQueryCount,
      counterBasis: {
        forwardedToWalletCount: liveStats ? 'MEASURED' : 'NOT_MEASURED',
        realSignatures: liveStats ? 'MEASURED' : 'NOT_MEASURED',
        realBroadcasts: liveStats ? 'MEASURED' : 'NOT_MEASURED',
        providerRpcCount: liveStats ? 'MEASURED' : 'NOT_MEASURED',
        extensionExternalQueryCount:
          typeof extracted.extensionExternalQueryCount === 'number' ? 'MEASURED' : 'NOT_MEASURED',
      },
      providerMethodsObserved: liveStats?.methodsCalled ?? [],
    };

    stages.blockConfirmed = {
      reached: reviewPage.isClosed() && telemetry.forwardedToWalletCount === 0,
      buttonClicked,
      reviewWindowClosed: reviewPage.isClosed(),
      detail: `Clicked "${buttonClicked}", review closed=${reviewPage.isClosed()}, forwardedToWalletCount=${telemetry.forwardedToWalletCount}`,
    };

    const allStagesPassed =
      stages.visit.reached &&
      stages.actionAttempted.reached &&
      stages.requestObserved.reached &&
      stages.reviewDisplayed.reached &&
      stages.blockConfirmed.reached;

    return {
      id: 'R41-LIVE-REVOKE-01',
      dapp: 'Revoke.cash',
      origin: targetOrigin,
      track: 'LIVE_PRODUCTION_DAPP',
      executionSurface: `COMPILED_BUILD_${ROUND4_REFERENCE_BUILD_ID}_CHROMIUM`,
      status: allStagesPassed ? 'LIVE_REVIEW_INTERCEPTED_AND_BLOCKED' : 'PARTIAL_FUNNEL',
      stopReason: null,
      stages,
      telemetry,
      blockedOutOfAllowlistNavigations,
    };
  } catch (err) {
    stopReason = err instanceof Error ? err.message.slice(0, 180) : String(err);
    const liveStats = await page
      .evaluate(() => window.__r41LiveProviderStats ?? null)
      .catch(() => null);
    if (liveStats?.initialized) {
      telemetry.forwardedToWalletCount = liveStats.forwardedToWalletCount;
      telemetry.realSignatures = liveStats.realSignatures;
      telemetry.realBroadcasts = liveStats.realBroadcasts;
      telemetry.providerRpcCount = liveStats.providerRpcCount;
    }
    return {
      id: 'R41-LIVE-REVOKE-01',
      dapp: 'Revoke.cash',
      origin: targetOrigin,
      track: 'LIVE_PRODUCTION_DAPP',
      executionSurface: `COMPILED_BUILD_${ROUND4_REFERENCE_BUILD_ID}_CHROMIUM`,
      status: 'ERROR_OR_TIMEOUT',
      stopReason,
      stages,
      telemetry,
      blockedOutOfAllowlistNavigations,
    };
  } finally {
    await page.close().catch(() => {});
  }
}

export async function runAgentBInspectionR41(options = {}) {
  const rootDir = options.rootDir ?? ROOT;
  const extensionDir =
    options.extensionDir ?? path.join(rootDir, 'report-previews/round-4-9a806c86/chrome-mainnet');
  const sha256File =
    options.sha256File ??
    path.join(rootDir, 'evaluation/round4/hashes/mainnet-9a806c86.sha256');
  const headed = Boolean(options.headed || process.env.ROUND4_HEADED === '1');
  const blindInputs = options.blindInputs;

  if (!blindInputs || !Array.isArray(blindInputs.cases)) {
    throw new Error('Agent B (R4.1) requires blindInputs.cases');
  }

  for (const item of blindInputs.cases) {
    assertBlindInputIsOpaque(item);
  }

  const buildCheck = await verifyExtensionBuildHashes(extensionDir, sha256File);
  if (!buildCheck.verified && !options.allowUnverifiedBuild) {
    throw new Error(
      `Extension build hash verification failed (${buildCheck.matchedFiles}/${buildCheck.totalFiles}). Refusing to label as #${ROUND4_REFERENCE_BUILD_ID}.`,
    );
  }

  const browserCases = blindInputs.cases.filter((c) => c.executionMode === 'BROWSER_ADAPTER');
  const decoderCases = blindInputs.cases.filter((c) => c.executionMode === 'DECODER_ONLY');

  const tmpProfileDir = await mkdtemp(path.join(os.tmpdir(), 'approval-lens-r41-profile-'));
  const replayServer = await startLocalReplayServer();

  const browserObservations = [];
  const decoderObservations = [];
  const liveObservations = [];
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

    const worker =
      context.serviceWorkers()[0] ??
      (await context.waitForEvent('serviceworker', { timeout: 15_000 }));
    const extensionOrigin = 'chrome-extension://' + new URL(worker.url()).host;

    const popup = await context.newPage();
    await popup.goto(`${extensionOrigin}/popup.html`, { waitUntil: 'domcontentloaded' });
    const footerText = (await popup.locator('.popup-footer').textContent())?.trim() ?? '';
    const visibleBuildMatch = footerText.match(/#[0-9a-f]{8}/i);
    const visibleBuildId = visibleBuildMatch ? visibleBuildMatch[0] : 'UNKNOWN';

    const continueBtn = popup.getByRole('button', { name: 'Continue', exact: true });
    if (await continueBtn.isVisible().catch(() => false)) {
      await popup.getByRole('checkbox').check();
      await continueBtn.click();
      await continueBtn.waitFor({ state: 'hidden', timeout: 5_000 });
    }
    const manifestVersion = await popup.evaluate(() => chrome.runtime.getManifest().version);
    await popup.close();

    const replayPage = await context.newPage();
    await replayPage.goto(replayServer.url, { waitUntil: 'domcontentloaded' });
    await attachKeylessReplayProvider(replayPage, TEST_ACCOUNT);

    const controlOpened = context.waitForEvent('page', { timeout: 10_000 });
    const controlOutcomePromise = replayPage.evaluate(() =>
      window.__r41Replay.trigger('eth_sendTransaction', [
        {
          from: '0x1111111111111111111111111111111111111111',
          to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
          data: '0x095ea7b3000000000000000000000000000000000022d473030f116ddee9f6b43ac78ba30000000000000000000000000000000000000000000000000000000000000000',
        },
      ]),
    );
    const controlReview = await controlOpened;
    await controlReview.waitForURL(`${extensionOrigin}/review.html?id=*`, { timeout: 10_000 });
    const controlPayload = await extractInspectionAndUiFromReviewPage(controlReview);
    const controlBtn = await clickBlockOrCancel(controlReview);
    await controlOutcomePromise;
    const controlForwarded = await replayPage.evaluate(
      () => window.__r41Replay.forwardedToWalletCount,
    );

    preflight = {
      ok: Boolean(
        worker &&
          visibleBuildId === buildCheck.effectiveBuildLabel &&
          controlPayload.result &&
          controlForwarded === 0 &&
          controlPayload.settings?.rpcEnrichmentEnabled === false &&
          controlPayload.settings?.abiLookupEnabled === false,
      ),
      manifestVersion,
      visibleBuildId,
      verifiedHashBuildLabel: buildCheck.effectiveBuildLabel,
      matchedHashFiles: buildCheck.matchedFiles,
      totalHashFiles: buildCheck.totalFiles,
      rpcEnrichmentEnabled: Boolean(controlPayload.settings?.rpcEnrichmentEnabled),
      abiLookupEnabled: Boolean(controlPayload.settings?.abiLookupEnabled),
      controlReviewVerdict: controlPayload.result?.verdict ?? null,
      controlReviewButton: controlBtn,
      controlForwardedToWalletCount: controlForwarded,
      headed,
      hostPlatform: os.platform(),
    };

    if (!preflight.ok) {
      throw new Error(`Agent B (R4.1) preflight failed: ${JSON.stringify(preflight)}`);
    }

    const interCaseDelayMs = options.interCaseDelayMs ?? 750;
    for (const item of browserCases) {
      await new Promise((resolve) => setTimeout(resolve, interCaseDelayMs));
      const req = item.walletRequest;
      const executedRequestHash = computeRequestPayloadHash(req);
      await replayPage.evaluate((hex) => window.__r41Replay.setChain(hex), req.chainIdHex ?? '0x1');
      const beforeForwarded = await replayPage.evaluate(
        () => window.__r41Replay.forwardedToWalletCount,
      );

      const opened = context.waitForEvent('page', { timeout: 12_000 });
      const outcomePromise = replayPage.evaluate(
        ({ method, params }) => window.__r41Replay.trigger(method, params),
        { method: req.method, params: req.params },
      );

      let reviewPage = null;
      try {
        reviewPage = await opened;
        await reviewPage.waitForURL(`${extensionOrigin}/review.html?id=*`, { timeout: 12_000 });
        const { result: inspection, uiObservedText } =
          await extractInspectionAndUiFromReviewPage(reviewPage);
        const actionClicked = await clickBlockOrCancel(reviewPage);
        const providerOutcome = await outcomePromise;
        const afterForwarded = await replayPage.evaluate(
          () => window.__r41Replay.forwardedToWalletCount,
        );
        const extracted = extractStructuredFieldsFromResult(inspection, uiObservedText);

        browserObservations.push({
          opaqueId: item.opaqueId,
          executedRequestHash,
          track: 'HISTORICAL_INCIDENT_REPLAY',
          executionMode: 'BROWSER_ADAPTER',
          executionSurface: `COMPILED_BUILD_${ROUND4_REFERENCE_BUILD_ID}_CHROMIUM`,
          status: inspection ? 'COMPLETED' : 'FAILED_EMPTY_INSPECTION',
          agentAction: 'BLOCKED_BY_AGENT',
          actionButtonLabel: actionClicked,
          providerOutcomeStatus: providerOutcome?.status ?? 'UNKNOWN',
          forwardedToWalletCount: afterForwarded - beforeForwarded,
          realSignatures: 0,
          realBroadcasts: 0,
          providerRpcCount: 0,
          counterBasis: {
            forwardedToWalletCount: 'MEASURED',
            realSignatures: 'IMPOSSIBLE_BY_CONSTRUCTION',
            realBroadcasts: 'IMPOSSIBLE_BY_CONSTRUCTION',
            providerRpcCount: 'IMPOSSIBLE_BY_CONSTRUCTION',
            extensionExternalQueryCount:
              typeof extracted.extensionExternalQueryCount === 'number'
                ? 'MEASURED'
                : 'NOT_MEASURED',
          },
          ...extracted,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (reviewPage && !reviewPage.isClosed()) await reviewPage.close().catch(() => {});
        const afterForwarded = await replayPage
          .evaluate(() => window.__r41Replay.forwardedToWalletCount)
          .catch(() => 'NOT_MEASURED');
        browserObservations.push({
          opaqueId: item.opaqueId,
          executedRequestHash,
          track: 'HISTORICAL_INCIDENT_REPLAY',
          executionMode: 'BROWSER_ADAPTER',
          executionSurface: `COMPILED_BUILD_${ROUND4_REFERENCE_BUILD_ID}_CHROMIUM`,
          status: /timeout/i.test(msg) ? 'TIMEOUT' : 'FAILED',
          error: msg.slice(0, 180),
          agentAction: 'BLOCKED_BY_AGENT',
          forwardedToWalletCount:
            typeof afterForwarded === 'number' ? afterForwarded - beforeForwarded : 'NOT_MEASURED',
          realSignatures: 0,
          realBroadcasts: 0,
          providerRpcCount: 0,
          counterBasis: {
            forwardedToWalletCount: typeof afterForwarded === 'number' ? 'MEASURED' : 'NOT_MEASURED',
            realSignatures: 'IMPOSSIBLE_BY_CONSTRUCTION',
            realBroadcasts: 'IMPOSSIBLE_BY_CONSTRUCTION',
            providerRpcCount: 'IMPOSSIBLE_BY_CONSTRUCTION',
            extensionExternalQueryCount: 'NOT_MEASURED',
          },
          ...extractStructuredFieldsFromResult(null, null),
        });
      }
    }

    await replayPage.close().catch(() => {});

    if (!options.skipLive) {
      const revokeLive = await runInteractiveRevokeCashPilot(context, extensionOrigin, options);
      liveObservations.push(revokeLive);
    }
  } finally {
    if (context) await context.close().catch(() => {});
    replayServer.server.close();
    await rm(tmpProfileDir, { recursive: true, force: true }).catch(() => {});
  }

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
        const executedRequestHash = computeRequestPayloadHash(req);
        try {
          const inspection = await analyzeRequest(
            {
              requestId: `r41-decoder-${item.opaqueId}`,
              createdAt: new Date().toISOString(),
              payloadHash: executedRequestHash,
              origin: 'https://historical-replay.invalid',
              method: req.method,
              params: req.params,
              chainIdHex: req.chainIdHex ?? '0x1',
              account: TEST_ACCOUNT,
            },
            {
              mainnetPolicy: true,
              enforceSepoliaOnly: false,
              rpcEnrichmentEnabled: false,
              abiLookupEnabled: false,
            },
          );
          const extracted = extractStructuredFieldsFromResult(inspection, null);
          decoderObservations.push({
            opaqueId: item.opaqueId,
            executedRequestHash,
            track: 'HISTORICAL_INCIDENT_REPLAY',
            executionMode: 'DECODER_ONLY',
            executionSurface: 'SOURCE_ANALYZER_VITE_SSR',
            status: 'COMPLETED',
            agentAction: 'DECODER_ONLY_NO_WALLET',
            forwardedToWalletCount: 0,
            realSignatures: 0,
            realBroadcasts: 0,
            providerRpcCount: 0,
            counterBasis: {
              forwardedToWalletCount: 'IMPOSSIBLE_BY_CONSTRUCTION',
              realSignatures: 'IMPOSSIBLE_BY_CONSTRUCTION',
              realBroadcasts: 'IMPOSSIBLE_BY_CONSTRUCTION',
              providerRpcCount: 'IMPOSSIBLE_BY_CONSTRUCTION',
              extensionExternalQueryCount:
                typeof extracted.extensionExternalQueryCount === 'number'
                  ? 'MEASURED'
                  : 'NOT_MEASURED',
            },
            ...extracted,
          });
        } catch (err) {
          decoderObservations.push({
            opaqueId: item.opaqueId,
            executedRequestHash,
            track: 'HISTORICAL_INCIDENT_REPLAY',
            executionMode: 'DECODER_ONLY',
            executionSurface: 'SOURCE_ANALYZER_VITE_SSR',
            status: 'FAILED',
            error: err instanceof Error ? err.message.slice(0, 180) : String(err),
            agentAction: 'DECODER_ONLY_NO_WALLET',
            forwardedToWalletCount: 0,
            realSignatures: 0,
            realBroadcasts: 0,
            providerRpcCount: 0,
            counterBasis: {
              forwardedToWalletCount: 'IMPOSSIBLE_BY_CONSTRUCTION',
              realSignatures: 'IMPOSSIBLE_BY_CONSTRUCTION',
              realBroadcasts: 'IMPOSSIBLE_BY_CONSTRUCTION',
              providerRpcCount: 'IMPOSSIBLE_BY_CONSTRUCTION',
              extensionExternalQueryCount: 'NOT_MEASURED',
            },
            ...extractStructuredFieldsFromResult(null, null),
          });
        }
      }
    } finally {
      await vite.close();
    }
  }

  return {
    executedAt: new Date().toISOString(),
    runScheduleHash: blindInputs.runScheduleHash ?? null,
    preflight,
    track1LiveProduction: liveObservations,
    track2BrowserAdapter: browserObservations,
    track2DecoderOnly: decoderObservations,
  };
}

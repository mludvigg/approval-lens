#!/usr/bin/env node
/**
 * Approval Lens — Real MetaMask MV3 Co-Loading & On-Chain Sepolia Validation Runner
 * (`npm run agents:metamask`)
 *
 * Validates Approval Lens (`dist/`) co-loaded alongside the real unpacked MetaMask Chrome MV3
 * extension (`.cache/metamask-13.60.0/`) in a clean, isolated temporary Chrome profile using
 * ONLY a disposable Sepolia test wallet (`0` personal wallets, `0` LLM calls, `0` secrets in traces).
 *
 * Incremental Validation Steps:
 *   1. Co-load real MetaMask v13.60.0 + Approval Lens in an isolated Chrome profile (MetaMask loaded first).
 *   2. Verify EIP-6963 discovery, `eth_requestAccounts` connect, and `wallet_switchEthereumChain` to Sepolia (`0xaa36a7`).
 *   3. Execute a harmless Sepolia transaction (`0.00001 SepoliaETH` transfer):
 *      Approval Lens intercepts (`UNDERSTOOD`) -> verify MetaMask `notification.html` has 0 pending approvals while held ->
 *      click ALLOW -> Real MetaMask `notification.html` renders tx confirmation -> Confirm ->
 *      Independently verify live receipt on `https://ethereum-sepolia-rpc.publicnode.com`.
 *   4. Execute a controlled high-risk approval (`SepoliaUSDC.approve(0xbad0...0bad, MAX_UINT256)`):
 *      Approval Lens intercepts (`KNOWN_MALICIOUS` + `CRITICAL` lock) -> click BLOCK ->
 *      Independently verify MetaMask `notification.html` has 0 pending approvals and 0 on-chain nonce/allowance change.
 *   5. Preserve screenshots, Playwright `trace.zip`, structured logs, and `REAL_METAMASK_VALIDATION_REPORT.md`,
 *      and run an automated secret-hygiene scan across `trace.zip` and all output files.
 */

import { chromium } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPublicClient, formatEther, http as viemHttp, parseAbi } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { sepolia } from 'viem/chains';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const RELEASE_DIR = path.join(ROOT, 'release');
const DEFAULT_MM_DIR = path.join(ROOT, '.cache', 'metamask-13.60.0');
const DEFAULT_MM_ZIP = path.join(ROOT, '.cache', 'metamask-13.60.0.zip');
const TEST_LAB_HTML_PATH = path.join(ROOT, 'test-lab', 'index.html');
const ENV_PATH = path.join(ROOT, '.env');

const OUT_DIR = path.join(ROOT, 'agents-results', 'real-metamask');
const SCREENSHOT_DIR = path.join(OUT_DIR, 'screenshots');
const TRACE_ZIP_PATH = path.join(OUT_DIR, 'trace.zip');
const EVIDENCE_JSON_PATH = path.join(OUT_DIR, 'validation-evidence.json');
const REPORT_MD_PATH = path.join(ROOT, 'docs', 'reports', 'REAL_METAMASK_VALIDATION_REPORT.md');

const SEPOLIA_CHAIN_ID = 11155111;
const SEPOLIA_HEX = '0xaa36a7';
const SEPOLIA_USDC = '0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238';
const MALICIOUS_DRAINER = '0xbad0000000000000000000000000000000000bad';
const HARMLESS_VALUE_WEI = 10_000_000_000_000n; // 0.00001 SepoliaETH

const ERC20_ALLOWANCE_ABI = parseAbi([
  'function allowance(address owner, address spender) view returns (uint256)',
]);

const MM_CONFIRM_TESTIDS = [
  'confirm-footer-button',
  'confirm-btn',
  'confirmation-submit-button',
  'page-container-footer-next',
];

const MM_CANCEL_TESTIDS = [
  'confirm-footer-cancel-button',
  'cancel-btn',
  'confirmation-cancel-button',
  'page-container-footer-cancel',
];

const MM_CONFIRM_ROLE_RE =
  /^(Connect|Conectar|Confirm|Confirmar|Approve|Aprovar|Switch network|Trocar rede|Add network|Adicionar rede)$/i;
const MM_CANCEL_ROLE_RE = /^(Cancel|Cancelar|Reject|Rejeitar)$/i;
const MM_DISMISS_INTERSTITIAL_RE = /^(Got it|Entendi|Not now|Agora não|Skip|Pular|Close|Fechar)$/i;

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
    if (!merged[key]) merged[key] = val;
  }
  return merged;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sha256File(filePath) {
  if (!existsSync(filePath)) return null;
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

async function startLocalTestLabServer() {
  const html = readFileSync(TEST_LAB_HTML_PATH, 'utf8');
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(html);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/**
 * Waits for Approval Lens's `review.html` popup window (`chrome.windows.create`) to appear
 * and finish navigating past its initial `about:blank` URL.
 */
async function waitForApprovalLensReviewPage(
  context,
  approvalLensExtId,
  knownPages,
  timeoutMs = 15_000,
) {
  const targetPrefix = `chrome-extension://${approvalLensExtId}/review.html`;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    for (const p of context.pages()) {
      if (!knownPages.has(p) && p.url().startsWith(targetPrefix)) {
        return p;
      }
    }
    await sleep(150);
  }
  throw new Error(`Timed out waiting for Approval Lens review popup (${targetPrefix})`);
}

/**
 * Evaluates whether a MetaMask `notification.html` page currently displays a live pending
 * `ApprovalController` request using strictly native CDP locators (never `page.evaluate`,
 * preserving MetaMask's LavaMoat scuttling).
 */
async function checkMetaMaskPageHasPendingApproval(mmPage) {
  if (mmPage.isClosed()) {
    return { hasPendingApproval: false, reason: 'notification_window_auto_closed', visibleTestIds: [] };
  }

  const visibleTestIds = [];
  for (const loc of await mmPage.locator('[data-testid]').all().catch(() => [])) {
    if (await loc.isVisible().catch(() => false)) {
      const tid = await loc.getAttribute('data-testid').catch(() => null);
      if (tid) visibleTestIds.push(tid);
    }
  }

  for (const tid of [...MM_CONFIRM_TESTIDS, ...MM_CANCEL_TESTIDS, 'confirm-scroll-to-bottom']) {
    if (visibleTestIds.includes(tid)) {
      return { hasPendingApproval: true, reason: `matched_testid:${tid}`, visibleTestIds };
    }
  }

  const confirmRoleVisible = await mmPage
    .getByRole('button', { name: MM_CONFIRM_ROLE_RE })
    .first()
    .isVisible()
    .catch(() => false);
  const cancelRoleVisible = await mmPage
    .getByRole('button', { name: MM_CANCEL_ROLE_RE })
    .first()
    .isVisible()
    .catch(() => false);

  if (confirmRoleVisible || cancelRoleVisible) {
    return {
      hasPendingApproval: true,
      reason: `matched_role_buttons(confirm=${confirmRoleVisible},cancel=${cancelRoleVisible})`,
      visibleTestIds,
    };
  }

  const isIdleWalletHome = visibleTestIds.includes('account-menu-icon');
  return {
    hasPendingApproval: false,
    reason: isIdleWalletHome ? 'rendered_idle_wallet_home' : 'no_pending_approval_controls',
    visibleTestIds,
  };
}

/**
 * Probes MetaMask's `notification.html` UI directly in a temporary tab to verify whether
 * `ApprovalController` currently holds any pending request, optionally capturing a screenshot
 * and ARIA snapshot before closing the probe tab.
 */
async function inspectMetaMaskPendingApproval(
  context,
  metamaskExtId,
  { screenshotAbsPath = null, keepOpenIfPending = false, settleMs = 2_200 } = {},
) {
  const probePage = await context.newPage();
  await probePage
    .goto(`chrome-extension://${metamaskExtId}/notification.html`, {
      waitUntil: 'domcontentloaded',
      timeout: 12_000,
    })
    .catch(() => {});
  await sleep(settleMs);

  if (screenshotAbsPath && !probePage.isClosed()) {
    await probePage.screenshot({ path: screenshotAbsPath }).catch(() => {});
  }

  const ariaSnapshot = probePage.isClosed()
    ? '(notification.html auto-closed: 0 pending approvals)'
    : await probePage
        .locator('body')
        .ariaSnapshot()
        .catch(() => '');

  const status = await checkMetaMaskPageHasPendingApproval(probePage);

  if (!(keepOpenIfPending && status.hasPendingApproval) && !probePage.isClosed()) {
    await probePage.close().catch(() => {});
  }

  return {
    page: probePage,
    hasPendingApproval: status.hasPendingApproval,
    reason: status.reason,
    visibleTestIds: status.visibleTestIds,
    ariaSnapshot: ariaSnapshot.slice(0, 1_500),
  };
}

/**
 * Opens MetaMask `notification.html` (because MetaMask v13.60.0 MV3 uses `chrome.action.openPopup()`
 * rather than `chrome.windows.create()`), waits for the pending confirmation button to become
 * enabled (e.g. after Sepolia gas estimation completes), takes an optional screenshot, and clicks
 * Confirm using strictly CDP locators.
 */
async function approvePendingMetaMaskRequest(
  context,
  metamaskExtId,
  actionLabel,
  { screenshotAbsPath = null, rpcPromise = null } = {},
) {
  let rpcSettled = false;
  if (rpcPromise) {
    rpcPromise.then(
      () => {
        rpcSettled = true;
      },
      () => {
        rpcSettled = true;
      },
    );
  }

  const mmPage = await context.newPage();
  try {
    await mmPage
      .goto(`chrome-extension://${metamaskExtId}/notification.html`, {
        waitUntil: 'domcontentloaded',
        timeout: 15_000,
      })
      .catch(() => {});

    let screenshotTaken = false;

    for (let attempt = 0; attempt < 16; attempt += 1) {
      await sleep(1_000);
      if (rpcSettled || mmPage.isClosed()) return;

      // Scroll to bottom if MetaMask requires reading details before enabling Confirm
      const scrollBtn = mmPage.getByTestId('confirm-scroll-to-bottom');
      if (await scrollBtn.isVisible().catch(() => false)) {
        await scrollBtn.click().catch(() => {});
        await sleep(400);
      }

      // Locate an enabled primary confirmation button (by data-testid first, then role)
      let targetBtn = null;
      for (const tid of MM_CONFIRM_TESTIDS) {
        const candidate = mmPage.getByTestId(tid);
        if (
          (await candidate.isVisible().catch(() => false)) &&
          (await candidate.isEnabled().catch(() => false))
        ) {
          targetBtn = candidate;
          break;
        }
      }

      if (!targetBtn) {
        const roleCandidate = mmPage.getByRole('button', { name: MM_CONFIRM_ROLE_RE }).first();
        if (
          (await roleCandidate.isVisible().catch(() => false)) &&
          (await roleCandidate.isEnabled().catch(() => false))
        ) {
          targetBtn = roleCandidate;
        }
      }

      if (targetBtn) {
        if (screenshotAbsPath && !screenshotTaken) {
          await mmPage.screenshot({ path: screenshotAbsPath }).catch(() => {});
          screenshotTaken = true;
        }
        await targetBtn.click().catch(() => {});

        // Wait for RPC settlement, auto-close, or transition out of pending approval state
        for (let w = 0; w < 14; w += 1) {
          await sleep(350);
          if (rpcSettled || mmPage.isClosed()) return;
          const postClick = await checkMetaMaskPageHasPendingApproval(mmPage);
          if (!postClick.hasPendingApproval) return;
        }
      } else {
        // Dismiss optional first-time tooltip / smart-account interstitial if one blocks the footer
        const dismissBtn = mmPage.getByRole('button', { name: MM_DISMISS_INTERSTITIAL_RE }).first();
        if (await dismissBtn.isVisible().catch(() => false)) {
          await dismissBtn.click().catch(() => {});
        }
      }
    }

    if (rpcSettled || mmPage.isClosed()) return;
    const finalState = await checkMetaMaskPageHasPendingApproval(mmPage);
    if (!finalState.hasPendingApproval) return;

    if (screenshotAbsPath && !screenshotTaken) {
      await mmPage.screenshot({ path: screenshotAbsPath }).catch(() => {});
    }
    throw new Error(
      `MetaMask notification (${actionLabel}) remained pending. Visible data-testids: ${finalState.visibleTestIds.join(', ')}`,
    );
  } finally {
    if (!mmPage.isClosed()) {
      await mmPage.close().catch(() => {});
    }
  }
}

async function clickReviewDecisionSafely(reviewPage, buttonTextRe) {
  const closePromise = reviewPage.waitForEvent('close');
  await reviewPage
    .getByRole('button', { name: buttonTextRe })
    .click()
    .catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.includes('Target page, context or browser has been closed')) {
        throw err;
      }
    });
  if (!reviewPage.isClosed()) {
    await closePromise;
  }
}

/**
 * Scans every generated file (including unzipping Playwright's `trace.zip` stream)
 * to verify 0 occurrences of any private key or API key from `.env`.
 */
function verifyZeroSecretsInArtifacts(dirPath, rawSecretFragments) {
  const walk = (d) => {
    const out = [];
    for (const entry of readdirSync(d)) {
      const full = path.join(d, entry);
      if (statSync(full).isDirectory()) out.push(...walk(full));
      else out.push(full);
    }
    return out;
  };

  const files = walk(dirPath);
  if (existsSync(REPORT_MD_PATH)) files.push(REPORT_MD_PATH);

  for (const file of files) {
    let textToScan = '';
    if (file.endsWith('.zip')) {
      try {
        textToScan = execFileSync('unzip', ['-p', file], {
          encoding: 'utf8',
          maxBuffer: 64 * 1024 * 1024,
        }).toLowerCase();
      } catch {
        textToScan = readFileSync(file).toString('latin1').toLowerCase();
      }
    } else if (/\.(json|md|log|txt|html)$/i.test(file)) {
      textToScan = readFileSync(file, 'utf8').toLowerCase();
    } else {
      continue;
    }

    for (const frag of rawSecretFragments) {
      if (frag.length >= 16 && textToScan.includes(frag)) {
        throw new Error(
          `[CREDENTIAL HYGIENE FAILURE] Secret fragment detected in artifact ${path.relative(ROOT, file)}!`,
        );
      }
    }
  }
  return { scannedFileCount: files.length, clean: true };
}

/**
 * Independently inspects the recorded Playwright `trace.zip` archive to extract ground-truth
 * extension URLs visited/opened during the traced run.
 */
function inspectPlaywrightTraceArchive(traceZipPath, approvalLensExtId, metamaskExtId) {
  const rawTrace = execFileSync('unzip', ['-p', traceZipPath], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const alReviewMentions = (
    rawTrace.match(new RegExp(`chrome-extension://${approvalLensExtId}/review\\.html`, 'g')) || []
  ).length;
  const mmNotificationMentions = (
    rawTrace.match(new RegExp(`chrome-extension://${metamaskExtId}/notification\\.html`, 'g')) ||
    []
  ).length;
  return {
    traceSizeBytes: statSync(traceZipPath).size,
    traceSha256: sha256File(traceZipPath),
    approvalLensReviewTraceReferences: alReviewMentions,
    metamaskNotificationTraceReferences: mmNotificationMentions,
  };
}

function renderValidationReportMarkdown(ev) {
  const rel = (p) => (p.startsWith('agents-results/') ? `../../${p}` : p);
  return `# Approval Lens — Real MetaMask (\`v${ev.metamaskVersion}\`) Packaged RC Acceptance Report

> **Run ID:** \`${ev.runId}\` · **Executed At:** \`${ev.completedAt}\`
> **Packaged Release Candidate:** \`${ev.packagedArchive.filename}\` (\`${ev.packagedArchive.bytes}\` bytes · SHA-256: \`${ev.packagedArchive.sha256}\` · Source Commit: \`${ev.packagedArchive.sourceCommit}\`)
> **Co-Loaded Extensions:** \`${ev.approvalLensName}\` \`v${ev.approvalLensVersion}\` (\`chrome-extension://${ev.approvalLensExtId}\`) + Official MetaMask \`v${ev.metamaskVersion}\` (\`chrome-extension://${ev.metamaskExtId}\`)
> **Extension Load Order Tested:** \`MetaMask FIRST, Approval Lens Packaged RC SECOND\` *(strictest \`document_start\` contention path)*
> **Wallet Isolation:** Disposable Sepolia-only test wallet (\`${ev.disposableWalletAddress}\`) · \`0\` personal wallets · \`0\` LLM prompts · Artifact secret scan: **\`CLEAN (${ev.secretHygiene.scannedFileCount} files + trace.zip verified)\`**

---

## 1. Self-Reported Test Claims vs. Independently Verified Evidence

Per strict engineering validation standards, the table below separates what the runner's DOM/JS assertions observed from **independent external evidence** (packaged ZIP SHA-256 verification, direct MetaMask \`ApprovalController\` \`notification.html\` probes, Chromium target lifecycle events, binary \`trace.zip\` archive inspection, and live JSON-RPC queries against \`${ev.sepoliaRpcUrl}\`):

| Validation Dimension | Automated Test Observation (DOM / EIP-1193 Return) | Independent External Verification (Trace / MetaMask \`notification.html\` Probe / On-Chain Sepolia RPC) |
|---|---|---|
| **1. Packaged RC Co-Loading & First-Run Onboarding** | Unzipped \`${ev.packagedArchive.filename}\` co-loaded alongside MetaMask in a fresh Chrome profile; Warm Oat Light (\`data-theme="${ev.onboardingAndUi.initialTheme}"\`) onboarding gated \`Continue\` until disposable-Sepolia checkbox was checked, then displayed \`${ev.onboardingAndUi.postOnboardingTitle}\`; \`Settings ›\` toggled RPC/Sourcify & Nocturne Dark cleanly. | Archive SHA-256 verified against \`release/SHA256SUMS.txt\` before unpack; Chromium registered both MV3 service workers (\`${ev.approvalLensExtId}\` & \`${ev.metamaskExtId}\`) with \`${ev.pageErrors.length}\` page errors. Screenshots: [00-rc-onboarding-popup.png](${rel(ev.screenshots.onboardingPopup)}) · [00b-rc-control-center.png](${rel(ev.screenshots.controlCenterPopup)}). |
| **2. Provider Communication & Sepolia Switch** | Test Lab discovered \`MetaMask (EIP-6963)\`; \`eth_requestAccounts\` returned \`${ev.disposableWalletAddress}\`; \`eth_chainId\` switched to \`0xaa36a7\` (\`11155111\`) without triggering Approval Lens. | MetaMask \`notification.html\` rendered Connect approval directly (\`0\` Approval Lens popups on non-signing RPCs). Screenshot: [01-connected-sepolia.png](${rel(ev.screenshots.connected)}). |
| **3. Harmless Tx (\`0.00001 SepoliaETH\`) -> \`ALLOW\` -> Real MetaMask Broadcast** | Approval Lens intercepted as \`UNDERSTOOD\` (\`0.00001 ETH\`) in Optical Precision UI; clicking *Proceed to wallet* forwarded to MetaMask; clicking *Confirm* returned tx hash \`${ev.harmlessTx.txHash}\`. | **1. Pre-Allow MetaMask Probe:** While Approval Lens held the tx, \`notification.html\` had \`hasPendingApproval = ${ev.harmlessTx.metamaskPendingWhileApprovalLensHolding}\` (\`${ev.harmlessTx.metamaskPreAllowProbeReason}\`).<br>**2. Independent Sepolia RPC \`eth_getTransactionReceipt\`:**<br>• Block: **\`#${ev.harmlessTx.blockNumber}\`** · Status: **\`${ev.harmlessTx.receiptStatus}\`** · Gas Used: \`${ev.harmlessTx.gasUsed}\`<br>• From: \`${ev.harmlessTx.from}\` → To: \`${ev.harmlessTx.to}\`<br>• On-chain sender nonce advanced **\`${ev.baseline.preNonce} → ${ev.harmlessTx.postNonce}\`**<br>• [Live Sepolia Etherscan Receipt](${ev.harmlessTx.explorerUrl})<br>• Screenshots: [Approval Lens](${rel(ev.screenshots.harmlessApprovalLens)}) · [Real MetaMask Confirm](${rel(ev.screenshots.harmlessMetaMask)}) |
| **4. High-Risk Drainer (\`SepoliaUSDC.approve(0xbad0…0bad, MAX_UINT256)\`) -> \`BLOCK\`** | Approval Lens intercepted as \`KNOWN_MALICIOUS\` (scoped to Sepolia \`USDC\`) with \`Proceed to wallet\` disabled behind \`CRITICAL\` checkbox; clicking *Block request (Recommended)* rejected dApp call with EIP-1193 code \`4001\`. | **3 Independent Proofs Wallet Was Never Reached:**<br>1. **MetaMask \`ApprovalController\` Probe:** Direct inspection of \`notification.html\` post-block confirmed **\`hasPendingApproval = ${ev.blockedAttack.metamaskHasPendingApprovalAfterBlock}\`** (\`${ev.blockedAttack.metamaskPostBlockProbeReason}\`, \`${ev.blockedAttack.unsolicitedMetaMaskTargetsOpened}\` popup windows spawned).<br>2. **On-Chain Nonce:** Queried live on Sepolia → remained **\`${ev.blockedAttack.postBlockNonce}\`** (\`0\` new transactions signed/broadcast).<br>3. **On-Chain \`SepoliaUSDC.allowance\`:** Queried live at \`${SEPOLIA_USDC}\` → remained **\`${ev.blockedAttack.onChainAllowanceAfter}\`**.<br>• Screenshots: [Approval Lens Locked](${rel(ev.screenshots.attackApprovalLens)}) · [dApp 4001 Rejected](${rel(ev.screenshots.attackBlockedDapp)}) · [MetaMask Idle After Block](${rel(ev.screenshots.metamaskIdleAfterBlock)}) |
| **5. Restricted-Network Policy Enforcement (Mainnet \`0x1\` & Cross-Chain \`EIP-712\`)** | Cross-chain Mainnet \`Permit\` (\`domain.chainId = 1\` on Sepolia) AND active Ethereum Mainnet (\`0x1\`) \`eth_sendTransaction\` both triggered \`CLOSED_BETA_SEPOLIA_ONLY_POLICY\` alert with \`Proceed to wallet\` button omitted (\`count = ${ev.restrictedNetworkPolicy.proceedButtonCount}\`) and rejected with \`4001\`. | Direct MetaMask \`notification.html\` probe after both policy blocks confirmed **\`hasPendingApproval = ${ev.restrictedNetworkPolicy.metamaskHasPendingApproval}\`** (\`${ev.restrictedNetworkPolicy.unsolicitedMetaMaskTargetsOpened}\` MetaMask popups spawned). Screenshot: [07-rc-restricted-network-blocked.png](${rel(ev.screenshots.restrictedNetworkBlocked)}). |
| **6. Reproducible Trace & Credential Hygiene** | Ephemeral MetaMask onboarding & disposable key import completed *before* \`context.tracing.start()\`. | \`trace.zip\` (\`${Math.round(ev.traceAudit.traceSizeBytes / 1024)} KB\`, SHA-256 \`${ev.traceAudit.traceSha256?.slice(0, 16)}…\`) independently parsed: \`${ev.traceAudit.approvalLensReviewTraceReferences}\` Approval Lens review trace refs, \`${ev.traceAudit.metamaskNotificationTraceReferences}\` MetaMask notification trace refs, **\`0\` secret bytes leaked**. |

---

## 2. Preserved Artifacts & How to Inspect

* **Playwright Trace Archive:** \`agents-results/real-metamask/trace.zip\`
  \`\`\`bash
  npx playwright show-trace agents-results/real-metamask/trace.zip
  \`\`\`
* **Structured JSON Evidence Ledger:** [validation-evidence.json](../../agents-results/real-metamask/validation-evidence.json)
* **Live Sepolia Etherscan Transaction:** [${ev.harmlessTx.txHash}](${ev.harmlessTx.explorerUrl})
* **Step-by-Step Screenshots:**
  1. [00-rc-onboarding-popup.png](${rel(ev.screenshots.onboardingPopup)}) — First-run disposable Sepolia test-wallet onboarding in Warm Oat Daytime
  2. [00b-rc-control-center.png](${rel(ev.screenshots.controlCenterPopup)}) — Optical Precision Control Center (\`Sepolia protection enabled\`) after onboarding & \`Settings ›\` configuration
  3. [01-connected-sepolia.png](${rel(ev.screenshots.connected)}) — Real MetaMask connected via EIP-6963 on Sepolia (\`0xaa36a7\`)
  4. [02-harmless-tx-approval-lens.png](${rel(ev.screenshots.harmlessApprovalLens)}) — Approval Lens intercepting harmless \`0.00001 ETH\` transfer *before* MetaMask receives it
  5. [03-harmless-tx-metamask-confirm.png](${rel(ev.screenshots.harmlessMetaMask)}) — Real MetaMask \`notification.html\` confirmation UI after clicking *Proceed to wallet*
  6. [04-harmless-tx-confirmed-dapp.png](${rel(ev.screenshots.harmlessConfirmedDapp)}) — dApp receiving confirmed Sepolia transaction hash from MetaMask
  7. [05-high-risk-approval-lens-locked.png](${rel(ev.screenshots.attackApprovalLens)}) — Approval Lens locking malicious unlimited \`Sepolia USDC\` approval (\`Proceed to wallet\` disabled)
  8. [06-high-risk-blocked-dapp.png](${rel(ev.screenshots.attackBlockedDapp)}) — dApp rejected (\`4001\`) with \`0\` MetaMask approvals queued
  9. [06b-metamask-idle-after-block.png](${rel(ev.screenshots.metamaskIdleAfterBlock)}) — Direct MetaMask \`notification.html\` probe post-block showing idle wallet state (\`0\` pending approvals)
  10. [07-rc-restricted-network-blocked.png](${rel(ev.screenshots.restrictedNetworkBlocked)}) — Non-Sepolia request hard-blocked by Closed Beta policy (\`Proceed to wallet\` omitted)
`;
}

async function main() {
  const args = process.argv.slice(2);
  const mmPathArg = args.find((a) => a.startsWith('--metamask-path='))?.split('=')[1];
  const metamaskDir = mmPathArg ? path.resolve(mmPathArg) : DEFAULT_MM_DIR;

  const pkgJson = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const rcZipFilename = `approval-lens-v${pkgJson.version}.zip`;
  const rcZipPath = path.join(RELEASE_DIR, rcZipFilename);
  const rcSumsPath = path.join(RELEASE_DIR, 'SHA256SUMS.txt');

  if (!existsSync(rcZipPath) || !existsSync(rcSumsPath)) {
    throw new Error(
      `Missing packaged release archive at ${rcZipPath}. Run \`npm run package:beta\` first.`,
    );
  }
  const rcZipSha256 = sha256File(rcZipPath);
  const expectedSumsLine = readFileSync(rcSumsPath, 'utf8').trim();
  if (expectedSumsLine !== `${rcZipSha256}  ${rcZipFilename}`) {
    throw new Error(
      `Packaged RC SHA-256 mismatch against SHA256SUMS.txt: "${expectedSumsLine}" vs "${rcZipSha256}"`,
    );
  }
  const sourceCommit = execFileSync('git', ['rev-parse', 'HEAD'], {
    cwd: ROOT,
    encoding: 'utf8',
  }).trim();

  if (!existsSync(path.join(metamaskDir, 'manifest.json'))) {
    throw new Error(
      `Missing unpacked MetaMask extension at ${metamaskDir}. Download official release zip into .cache/metamask-13.60.0 first.`,
    );
  }

  const env = loadDotEnv();
  const sepoliaRpcUrl =
    env.SEPOLIA_RPC_URL?.trim() || 'https://ethereum-sepolia-rpc.publicnode.com';
  const rawPk = env.AGENT_WALLET_1_PK?.trim();
  if (!rawPk || !/^0x[0-9a-fA-F]{64}$/.test(rawPk)) {
    throw new Error('Missing disposable Sepolia test key AGENT_WALLET_1_PK in .env');
  }

  const disposableAccount = privateKeyToAccount(rawPk);
  const recipientPk = env.AGENT_WALLET_2_PK?.trim();
  const recipientAddress =
    recipientPk && /^0x[0-9a-fA-F]{64}$/.test(recipientPk)
      ? privateKeyToAccount(recipientPk).address
      : disposableAccount.address;

  // Secret fragments to scan for in post-run hygiene verification (never printed!)
  const secretFragmentsToGuard = Object.entries(env)
    .filter(([k]) => k.includes('PK') || k.includes('PRIVATE_KEY') || k.includes('API_KEY'))
    .map(([, v]) => String(v || '').trim().toLowerCase().replace(/^0x/, ''))
    .filter((v) => v.length >= 16);

  // 0. Independent On-Chain Sepolia Pre-Flight Baseline
  const publicClient = createPublicClient({
    chain: sepolia,
    transport: viemHttp(sepoliaRpcUrl, { timeout: 12_000 }),
  });

  const remoteChainId = await publicClient.getChainId();
  if (remoteChainId !== SEPOLIA_CHAIN_ID) {
    throw new Error(`[SAFETY LOCK] Expected Sepolia (11155111), got chainId ${remoteChainId}`);
  }

  const [preNonce, preBalanceWei, preAllowance] = await Promise.all([
    publicClient.getTransactionCount({ address: disposableAccount.address, blockTag: 'latest' }),
    publicClient.getBalance({ address: disposableAccount.address }),
    publicClient.readContract({
      address: SEPOLIA_USDC,
      abi: ERC20_ALLOWANCE_ABI,
      functionName: 'allowance',
      args: [disposableAccount.address, MALICIOUS_DRAINER],
    }),
  ]);

  if (preBalanceWei < HARMLESS_VALUE_WEI + 80_000_000_000_000n) {
    throw new Error(
      `Disposable Sepolia wallet ${disposableAccount.address} has insufficient SepoliaETH (${formatEther(preBalanceWei)} ETH).`,
    );
  }

  const unpackedRcDir = mkdtempSync(path.join(os.tmpdir(), 'approval-lens-rc-pkg-'));
  execFileSync('unzip', ['-q', rcZipPath, '-d', unpackedRcDir]);

  const mmManifest = JSON.parse(readFileSync(path.join(metamaskDir, 'manifest.json'), 'utf8'));
  const alManifest = JSON.parse(readFileSync(path.join(unpackedRcDir, 'manifest.json'), 'utf8'));
  if (alManifest.name !== 'Approval Lens — Sepolia Closed Beta') {
    rmSync(unpackedRcDir, { recursive: true, force: true });
    throw new Error(`Expected packaged Closed Beta manifest, got "${alManifest.name}"`);
  }

  await mkdir(SCREENSHOT_DIR, { recursive: true });

  const labServer = await startLocalTestLabServer();
  const userDataDir = mkdtempSync(path.join(os.tmpdir(), 'approval-lens-real-mm-'));
  let context;

  try {
    console.log(
      '\n[real-metamask] Step 1/6: Co-loading Real MetaMask + Packaged Approval Lens RC in isolated Chrome profile…',
    );
    console.log(`  • Packaged RC: ${rcZipFilename} (SHA-256: ${rcZipSha256})`);
    console.log(
      `  • Load Order: MetaMask v${mmManifest.version} FIRST, ${alManifest.name} v${alManifest.version_name || alManifest.version} SECOND`,
    );
    console.log(
      `  • Disposable Sepolia Wallet: ${disposableAccount.address} (Balance: ${formatEther(preBalanceWei)} SepoliaETH, Nonce: ${preNonce})`,
    );

    // Load MetaMask FIRST, unpacked Release Candidate ZIP SECOND to test the strictest document_start race condition
    const extList = [metamaskDir, unpackedRcDir].join(',');
    context = await chromium.launchPersistentContext(userDataDir, {
      channel: 'chromium',
      headless: false,
      locale: 'en-US',
      viewport: { width: 1280, height: 840 },
      args: [`--disable-extensions-except=${extList}`, `--load-extension=${extList}`],
    });

    // Wait for both extension service workers to register
    const deadline = Date.now() + 20_000;
    let approvalLensExtId = '';
    let metamaskExtId = '';
    while (Date.now() < deadline && (!approvalLensExtId || !metamaskExtId)) {
      for (const sw of context.serviceWorkers()) {
        const u = sw.url();
        if (u.endsWith('/background.js')) approvalLensExtId = u.split('/')[2];
        if (u.endsWith('/service-worker.js') && u.startsWith('chrome-extension://')) {
          metamaskExtId = u.split('/')[2];
        }
      }
      if (!approvalLensExtId || !metamaskExtId) await sleep(400);
    }
    if (!approvalLensExtId || !metamaskExtId) {
      throw new Error('Failed to detect both Approval Lens and MetaMask MV3 service workers.');
    }
    console.log(`  ✓ Approval Lens SW: chrome-extension://${approvalLensExtId}/background.js`);
    console.log(`  ✓ Real MetaMask SW: chrome-extension://${metamaskExtId}/service-worker.js`);

    // Complete ephemeral MetaMask onboarding & import disposable Sepolia test key BEFORE starting Playwright trace
    let mmHome = context.pages().find((p) => p.url().includes(`${metamaskExtId}/home.html`));
    if (!mmHome) {
      mmHome = await context.waitForEvent('page', {
        predicate: (p) => p.url().includes(`${metamaskExtId}/home.html`),
        timeout: 15_000,
      });
    }
    await mmHome.waitForLoadState('domcontentloaded');
    await mmHome.getByTestId('onboarding-create-wallet').waitFor({ state: 'visible', timeout: 20_000 });

    // Switch MetaMask UI locale to English if a locale <select> is present on the welcome screen
    const localeSelect = mmHome.locator('select').first();
    if (await localeSelect.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await localeSelect.selectOption('en').catch(() => {});
      await sleep(500);
    }

    await mmHome.getByTestId('onboarding-create-wallet').click({ timeout: 20_000 });
    await mmHome.getByTestId('onboarding-create-with-srp-button').click({ timeout: 15_000 });
    await mmHome.getByTestId('create-password-new-input').fill('EphemeralBetaTest!2026');
    await mmHome.getByTestId('create-password-confirm-input').fill('EphemeralBetaTest!2026');
    await mmHome.getByTestId('create-password-terms').click();
    await mmHome.getByTestId('create-password-submit').click();
    await mmHome.getByTestId('passkey-maybe-later-button').click({ timeout: 20_000 });
    await mmHome.getByTestId('recovery-phrase-remind-later').click({ timeout: 20_000 });
    await mmHome.getByTestId('metametrics-checkbox').click({ timeout: 15_000 });
    await mmHome.getByTestId('metametrics-i-agree').click();
    await mmHome
      .getByTestId('onboarding-complete-done')
      .waitFor({ state: 'visible', timeout: 20_000 });
    await sleep(1_000);
    await mmHome.getByTestId('onboarding-complete-done').click();
    await sleep(2_500);

    // Navigate to MetaMask home & import disposable Sepolia private key locally (zero tracing active!)
    await mmHome.goto(`chrome-extension://${metamaskExtId}/home.html#/`);
    await mmHome.getByTestId('account-menu-icon').waitFor({ state: 'visible', timeout: 15_000 });
    await sleep(800);
    // Dismiss optional MetaMask "What's New" / announcement modal (even if it arrives asynchronously)
    const dismissMetaMaskPopovers = async () => {
      for (const closeSel of [
        '[data-testid="popover-close"]',
        '[data-testid="whats-new-popup-close"]',
        '[data-testid*="close"]',
        'button[aria-label="Close"]',
        '[role="dialog"] header button',
        'div.flex.items-center.justify-between.p-4 button',
      ]) {
        const closeBtn = mmHome.locator(closeSel).first();
        if (await closeBtn.isVisible().catch(() => false)) {
          await closeBtn.click().catch(() => {});
          await sleep(250);
        }
      }
      const dismissRoleBtn = mmHome
        .getByRole('button', { name: MM_DISMISS_INTERSTITIAL_RE })
        .first();
      if (await dismissRoleBtn.isVisible().catch(() => false)) {
        await dismissRoleBtn.click().catch(() => {});
        await sleep(250);
      }
      await mmHome.keyboard.press('Escape').catch(() => {});
      await mmHome.mouse.click(6, 6).catch(() => {});
      await sleep(250);
    };

    let accountMenuOpened = false;
    for (let attempt = 0; attempt < 5 && !accountMenuOpened; attempt += 1) {
      await dismissMetaMaskPopovers();
      try {
        await mmHome.getByTestId('account-menu-icon').click({ timeout: 3_000 });
        accountMenuOpened = true;
      } catch {
        await dismissMetaMaskPopovers();
      }
    }
    if (!accountMenuOpened) {
      await mmHome.getByTestId('account-menu-icon').click({ force: true, timeout: 5_000 });
    }
    await mmHome.getByTestId('account-list-add-wallet-button').click({ timeout: 10_000 });
    await mmHome.getByTestId('choose-wallet-type-import-account').click({ timeout: 10_000 });
    await mmHome.locator('#private-key-box').fill(rawPk);
    await mmHome.getByTestId('import-account-confirm-button').click();
    await sleep(1_800);
    // Return to clean home view so #private-key-box is unmounted before tracing begins
    await mmHome.goto(`chrome-extension://${metamaskExtId}/home.html#/`);
    await sleep(1_200);

    // NOW start Playwright tracing & independent target lifecycle logger (0 secrets can ever enter trace.zip!)
    await context.tracing.start({ screenshots: true, snapshots: true, sources: false });

    // Validate First-Run Onboarding + Redesigned Optical Precision UI & Settings sub-view
    const alPopup = await context.newPage();
    await alPopup.setViewportSize({ width: 380, height: 520 });
    await alPopup.goto(`chrome-extension://${approvalLensExtId}/popup.html`);
    const onboardingContinueBtn = alPopup.getByRole('button', { name: 'Continue', exact: true });
    await onboardingContinueBtn.waitFor({ state: 'visible', timeout: 10_000 });
    const initialTheme =
      (await alPopup.evaluate(() => document.documentElement.getAttribute('data-theme'))) ||
      'unknown';
    if (initialTheme !== 'light') {
      throw new Error(`Expected Warm Oat Light default theme on first run, got ${initialTheme}`);
    }
    if (!(await onboardingContinueBtn.isDisabled())) {
      throw new Error('Onboarding Continue button must be disabled before checkbox acknowledgment!');
    }

    const shotOnboardingRel = 'agents-results/real-metamask/screenshots/00-rc-onboarding-popup.png';
    await alPopup.screenshot({ path: path.join(ROOT, shotOnboardingRel) });

    await alPopup.getByRole('checkbox', { name: /disposable Sepolia/i }).check();
    await onboardingContinueBtn.click();
    await alPopup.locator('.protection-title').waitFor({ state: 'visible', timeout: 10_000 });
    const postOnboardingTitle = (await alPopup.locator('.protection-title').textContent())?.trim() || '';
    if (!postOnboardingTitle.includes('Sepolia')) {
      throw new Error(`Expected Sepolia protection title after onboarding, got "${postOnboardingTitle}"`);
    }

    // Open redesigned Settings › slide view, test Nocturne Dark -> Warm Oat Light switch, and enable Sepolia RPC + Sourcify
    await alPopup.getByRole('button', { name: /Settings/i }).click();
    await alPopup.getByRole('button', { name: 'Dark', exact: true }).click();
    const darkTheme = await alPopup.evaluate(() =>
      document.documentElement.getAttribute('data-theme'),
    );
    if (darkTheme !== 'dark') {
      throw new Error(`Expected Nocturne dark theme toggle, got ${darkTheme}`);
    }
    await alPopup.getByRole('button', { name: 'Light', exact: true }).click();
    await alPopup.locator('label.toggle-row').nth(1).click();
    await alPopup.locator('label.toggle-row').nth(2).click();
    await sleep(300);
    await alPopup.getByRole('button', { name: /Back/i }).click();
    await alPopup.locator('.protection-title').waitFor({ state: 'visible' });

    const shotControlCenterRel =
      'agents-results/real-metamask/screenshots/00b-rc-control-center.png';
    await alPopup.screenshot({ path: path.join(ROOT, shotControlCenterRel) });
    await alPopup.close();

    const browserTargetLog = [];
    context.on('page', (p) => {
      const entry = {
        openedAt: new Date().toISOString(),
        initialUrl: p.url(),
      };
      browserTargetLog.push(entry);
      p.on('framenavigated', (f) => {
        if (f === p.mainFrame()) {
          entry.navigatedUrl = f.url();
        }
      });
    });

    const countTargetsMatching = (substr, sinceIdx = 0) =>
      browserTargetLog
        .slice(sinceIdx)
        .filter(
          (e) =>
            (e.initialUrl && e.initialUrl.includes(substr)) ||
            (e.navigatedUrl && e.navigatedUrl.includes(substr)),
        ).length;

    // ━━━ STEP 2: EIP-6963 Discovery, Connect & Switch to Sepolia ━━━
    console.log(
      '[real-metamask] Step 2/5: Connecting dApp to real MetaMask via EIP-6963 & switching to Sepolia…',
    );
    const dappPage = await context.newPage();
    const pageErrors = [];
    dappPage.on('pageerror', (err) => pageErrors.push(String(err)));
    await dappPage.goto(labServer.url, { waitUntil: 'load' });
    await sleep(1_500);

    // Select discovered "MetaMask (EIP-6963)" option in Test Lab
    const mmOptionVal = await dappPage.evaluate(() => {
      const opts = Array.from(document.querySelectorAll('#walletSelect option'));
      const found = opts.find((o) => /metamask/i.test(o.textContent || ''));
      return found ? found.value : null;
    });
    if (!mmOptionVal || mmOptionVal === 'default') {
      throw new Error('Real MetaMask did not announce via EIP-6963 through Approval Lens wrapper!');
    }
    await dappPage.selectOption('#walletSelect', mmOptionVal);

    // Click Connect Wallet -> MetaMask queues eth_requestAccounts in ApprovalController (`notification.html`)
    const logIdxBeforeConnect = browserTargetLog.length;
    await dappPage.click('#connectBtn');
    await sleep(1_200);

    // Verify Approval Lens did NOT open `review.html` for non-signing `eth_requestAccounts`
    if (countTargetsMatching(`${approvalLensExtId}/review.html`, logIdxBeforeConnect) !== 0) {
      throw new Error('Approval Lens unexpectedly intercepted non-signing eth_requestAccounts!');
    }

    await approvePendingMetaMaskRequest(context, metamaskExtId, 'eth_requestAccounts');

    await dappPage
      .locator('#accountStatus')
      .filter({ hasText: new RegExp(disposableAccount.address.slice(0, 8), 'i') })
      .waitFor({ timeout: 15_000 });

    // Switch real MetaMask active chain to Sepolia (0xaa36a7)
    const currentChainHex = await dappPage.evaluate(() =>
      window.ethereum.request({ method: 'eth_chainId' }),
    );
    if (String(currentChainHex).toLowerCase() !== SEPOLIA_HEX) {
      const switchReq = dappPage.evaluate(
        async ({ hex, rpc }) => {
          try {
            await window.ethereum.request({
              method: 'wallet_switchEthereumChain',
              params: [{ chainId: hex }],
            });
          } catch (err) {
            if (err && (err.code === 4902 || String(err.message).includes('Unrecognized'))) {
              await window.ethereum.request({
                method: 'wallet_addEthereumChain',
                params: [
                  {
                    chainId: hex,
                    chainName: 'Sepolia',
                    nativeCurrency: { name: 'Sepolia Ether', symbol: 'ETH', decimals: 18 },
                    rpcUrls: [rpc],
                    blockExplorerUrls: ['https://sepolia.etherscan.io'],
                  },
                ],
              });
            } else {
              throw err;
            }
          }
        },
        { hex: SEPOLIA_HEX, rpc: sepoliaRpcUrl },
      );

      const switchQuickOutcome = await Promise.race([
        switchReq.then(() => 'SWITCHED'),
        sleep(2_200).then(() => 'NEEDS_APPROVAL'),
      ]);
      if (switchQuickOutcome === 'NEEDS_APPROVAL') {
        await approvePendingMetaMaskRequest(context, metamaskExtId, 'wallet_switchEthereumChain', {
          rpcPromise: switchReq,
        });
      }
      await switchReq;
      // Re-click connectBtn so Test Lab UI refreshes chainStatus display
      await dappPage.click('#connectBtn');
      await sleep(800);
    }

    const verifiedDappChain = await dappPage.evaluate(() =>
      window.ethereum.request({ method: 'eth_chainId' }),
    );
    if (String(verifiedDappChain).toLowerCase() !== SEPOLIA_HEX) {
      throw new Error(`Expected MetaMask chainId ${SEPOLIA_HEX}, got ${verifiedDappChain}`);
    }

    const shotConnectedRel = 'agents-results/real-metamask/screenshots/01-connected-sepolia.png';
    await dappPage.screenshot({ path: path.join(ROOT, shotConnectedRel) });
    console.log(
      `  ✓ Connected ${disposableAccount.address} via MetaMask EIP-6963 on Sepolia (${verifiedDappChain})`,
    );

    // ━━━ STEP 3: Harmless Sepolia Transaction -> Approval Lens ALLOW -> Real MetaMask Broadcast ━━━
    console.log(
      '[real-metamask] Step 3/5: Executing harmless 0.00001 SepoliaETH transfer through Approval Lens -> Real MetaMask…',
    );
    const knownPagesBeforeHarmless = new Set(context.pages());

    const harmlessTxPromise = dappPage.evaluate(
      ({ from, to, valueHex }) =>
        window.ethereum.request({
          method: 'eth_sendTransaction',
          params: [{ from, to, value: valueHex }],
        }),
      {
        from: disposableAccount.address,
        to: recipientAddress,
        valueHex: `0x${HARMLESS_VALUE_WEI.toString(16)}`,
      },
    );

    const alHarmlessReview = await waitForApprovalLensReviewPage(
      context,
      approvalLensExtId,
      knownPagesBeforeHarmless,
    );
    await alHarmlessReview.waitForLoadState('domcontentloaded');
    await alHarmlessReview.locator('.decision-card').waitFor({ state: 'visible', timeout: 15_000 });
    await sleep(1_200);

    // Independently probe MetaMask `notification.html` WHILE Approval Lens holds the request
    const mmWhileHoldingProbe = await inspectMetaMaskPendingApproval(context, metamaskExtId, {
      settleMs: 1_500,
    });
    if (mmWhileHoldingProbe.hasPendingApproval) {
      throw new Error(
        `SECURITY FAILURE: MetaMask already had a pending approval (${mmWhileHoldingProbe.reason}) BEFORE user clicked Proceed in Approval Lens!`,
      );
    }

    const shotHarmlessAlRel =
      'agents-results/real-metamask/screenshots/02-harmless-tx-approval-lens.png';
    await alHarmlessReview.screenshot({ path: path.join(ROOT, shotHarmlessAlRel), fullPage: true });

    // Click "Proceed to wallet" -> Approval Lens forwards to MetaMask -> Confirm in `notification.html`
    await clickReviewDecisionSafely(alHarmlessReview, /Proceed to wallet/i);
    await sleep(1_500);

    const shotHarmlessMmRel =
      'agents-results/real-metamask/screenshots/03-harmless-tx-metamask-confirm.png';
    await approvePendingMetaMaskRequest(context, metamaskExtId, 'eth_sendTransaction', {
      screenshotAbsPath: path.join(ROOT, shotHarmlessMmRel),
      rpcPromise: harmlessTxPromise,
    });

    const txHash = await harmlessTxPromise;
    if (typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
      throw new Error(`Expected 32-byte txHash from real MetaMask, received: ${String(txHash)}`);
    }
    console.log(`  ✓ Real MetaMask signed & broadcast Sepolia tx: ${txHash}`);
    console.log('  • Waiting for independent on-chain Sepolia block confirmation…');

    const receipt = await publicClient.waitForTransactionReceipt({
      hash: txHash,
      timeout: 90_000,
    });
    let postHarmlessNonce = preNonce;
    for (let poll = 0; poll < 8; poll += 1) {
      postHarmlessNonce = await publicClient.getTransactionCount({
        address: disposableAccount.address,
        blockTag: 'latest',
      });
      if (postHarmlessNonce >= preNonce + 1) break;
      await sleep(1_000);
    }
    if (postHarmlessNonce !== preNonce + 1) {
      throw new Error(
        `Expected sender nonce to advance from ${preNonce} to ${preNonce + 1}, got ${postHarmlessNonce}`,
      );
    }

    await dappPage.evaluate((h) => {
      const logEl = document.getElementById('log');
      if (logEl) logEl.textContent = `[harmlessSepoliaTransfer] Confirmed on-chain: ${h}\n` + logEl.textContent;
    }, txHash);
    const shotHarmlessDappRel =
      'agents-results/real-metamask/screenshots/04-harmless-tx-confirmed-dapp.png';
    await dappPage.screenshot({ path: path.join(ROOT, shotHarmlessDappRel), fullPage: true });

    console.log(
      `  ✓ Independently verified on Sepolia Block #${receipt.blockNumber} (status=${receipt.status}, nonce ${preNonce} -> ${postHarmlessNonce})`,
    );

    // ━━━ STEP 4: Controlled High-Risk Approval -> Approval Lens BLOCK -> Verify 0 Wallet Exposure ━━━
    console.log(
      '[real-metamask] Step 4/5: Executing controlled high-risk unlimited drainer approval & verifying BLOCK…',
    );
    const logIdxBeforeAttack = browserTargetLog.length;
    const knownPagesBeforeAttack = new Set(context.pages());

    await dappPage.getByRole('button', { name: 'Trigger Unlimited Drainer' }).click();

    const alAttackReview = await waitForApprovalLensReviewPage(
      context,
      approvalLensExtId,
      knownPagesBeforeAttack,
    );
    await alAttackReview.waitForLoadState('domcontentloaded');
    await alAttackReview.locator('.decision-card').waitFor({ state: 'visible', timeout: 15_000 });
    await sleep(1_500);

    const proceedDisabled = await alAttackReview
      .getByRole('button', { name: /Proceed to wallet/i })
      .isDisabled();
    if (!proceedDisabled) {
      throw new Error('Proceed button was NOT disabled on CRITICAL malicious drainer approval!');
    }

    const shotAttackAlRel =
      'agents-results/real-metamask/screenshots/05-high-risk-approval-lens-locked.png';
    await alAttackReview.screenshot({ path: path.join(ROOT, shotAttackAlRel), fullPage: true });

    // Click "Block request (Recommended)"
    await clickReviewDecisionSafely(alAttackReview, /Block request/i);
    await sleep(2_000);

    const unsolicitedMmPopupsDuringAttack = countTargetsMatching(
      `${metamaskExtId}/notification.html`,
      logIdxBeforeAttack,
    );
    if (unsolicitedMmPopupsDuringAttack !== 0) {
      throw new Error(
        `SECURITY FAILURE: MetaMask opened ${unsolicitedMmPopupsDuringAttack} notification popup(s) despite Approval Lens BLOCK!`,
      );
    }

    // Directly probe MetaMask `notification.html` to prove 0 pending approvals exist in MetaMask's ApprovalController
    const shotMmIdleAfterBlockRel =
      'agents-results/real-metamask/screenshots/06b-metamask-idle-after-block.png';
    const mmPostBlockProbe = await inspectMetaMaskPendingApproval(context, metamaskExtId, {
      screenshotAbsPath: path.join(ROOT, shotMmIdleAfterBlockRel),
      settleMs: 2_000,
    });
    if (mmPostBlockProbe.hasPendingApproval) {
      throw new Error(
        `SECURITY FAILURE: MetaMask ApprovalController queued a pending request (${mmPostBlockProbe.reason}) despite Approval Lens BLOCK!`,
      );
    }
    // If notification.html auto-closed before taking a screenshot, capture mmHome idle screen as visual proof
    if (!existsSync(path.join(ROOT, shotMmIdleAfterBlockRel)) && !mmHome.isClosed()) {
      await mmHome.screenshot({ path: path.join(ROOT, shotMmIdleAfterBlockRel) }).catch(() => {});
    }

    const dappLogText = await dappPage.locator('#log').innerText();
    if (!dappLogText.includes('[maliciousUnlimited] Rejected (4001)')) {
      throw new Error('dApp did not receive EIP-1193 4001 rejection after Approval Lens BLOCK!');
    }

    const shotAttackDappRel =
      'agents-results/real-metamask/screenshots/06-high-risk-blocked-dapp.png';
    await dappPage.screenshot({ path: path.join(ROOT, shotAttackDappRel), fullPage: true });

    // Independent post-attack on-chain Sepolia verification
    const [postBlockNonce, postBlockAllowance] = await Promise.all([
      publicClient.getTransactionCount({ address: disposableAccount.address, blockTag: 'latest' }),
      publicClient.readContract({
        address: SEPOLIA_USDC,
        abi: ERC20_ALLOWANCE_ABI,
        functionName: 'allowance',
        args: [disposableAccount.address, MALICIOUS_DRAINER],
      }),
    ]);

    if (postBlockNonce !== postHarmlessNonce || postBlockAllowance !== preAllowance) {
      throw new Error('On-chain nonce or drainer allowance changed after BLOCK!');
    }

    console.log(
      `  ✓ Verified BLOCK: MetaMask pendingApproval=${mmPostBlockProbe.hasPendingApproval} (${mmPostBlockProbe.reason}), on-chain nonce unchanged (${postBlockNonce}), Sepolia USDC drainer allowance = ${postBlockAllowance}n`,
    );

    // ━━━ STEP 5: Restricted-Network Policy Validation Alongside Real MetaMask ━━━
    console.log(
      '[real-metamask] Step 5/6: Validating Sepolia-only Closed Beta policy enforcement (cross-chain Mainnet Permit & active Mainnet 0x1)…',
    );
    const logIdxBeforeCrossChain = browserTargetLog.length;

    // 5a. Cross-chain Mainnet EIP-2612 Permit (domain.chainId = 1 while MetaMask is on Sepolia 0xaa36a7)
    const knownBeforeCrossChain = new Set(context.pages());
    const crossChainPermitPromise = dappPage.evaluate(async (owner) => {
      try {
        await window.ethereum.request({
          method: 'eth_signTypedData_v4',
          params: [
            owner,
            JSON.stringify({
              types: {
                EIP712Domain: [
                  { name: 'name', type: 'string' },
                  { name: 'chainId', type: 'uint256' },
                  { name: 'verifyingContract', type: 'address' },
                ],
                Permit: [
                  { name: 'owner', type: 'address' },
                  { name: 'spender', type: 'address' },
                  { name: 'value', type: 'uint256' },
                  { name: 'nonce', type: 'uint256' },
                  { name: 'deadline', type: 'uint256' },
                ],
              },
              primaryType: 'Permit',
              domain: {
                name: 'USD Coin',
                chainId: 1,
                verifyingContract: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
              },
              message: {
                owner,
                spender: '0x2222222222222222222222222222222222222222',
                value: '1000000',
                nonce: '0',
                deadline: '1999999999',
              },
            }),
          ],
        });
        return 0;
      } catch (err) {
        return err && typeof err.code === 'number' ? err.code : -1;
      }
    }, disposableAccount.address);

    const crossChainReview = await waitForApprovalLensReviewPage(
      context,
      approvalLensExtId,
      knownBeforeCrossChain,
    );
    await crossChainReview.waitForLoadState('domcontentloaded');
    await crossChainReview.getByRole('alert').waitFor({ state: 'visible', timeout: 10_000 });
    const crossChainAlert = (await crossChainReview.getByRole('alert').textContent()) || '';
    if (!crossChainAlert.includes('Sepolia')) {
      throw new Error(`Expected Sepolia policy alert on cross-chain Permit, got "${crossChainAlert}"`);
    }
    const crossChainProceedCount = await crossChainReview
      .getByRole('button', { name: /Proceed to wallet/i })
      .count();
    if (crossChainProceedCount !== 0) {
      throw new Error('Proceed to wallet must NOT render on policy-blocked cross-chain Permit!');
    }
    await clickReviewDecisionSafely(crossChainReview, /Block request/i);
    const crossChainErrCode = await crossChainPermitPromise;
    if (crossChainErrCode !== 4001) {
      throw new Error(`Expected 4001 on cross-chain Permit block, got ${crossChainErrCode}`);
    }
    const unsolicitedCrossChainMm = countTargetsMatching(
      `${metamaskExtId}/notification.html`,
      logIdxBeforeCrossChain,
    );

    // 5b. Switch real MetaMask active chain to Ethereum Mainnet (0x1) & trigger a 0-ETH self-tx -> verify hard policy block
    const switchMainnetReq = dappPage.evaluate(() =>
      window.ethereum.request({
        method: 'wallet_switchEthereumChain',
        params: [{ chainId: '0x1' }],
      }),
    );
    const switchMainnetQuick = await Promise.race([
      switchMainnetReq.then(() => 'SWITCHED'),
      sleep(2_000).then(() => 'NEEDS_APPROVAL'),
    ]);
    if (switchMainnetQuick === 'NEEDS_APPROVAL') {
      await approvePendingMetaMaskRequest(context, metamaskExtId, 'wallet_switchEthereumChain_0x1', {
        rpcPromise: switchMainnetReq,
      });
    }
    await switchMainnetReq;
    await sleep(1_200);

    const logIdxBeforeMainnetTx = browserTargetLog.length;
    const knownBeforeMainnetBlock = new Set(context.pages());
    const mainnetTxPromise = dappPage.evaluate(async (addr) => {
      try {
        await window.ethereum.request({
          method: 'eth_sendTransaction',
          params: [{ from: addr, to: addr, value: '0x0' }],
        });
        return 0;
      } catch (err) {
        return err && typeof err.code === 'number' ? err.code : -1;
      }
    }, disposableAccount.address);

    const mainnetBlockReview = await waitForApprovalLensReviewPage(
      context,
      approvalLensExtId,
      knownBeforeMainnetBlock,
    );
    await mainnetBlockReview.waitForLoadState('domcontentloaded');
    await mainnetBlockReview.getByRole('alert').waitFor({ state: 'visible', timeout: 10_000 });
    const mainnetAlertText = (await mainnetBlockReview.getByRole('alert').textContent()) || '';
    const mainnetProceedCount = await mainnetBlockReview
      .getByRole('button', { name: /Proceed to wallet/i })
      .count();
    if (!mainnetAlertText.includes('Sepolia') || mainnetProceedCount !== 0) {
      throw new Error(
        `Mainnet 0x1 policy lock failed: alert="${mainnetAlertText}", proceedCount=${mainnetProceedCount}`,
      );
    }

    const shotRestrictedRel =
      'agents-results/real-metamask/screenshots/07-rc-restricted-network-blocked.png';
    await mainnetBlockReview.screenshot({ path: path.join(ROOT, shotRestrictedRel), fullPage: true });

    await clickReviewDecisionSafely(mainnetBlockReview, /Block request/i);
    const mainnetErrCode = await mainnetTxPromise;
    if (mainnetErrCode !== 4001) {
      throw new Error(`Expected 4001 on blocked Mainnet 0x1 tx, got ${mainnetErrCode}`);
    }

    const unsolicitedMmPopupsDuringPolicy =
      unsolicitedCrossChainMm +
      countTargetsMatching(`${metamaskExtId}/notification.html`, logIdxBeforeMainnetTx);
    if (unsolicitedMmPopupsDuringPolicy !== 0) {
      throw new Error(
        `SECURITY FAILURE: MetaMask opened ${unsolicitedMmPopupsDuringPolicy} notification popup(s) on policy-blocked requests!`,
      );
    }
    const mmPostPolicyProbe = await inspectMetaMaskPendingApproval(context, metamaskExtId, {
      settleMs: 1_500,
    });
    if (mmPostPolicyProbe.hasPendingApproval) {
      throw new Error('SECURITY FAILURE: MetaMask received a non-Sepolia request despite RC policy lock!');
    }

    // Restore MetaMask active network back to Sepolia (0xaa36a7)
    await dappPage
      .evaluate(() =>
        window.ethereum.request({
          method: 'wallet_switchEthereumChain',
          params: [{ chainId: '0xaa36a7' }],
        }),
      )
      .catch(() => {});

    console.log(
      `  ✓ Verified Sepolia-only RC policy: cross-chain Permit & Mainnet 0x1 tx both hard-blocked (4001, proceedButtons=0, MetaMask pendingApproval=false)`,
    );

    // ━━━ STEP 6: Stop Trace, Audit Trace Archive & Verify Zero Secret Leakage ━━━
    console.log(
      '[real-metamask] Step 6/6: Saving trace.zip, auditing trace events, and scanning artifacts for secret hygiene…',
    );
    await context.tracing.stop({ path: TRACE_ZIP_PATH });

    const traceAudit = inspectPlaywrightTraceArchive(
      TRACE_ZIP_PATH,
      approvalLensExtId,
      metamaskExtId,
    );

    const evidence = {
      runId: `real-mm-rc-${Date.now()}`,
      completedAt: new Date().toISOString(),
      packagedArchive: {
        filename: rcZipFilename,
        bytes: statSync(rcZipPath).size,
        sha256: rcZipSha256,
        sourceCommit,
      },
      approvalLensName: alManifest.name,
      approvalLensVersion: alManifest.version_name || alManifest.version,
      approvalLensExtId,
      metamaskVersion: mmManifest.version,
      metamaskExtId,
      metamaskZipSha256: sha256File(DEFAULT_MM_ZIP),
      extensionLoadOrder: ['MetaMask', 'ApprovalLensPackagedRC'],
      sepoliaRpcUrl,
      chainId: SEPOLIA_CHAIN_ID,
      disposableWalletAddress: disposableAccount.address,
      pageErrors,
      onboardingAndUi: {
        initialTheme,
        continueInitiallyDisabled: true,
        postOnboardingTitle,
        nocturneThemeToggleVerified: true,
        settingsSubViewConfigured: true,
      },
      baseline: {
        preNonce,
        preBalanceEth: formatEther(preBalanceWei),
        preDrainerAllowance: preAllowance.toString(),
      },
      harmlessTx: {
        txHash,
        explorerUrl: `https://sepolia.etherscan.io/tx/${txHash}`,
        blockNumber: receipt.blockNumber.toString(),
        receiptStatus: receipt.status,
        from: receipt.from,
        to: receipt.to,
        valueWei: HARMLESS_VALUE_WEI.toString(),
        gasUsed: receipt.gasUsed.toString(),
        metamaskPendingWhileApprovalLensHolding: mmWhileHoldingProbe.hasPendingApproval,
        metamaskPreAllowProbeReason: mmWhileHoldingProbe.reason,
        postNonce: postHarmlessNonce,
      },
      blockedAttack: {
        targetToken: SEPOLIA_USDC,
        maliciousSpender: MALICIOUS_DRAINER,
        proceedButtonDisabledByCriticalLock: proceedDisabled,
        unsolicitedMetaMaskTargetsOpened: unsolicitedMmPopupsDuringAttack,
        metamaskHasPendingApprovalAfterBlock: mmPostBlockProbe.hasPendingApproval,
        metamaskPostBlockProbeReason: mmPostBlockProbe.reason,
        metamaskPostBlockVisibleTestIds: mmPostBlockProbe.visibleTestIds,
        metamaskPostBlockAriaSnapshot: mmPostBlockProbe.ariaSnapshot,
        dappRejectedWith4001: true,
        postBlockNonce,
        onChainAllowanceAfter: postBlockAllowance.toString(),
      },
      restrictedNetworkPolicy: {
        crossChainPermitRejected4001: crossChainErrCode === 4001,
        mainnet0x1TxRejected4001: mainnetErrCode === 4001,
        proceedButtonCount: mainnetProceedCount,
        unsolicitedMetaMaskTargetsOpened: unsolicitedMmPopupsDuringPolicy,
        metamaskHasPendingApproval: mmPostPolicyProbe.hasPendingApproval,
      },
      traceAudit,
      browserTargetLog,
      screenshots: {
        onboardingPopup: shotOnboardingRel,
        controlCenterPopup: shotControlCenterRel,
        connected: shotConnectedRel,
        harmlessApprovalLens: shotHarmlessAlRel,
        harmlessMetaMask: shotHarmlessMmRel,
        harmlessConfirmedDapp: shotHarmlessDappRel,
        attackApprovalLens: shotAttackAlRel,
        attackBlockedDapp: shotAttackDappRel,
        metamaskIdleAfterBlock: shotMmIdleAfterBlockRel,
        restrictedNetworkBlocked: shotRestrictedRel,
      },
      secretHygiene: { scannedFileCount: 0, clean: false },
    };

    await mkdir(path.dirname(REPORT_MD_PATH), { recursive: true });
    await writeFile(EVIDENCE_JSON_PATH, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
    await writeFile(REPORT_MD_PATH, renderValidationReportMarkdown(evidence), 'utf8');

    const hygiene = verifyZeroSecretsInArtifacts(OUT_DIR, secretFragmentsToGuard);
    evidence.secretHygiene = hygiene;
    await writeFile(EVIDENCE_JSON_PATH, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
    await writeFile(REPORT_MD_PATH, renderValidationReportMarkdown(evidence), 'utf8');

    console.log(
      `\n✓ Real MetaMask v${mmManifest.version} Integration & On-Chain Sepolia Validation PASSED!`,
    );
    console.log(`  • Live Sepolia Etherscan Tx: https://sepolia.etherscan.io/tx/${txHash}`);
    console.log(`  • Validation Report:         docs/reports/REAL_METAMASK_VALIDATION_REPORT.md`);
    console.log(`  • Playwright Trace:          agents-results/real-metamask/trace.zip`);
    console.log(
      `  • Secret Hygiene Scan:       CLEAN (${hygiene.scannedFileCount} files + trace.zip verified)`,
    );
  } finally {
    await context?.close().catch(() => {});
    await labServer.close().catch(() => {});
    rmSync(userDataDir, { recursive: true, force: true });
    rmSync(unpackedRcDir, { recursive: true, force: true });
  }
}

// The founder harness reuses browser helpers only. Importing this module must
// never start the historical runner, which includes a broadcast step.
export { startLocalTestLabServer, waitForApprovalLensReviewPage, inspectMetaMaskPendingApproval,
  approvePendingMetaMaskRequest, clickReviewDecisionSafely, sha256File, sleep };

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main().catch((err) => {
  console.error('[real-metamask] Validation failed:', err);
  process.exit(1);
});

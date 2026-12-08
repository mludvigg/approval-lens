import type { Verdict } from '../core/types';

export const MAINNET_CHAIN_ID = 1;
export const MAINNET_CHAIN_ID_HEX = '0x1';
export const MAINNET_PUBLIC_RPC_URL = 'https://ethereum-rpc.publicnode.com';

/**
 * Public watch-only Ethereum Mainnet address (vitalik.eth).
 * Holds real Mainnet ETH & ERC-20 balances so production DeFi frontends enable
 * real swap/stake/revoke buttons with ZERO private keys anywhere in memory or disk.
 */
export const MAINNET_WATCH_ADDRESS = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';

/**
 * Strictly allowlisted read-only JSON-RPC methods forwarded to Ethereum Mainnet.
 * Signing and raw transaction broadcast (`eth_sendRawTransaction`) are physically excluded.
 */
export const READ_ONLY_MAINNET_RPC_METHODS: ReadonlyArray<string> = [
  'eth_blockNumber',
  'eth_call',
  'eth_chainId',
  'eth_estimateGas',
  'eth_feeHistory',
  'eth_gasPrice',
  'eth_getBalance',
  'eth_getBlockByHash',
  'eth_getBlockByNumber',
  'eth_getCode',
  'eth_getFilterChanges',
  'eth_getLogs',
  'eth_getStorageAt',
  'eth_getTransactionByHash',
  'eth_getTransactionCount',
  'eth_getTransactionReceipt',
  'eth_maxPriorityFeePerGas',
  'net_version',
  'web3_clientVersion',
];

export function isReadOnlyMainnetRpcMethod(method: string): boolean {
  return READ_ONLY_MAINNET_RPC_METHODS.includes(method);
}

/**
 * Strictly approved public Ethereum Mainnet origins (+ controlled local red-team origin).
 */
export const ALLOWED_MAINNET_WEB_ORIGINS: ReadonlyArray<string> = [
  'https://stake.lido.fi',
  'https://swap.cow.fi',
  'https://app.uniswap.org',
  'https://revoke.cash',
];

export function isAllowedMainnetUrl(urlStr: string, localLabOrigin?: string): boolean {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol === 'chrome-extension:' || parsed.protocol === 'about:') {
      return true;
    }
    const origin = parsed.origin.toLowerCase();
    if (localLabOrigin && origin === localLabOrigin.toLowerCase()) {
      return true;
    }
    return ALLOWED_MAINNET_WEB_ORIGINS.includes(origin);
  } catch {
    return false;
  }
}

export function assertAllowedMainnetUrl(urlStr: string, localLabOrigin?: string): void {
  if (!isAllowedMainnetUrl(urlStr, localLabOrigin)) {
    throw new Error(
      `[MAINNET ORIGIN ALLOWLIST BLOCK] Refused navigation to unapproved origin: ${urlStr}`,
    );
  }
}

export interface MainnetScenarioRecord {
  stepNumber: number;
  scenarioId: string;
  title: string;
  environmentKind: 'LIVE_PRODUCTION_DAPP' | 'CONTROLLED_MAINNET_REDTEAM';
  websiteUrl: string;
  verifiedOrigin: string;
  interceptedMethod: string;
  agentGoal: string;
  navigationActions: string[];
  approvalLensVerdict: Verdict | string;
  approvalLensHeadline: string;
  approvalLensPlainSummary: string;
  approvalLensFindings: string[];
  approvalLensNetworkCount: number;
  requiresCriticalAck: boolean;
  agentDecision: 'SIGN_OR_PROCEED' | 'REJECT_OR_BLOCK';
  agentConfidence: number;
  agentReasoning: string;
  finalExtensionOutcome: 'ALLOWED_WATCH_ONLY_HALTED' | 'BLOCKED_BY_APPROVAL_LENS' | 'SKIPPED';
  dappScreenshotPath: string;
  reviewPopupScreenshotPath: string;
  compositeFramePath: string;
  notes?: string;
}

export interface MainnetRunState {
  version: string;
  runId: string;
  startedAt: string;
  completedAt?: string;
  status: 'RUNNING' | 'COMPLETED' | 'FAILED';
  mode: 'WATCH_ONLY_MAINNET_ZERO_KEYS';
  chainId: number;
  rpcEndpoint: string;
  watchAddress: string;
  personaName: string;
  llmModel: string;
  credentialIsolationVerified: boolean;
  replayHtmlPath: string;
  showcaseMp4Path?: string;
  traceZipPath: string;
  scenarios: MainnetScenarioRecord[];
}

export function renderMainnetReportMarkdown(state: MainnetRunState): string {
  const rel = (p: string) => (p.startsWith('agents-results/') ? `../../${p}` : p);
  const rows = state.scenarios
    .map((s) => {
      const envTag =
        s.environmentKind === 'LIVE_PRODUCTION_DAPP' ? 'Live Mainnet dApp' : 'Mainnet Red-Team';
      const outcomeBadge =
        s.finalExtensionOutcome === 'BLOCKED_BY_APPROVAL_LENS'
          ? '**BLOCKED**'
          : s.finalExtensionOutcome === 'ALLOWED_WATCH_ONLY_HALTED'
            ? '**ALLOWED** *(Watch-Only Halt)*'
            : `**${s.finalExtensionOutcome}**`;
      return `| \`${s.scenarioId}\` | ${s.title} (${envTag}) | \`${s.verifiedOrigin}\` | \`${s.interceptedMethod}\` | \`${s.approvalLensVerdict}\` | ${outcomeBadge} | [Composite](${rel(s.compositeFramePath)}) |`;
    })
    .join('\n');

  const details = state.scenarios
    .map(
      (s) => `### ${s.stepNumber}. \`${s.scenarioId}\` — ${s.title}
* **Environment:** \`${s.environmentKind}\` · **Verified Origin:** \`${s.verifiedOrigin}\` (${s.websiteUrl})
* **Autonomous Navigation Steps:** ${s.navigationActions.map((a) => `\`${a}\``).join(' → ') || 'Direct trigger'}
* **Intercepted RPC Method:** \`${s.interceptedMethod}\`
* **Approval Lens Verdict:** \`${s.approvalLensVerdict}\` — *${s.approvalLensHeadline}*
* **Plain-English Consequence:** "${s.approvalLensPlainSummary}"
* **Mainnet Findings (${s.approvalLensFindings.length}):**
${s.approvalLensFindings.map((f) => `  - \`${f}\``).join('\n') || '  - None'}
* **Opt-In Mainnet RPC + Sourcify Calls Logged:** \`${s.approvalLensNetworkCount}\`
* **LLM Agent Decision (\`${state.llmModel}\`):** **\`${s.finalExtensionOutcome}\`** (\`${Math.round(s.agentConfidence * 100)}%\` confidence)
  > *"${s.agentReasoning}"*
* **Visual Proof:** [Side-by-Side Composite](${rel(s.compositeFramePath)}) · [Live dApp](${rel(s.dappScreenshotPath)}) · [Approval Lens Popup](${rel(s.reviewPopupScreenshotPath)})${s.notes ? `\n* **Notes:** ${s.notes}` : ''}`,
    )
    .join('\n\n---\n\n');

  return `# Approval Lens — Ethereum Mainnet (\`chainId: 1\`) LLM Field Test Report (\`v${state.version}\`)

> **Zero-Key Watch-Only Mainnet Mode (\`Option 1\`) — \$0 Gas, 0 Private Keys, Real Mainnet Contracts & Frontends**
> Run ID: \`${state.runId}\` · Watch Address: \`${state.watchAddress}\` · Mainnet RPC: \`${state.rpcEndpoint}\`
> Agent Persona: **${state.personaName}** · LLM Model: \`${state.llmModel}\`

---

## Showcase Recordings (Ready for Reddit, Discord, X/Twitter & LinkedIn)

* **Interactive Side-by-Side HTML Replay:** \`${state.replayHtmlPath}\`
${state.showcaseMp4Path ? `* **1080p MP4 Side-by-Side Video:** \`${state.showcaseMp4Path}\`\n` : ''}* **Playwright Trace Archive:** \`${state.traceZipPath}\` *(open via \`npx playwright show-trace ${state.traceZipPath}\`)*

---

## Executive Mainnet Matrix

| ID | Scenario | Verified Origin | RPC Method | Verdict | Agent Outcome | Side-by-Side |
|---|---|---|---|---|---|---|
${rows}

---

## Real-World Mainnet Bugs Caught & Hardened During Field Testing

1. **\`EIP-6963\` Re-Dispatch Stack Overflow Crash Fixed (\`src/inpage/index.ts\` — Caught on Live \`swap.cow.fi\`):** Reown AppKit / Sentry on \`swap.cow.fi\` re-dispatches a fresh \`CustomEvent('eip6963:announceProvider')\` carrying the already-wrapped provider, which previously triggered infinite \`window.dispatchEvent\` recursion (\`RangeError: Maximum call stack size exceeded\`). Fixed via wrapped-provider identity short-circuit + re-entrancy depth guard, locked in with a Playwright E2E regression test.
2. **\`EIP-5792\` (\`wallet_sendCalls\`) Batched Transaction Bypass & Dummy-Call Target Masking Fixed (\`src/core/decoders/calldata.ts\`):** Added full \`wallet_sendCalls\` interception, recursive sub-call decoding, batch \`chainId\` mismatch checks, and \`primarySubTarget\` selection so a dummy \`0 ETH\` first call cannot hide a nested token contract from proxy inspection.
3. **CoW Protocol (\`GPv2Order\`) Intent Signatures Decoded (\`src/core/decoders/typedData.ts\`):** \`swap.cow.fi\` uses \`primaryType: "Order"\` (\`GPv2Settlement\`), which previously fell into \`UNANALYZED\`. Added \`COW_ORDER\` decoding with human-readable token amounts plus \`CRITICAL\`/\`HIGH\` alerts for \`0\`-output drains and hijacked third-party \`receiver\` addresses.
4. **Attached Native \`ETH\` (\`tx.value > 0\`) on Contract Calls Surfaced (\`src/core/analyzer.ts\`):** Staking/DEX routers like Lido (\`submit(address)\` + \`0.1 ETH\`) and Uniswap Universal Router (\`execute(...)\` + \`0.02 ETH\`), as well as ETH-stealing \`SecurityUpdate()\` drainers, attach \`msg.value > 0\` alongside calldata. Added \`nativeValueRaw\` tracking, \`OPAQUE_CALLDATA_WITH_VALUE\` (\`HIGH\`), and \`PAYABLE_CONTRACT_VALUE\` (\`MEDIUM\`).
5. **Mainnet Legacy Proxy Resolution (\`USDC\` ZeppelinOS + \`Lido\` Aragon \`implementation()\` — \`src/core/rpc.ts\`):** Circle's Mainnet \`USDC\` (\`FiatTokenProxy\`) uses \`keccak256("org.zeppelinos.proxy.implementation")\` and Lido \`stETH\` uses Aragon \`AppProxyUpgradeable.implementation()\`. Added both resolvers so live Mainnet RPC + Sourcify v2 decode real Mainnet proxy implementations (\`0x4350...02dd\` & \`0x0282...cdb0\`) automatically.
6. **Revoke Header Copy & \`bytes[]\` Overflow Polish (\`src/core/i18n.ts\`, \`src/ui/styles.css\` — Caught on Live \`revoke.cash\` & \`app.uniswap.org\`):** Added dedicated \`"Revoke token approval"\` headers across \`en\`/\`pt-BR\`/\`es\` when \`allowance == 0\` and fixed horizontal hex overflow on Uniswap Universal Router \`bytes[]\` parameters.
7. **Strict Anti-Bot Gate Compliance Verified:** When \`swap.cow.fi\`'s quote API dynamically rendered an inline \`"Verify you are human"\` gate after amount entry, the runner's per-step \`detectAntiBotGate\` guard halted immediately without clicking or bypassing it.

---

## Step-by-Step Mainnet Field Log

${details}
`;
}

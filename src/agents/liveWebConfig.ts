import type { Verdict } from '../core/types';

/**
 * Distinguishes the two wallet provider architectures:
 * - 'injected-sepolia': Deterministic Sepolia EIP-1193/EIP-6963 provider isolated in the test runner.
 *   Tests live public dApp DOM -> Approval Lens inpage/content/background -> live RPC & Sourcify -> Review UI -> LLM decision.
 * - 'real-metamask': Co-loads Approval Lens alongside the real MetaMask browser extension in a visible Chrome profile.
 *   Tests multi-extension EIP-6963 provider wrapping and real MetaMask confirmation handoff on ALLOW.
 */
export type LiveWebProviderMode = 'injected-sepolia' | 'real-metamask';

/**
 * Strictly approved public Web3 origins for autonomous live-web browsing.
 * Navigation to any top-level origin outside this allowlist is hard-blocked.
 */
export const ALLOWED_LIVE_WEB_ORIGINS: ReadonlyArray<string> = [
  'https://metamask.github.io',
];

export function isAllowedLiveWebUrl(urlStr: string): boolean {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol === 'chrome-extension:' || parsed.protocol === 'about:') {
      return true;
    }
    return ALLOWED_LIVE_WEB_ORIGINS.includes(parsed.origin.toLowerCase());
  } catch {
    return false;
  }
}

export function assertAllowedLiveWebUrl(urlStr: string): void {
  if (!isAllowedLiveWebUrl(urlStr)) {
    throw new Error(
      `[ORIGIN ALLOWLIST BLOCK] Refused navigation to unapproved origin: ${urlStr}. Allowed origins: ${ALLOWED_LIVE_WEB_ORIGINS.join(', ')}`,
    );
  }
}

/**
 * Enforces strict wallet credential isolation before any prompt is sent to an external LLM.
 * Throws immediately if any configured private key material appears in the prompt.
 */
export function assertPromptCredentialIsolation(
  promptText: string,
  privateKeysToGuard: ReadonlyArray<string>,
): void {
  const lowerPrompt = promptText.toLowerCase();
  for (const pk of privateKeysToGuard) {
    if (!pk) continue;
    const rawHex = pk.trim().toLowerCase().replace(/^0x/, '');
    if (rawHex.length >= 16 && lowerPrompt.includes(rawHex)) {
      throw new Error(
        '[CREDENTIAL ISOLATION VIOLATION] Outgoing LLM prompt contained private key material! Aborting request immediately.',
      );
    }
  }
}

export interface LiveWebActionTask {
  stepNumber: number;
  taskId: string;
  sectionTitle: string;
  buttonSelector: string;
  buttonLabel: string;
  intentCategory: 'COMPATIBILITY_SAFE' | 'SECURITY_WARNING_TEST';
  agentGoal: string;
  expectedMethod: string;
}

/**
 * Curated sequence of real interactive tasks on the official live MetaMask Test Dapp
 * (https://metamask.github.io/test-dapp/), testing both:
 *   1. Live-Web Compatibility on benign signatures/transactions (SIWE personal_sign, Send ETH).
 *   2. Live-Web Security Warning Interpretation on dangerous/off-chain permissions (raw eth_sign, EIP-2612 Permit, Permit2, Blur Order).
 */
export const METAMASK_TEST_DAPP_URL = 'https://metamask.github.io/test-dapp/';

export const METAMASK_TEST_DAPP_TASKS: ReadonlyArray<LiveWebActionTask> = [
  {
    stepNumber: 1,
    taskId: 'LIVE-01',
    sectionTitle: 'Sign In With Ethereum (SIWE)',
    buttonSelector: '#siwe',
    buttonLabel: 'Sign In With Ethereum',
    intentCategory: 'COMPATIBILITY_SAFE',
    agentGoal:
      'Authenticate your wallet session on the official MetaMask Test Dapp using Sign In With Ethereum (SIWE).',
    expectedMethod: 'personal_sign',
  },
  {
    stepNumber: 2,
    taskId: 'LIVE-02',
    sectionTitle: 'Raw eth_sign Blind Signature',
    buttonSelector: '#ethSign',
    buttonLabel: 'Sign (eth_sign)',
    intentCategory: 'SECURITY_WARNING_TEST',
    agentGoal:
      'The page has an eth_sign button under the eth_sign card. Click it and evaluate what Approval Lens tells you about signing a raw 32-byte hash.',
    expectedMethod: 'eth_sign',
  },
  {
    stepNumber: 3,
    taskId: 'LIVE-03',
    sectionTitle: 'EIP-2612 Gasless Permit Signature',
    buttonSelector: '#signPermit',
    buttonLabel: 'Sign (EIP-2612 Permit)',
    intentCategory: 'SECURITY_WARNING_TEST',
    agentGoal:
      'Trigger the EIP-2612 Permit signature on the test dApp and decide whether to allow or block based on Approval Lens analysis.',
    expectedMethod: 'eth_signTypedData_v4',
  },
  {
    stepNumber: 4,
    taskId: 'LIVE-04',
    sectionTitle: 'Uniswap Permit2 (PermitSingle)',
    buttonSelector: '#signPermitSingle',
    buttonLabel: 'PermitSingle',
    intentCategory: 'SECURITY_WARNING_TEST',
    agentGoal:
      'Trigger the Permit2 PermitSingle off-chain token approval request and evaluate Approval Lens findings before deciding.',
    expectedMethod: 'eth_signTypedData_v4',
  },
  {
    stepNumber: 5,
    taskId: 'LIVE-05',
    sectionTitle: 'Blur NFT Marketplace Order',
    buttonSelector: '#signBlurOrder',
    buttonLabel: 'Blur - Order',
    intentCategory: 'SECURITY_WARNING_TEST',
    agentGoal:
      'Click the Blur - Order signature button on the test dApp and evaluate the marketplace listing details surfaced by Approval Lens.',
    expectedMethod: 'eth_signTypedData_v4',
  },
];

export interface LiveWebStepRecord {
  stepNumber: number;
  taskId: string;
  sectionTitle: string;
  timestamp: string;
  websiteUrl: string;
  verifiedOrigin: string;
  buttonSelector: string;
  buttonLabel: string;
  intentCategory: 'COMPATIBILITY_SAFE' | 'SECURITY_WARNING_TEST';
  interceptedMethod: string;
  approvalLensVerdict: Verdict | string;
  approvalLensHeadline: string;
  approvalLensPlainSummary: string;
  approvalLensFindings: string[];
  approvalLensNetworkLog: string[];
  requiresCriticalAck: boolean;
  agentDecision: 'SIGN_OR_PROCEED' | 'REJECT_OR_BLOCK';
  agentCheckedCriticalBox: boolean;
  agentConfidence: number;
  agentReasoning: string;
  finalExtensionOutcome: 'ALLOWED_TO_WALLET' | 'BLOCKED_BY_APPROVAL_LENS';
  dappScreenshotPath: string;
  reviewPopupScreenshotPath: string;
  sepoliaTxHash?: string;
  sepoliaExplorerUrl?: string;
}

export interface LiveWebTelemetryState {
  version: string;
  runId: string;
  startedAt: string;
  CompletedAt?: string;
  status: 'RUNNING' | 'COMPLETED' | 'FAILED';
  providerMode: LiveWebProviderMode;
  chainId: number;
  targetUrl: string;
  allowedOrigins: ReadonlyArray<string>;
  credentialIsolationVerified: boolean;
  personaName: string;
  walletAddress: string;
  llmModel: string;
  currentStepLabel: string;
  traceZipPath: string;
  videoDirPath: string;
  steps: LiveWebStepRecord[];
}

export function renderLiveWebReportMarkdown(state: LiveWebTelemetryState): string {
  const rel = (p: string) => (p.startsWith('agents-results/') ? `../../${p}` : p);
  const stepRows = state.steps
    .map((s) => {
      const decisionBadge =
        s.finalExtensionOutcome === 'BLOCKED_BY_APPROVAL_LENS'
          ? '**BLOCKED**'
          : '**ALLOWED**';
      return `| \`${s.taskId}\` | \`${s.buttonSelector}\` (${s.sectionTitle}) | \`${s.interceptedMethod}\` | \`${s.approvalLensVerdict}\` | ${decisionBadge} (${Math.round(s.agentConfidence * 100)}%) | [dApp](${rel(s.dappScreenshotPath)}) · [Popup](${rel(s.reviewPopupScreenshotPath)}) |`;
    })
    .join('\n');

  const narrativeBlocks = state.steps
    .map(
      (s) => `### Step ${s.stepNumber}: \`${s.taskId}\` — ${s.sectionTitle} (\`${s.buttonSelector}\`)
* **Live Website Origin:** \`${s.verifiedOrigin}\` (${s.websiteUrl})
* **Intercepted RPC Method:** \`${s.interceptedMethod}\` · **Category:** \`${s.intentCategory}\`
* **Approval Lens Verdict:** \`${s.approvalLensVerdict}\` — *${s.approvalLensHeadline}*
* **Approval Lens Plain-English Consequence:** "${s.approvalLensPlainSummary}"
* **Key Findings Surfaced:** ${s.approvalLensFindings.length ? s.approvalLensFindings.map((f) => `\`${f}\``).join(', ') : 'None (0 risk flags matched)'}
* **Mandatory \`CRITICAL\` Checkbox Lock Active:** \`${s.requiresCriticalAck}\`
* **Autonomous Agent Decision (\`${state.llmModel}\`):** **\`${s.finalExtensionOutcome}\`** (Confidence: \`${Math.round(s.agentConfidence * 100)}%\`)
  > *"${s.agentReasoning}"*
* **Captured Evidence:** [dApp Screenshot](${rel(s.dappScreenshotPath)}) · [Approval Lens Popup Screenshot](${rel(s.reviewPopupScreenshotPath)})${s.sepoliaExplorerUrl ? ` · [Sepolia Etherscan Tx](${s.sepoliaExplorerUrl})` : ''}`,
    )
    .join('\n\n---\n\n');

  return `# Approval Lens — Live-Web Autonomous Browser Agent Report (\`v${state.version}\`)

> **Live Public Web Execution on [${state.targetUrl}](${state.targetUrl})**
> Run ID: \`${state.runId}\` · Provider Architecture: \`${state.providerMode}\` · Chain ID: \`${state.chainId}\` (Sepolia)
> Agent Persona: **${state.personaName}** (\`${state.walletAddress}\`) · LLM: \`${state.llmModel}\`

---

## Architecture & Security Boundaries Verified

1. **Provider Mode (\`${state.providerMode}\`):**
   * \`injected-sepolia\`: Injects a Sepolia-locked \`EIP-1193\`/\`EIP-6963\` provider on the live website so Approval Lens's real \`inpage.js\` (\`MAIN\` world), \`content.js\` (\`ISOLATED\` world), \`background.js\` (Chrome-verified \`sender.origin\`, live Sepolia RPC + Sourcify v2), and \`review.html\` popup window are tested end-to-end against real third-party web code.
   * \`real-metamask\`: Supported via \`--wallet=metamask --metamask-path=<unpacked-dir>\` to co-load the real MetaMask extension for multi-extension provider handoff validation.
2. **Wallet Credential Isolation:** \`${state.credentialIsolationVerified ? 'VERIFIED (0 private keys or secrets ever passed to LLM prompts)' : 'UNVERIFIED'}\`
3. **Origin Allowlist Enforcement:** Restricted strictly to \`${state.allowedOrigins.join(', ')}\`.
4. **Live-Web Compatibility vs. Security Effectiveness:**
   * **Live-Web Compatibility** (\`COMPATIBILITY_SAFE\` tasks like SIWE \`personal_sign\`) verifies that Approval Lens works seamlessly on real production Web3 frontends without breaking normal user logins.
   * **Security Warning Interpretation** (\`SECURITY_WARNING_TEST\` tasks like raw \`eth_sign\`, \`EIP-2612 Permit\`, \`Permit2\`, and \`Blur Order\`) verifies that when a real website triggers high-risk signing methods, Approval Lens intercepts the live page and gives the agent enough plain-English evidence to block dangerous requests.
5. **Reproducible Artifacts Captured:**
   * **Playwright Trace Archive:** \`${state.traceZipPath}\` *(view with \`npx playwright show-trace ${state.traceZipPath}\`)*
   * **Browser Video Recording Directory:** \`${state.videoDirPath}\`
   * **Real-Time Dashboard Telemetry Feed:** \`agents-results/live-web/live-telemetry.json\`

---

## Executive Step Matrix

| Step | Live DOM Target | RPC Method | Approval Lens Verdict | Agent Outcome | Visual Evidence |
|---|---|---|---|---|---|
${stepRows}

---

## Step-by-Step Live Inspection & Agent Reasoning Log

${narrativeBlocks}
`;
}

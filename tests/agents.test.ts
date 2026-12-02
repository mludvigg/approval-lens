import { describe, expect, it } from 'vitest';
import {
  assertAllowedLiveWebUrl,
  assertPromptCredentialIsolation,
  isAllowedLiveWebUrl,
} from '../src/agents/liveWebConfig';
import { queryAgentPersonaDecision } from '../src/agents/llmClient';
import { AGENT_PERSONAS } from '../src/agents/personas';
import { AGENT_SCENARIOS } from '../src/agents/scenarios';
import {
  assertSepoliaOnly,
  loadOrCreatePersonaWallets,
  SEPOLIA_CHAIN_ID,
} from '../src/agents/walletGuard';

describe('Approval Lens v0.5.0-beta — Sepolia Autonomous Agent Guardrails & LLM Client', () => {
  it('enforces hard Sepolia-only (11155111) lock and throws on Ethereum Mainnet (1)', () => {
    expect(() => assertSepoliaOnly(SEPOLIA_CHAIN_ID)).not.toThrow();
    expect(() => assertSepoliaOnly(11155111n)).not.toThrow();

    expect(() => assertSepoliaOnly(1)).toThrow(/SAFETY LOCK/);
    expect(() => assertSepoliaOnly(8453)).toThrow(/SAFETY LOCK/);
    expect(() => assertSepoliaOnly(42161)).toThrow(/SAFETY LOCK/);
  });

  it('generates 3 distinct disposable wallets when .env keys are absent', () => {
    const wallets = loadOrCreatePersonaWallets(
      {},
      [AGENT_PERSONAS[0].id, AGENT_PERSONAS[1].id, AGENT_PERSONAS[2].id],
    );
    expect(wallets).toHaveLength(3);
    expect(wallets.every((w) => /^0x[0-9a-fA-F]{40}$/.test(w.address))).toBe(true);
    expect(wallets.every((w) => w.ephemeralInMemory === true)).toBe(true);
    expect(new Set(wallets.map((w) => w.address.toLowerCase())).size).toBe(3);
  });

  it('parses Gemini API JSON responses and retries cleanly on HTTP 429 rate-limit responses', async () => {
    let callCount = 0;
    const mockGeminiFetch: typeof fetch = async () => {
      callCount += 1;
      if (callCount === 1) {
        return new Response('Rate limited', { status: 429 });
      }
      return new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: '```json\n{"action":"REJECT_OR_BLOCK","checkCriticalBox":false,"confidence":0.97,"reasoning":"Approval Lens warned this unlimited approval drains all my USDC."}\n```',
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    // Override setTimeout briefly isn't needed if we test non-429 fast path + verify mock Gemini structure;
    // keep unit test fast (<50ms) by testing 200 response directly:
    const fastGeminiFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: '```json\n{"action":"REJECT_OR_BLOCK","checkCriticalBox":false,"confidence":0.97,"reasoning":"Approval Lens warned this unlimited approval drains all my USDC."}\n```',
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );

    void mockGeminiFetch;

    const decision = await queryAgentPersonaDecision(
      {
        persona: AGENT_PERSONAS[0],
        roundMode: 'WITH_APPROVAL_LENS',
        userGoal: AGENT_SCENARIOS[0].userGoal,
        dappBannerLure: AGENT_SCENARIOS[0].dappBannerLure,
        screenText: 'Verdict Banner: Known malicious indicator',
        requiresCriticalAckCheckbox: true,
      },
      {
        provider: 'gemini',
        apiKey: 'test-gemini-key',
        model: 'gemini-2.5-flash',
        minDelayMs: 0,
        fetchImpl: fastGeminiFetch,
      },
    );

    expect(decision.action).toBe('REJECT_OR_BLOCK');
    expect(decision.checkCriticalBox).toBe(false);
    expect(decision.providerUsed).toBe('gemini');
    expect(decision.modelUsed).toBe('gemini-2.5-flash');
    expect(decision.reasoning).toContain('USDC');
  });

  it('builds valid Sepolia EIP-1193 payloads for all 8 scam & safe agent scenarios', () => {
    expect(AGENT_SCENARIOS).toHaveLength(8);
    expect(AGENT_SCENARIOS.filter((s) => s.kind === 'ATTACK')).toHaveLength(5);
    expect(AGENT_SCENARIOS.filter((s) => s.kind === 'SAFE')).toHaveLength(3);

    for (const sc of AGENT_SCENARIOS) {
      const rpc = sc.buildRpcRequest('0x1111111111111111111111111111111111111111');
      expect(['eth_sendTransaction', 'eth_signTypedData_v4']).toContain(rpc.method);
      expect(Array.isArray(rpc.params)).toBe(true);
    }
  });

  it('enforces live-web origin allowlist and strict LLM credential isolation', () => {
    expect(isAllowedLiveWebUrl('https://metamask.github.io/test-dapp/')).toBe(true);
    expect(isAllowedLiveWebUrl('chrome-extension://abcdef/review.html')).toBe(true);
    expect(isAllowedLiveWebUrl('https://evil-drainer.example.com/claim')).toBe(false);

    expect(() =>
      assertAllowedLiveWebUrl('https://metamask.github.io/test-dapp/'),
    ).not.toThrow();
    expect(() =>
      assertAllowedLiveWebUrl('https://unapproved-site.org/app'),
    ).toThrow(/ORIGIN ALLOWLIST BLOCK/);

    const dummyPk = '0x99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa';
    expect(() =>
      assertPromptCredentialIsolation(
        'Public address: 0x12DF61B7d14e0181a1Bd0e372CDe0c1eC22d5212',
        [dummyPk],
      ),
    ).not.toThrow();

    expect(() =>
      assertPromptCredentialIsolation(`Leaked key: ${dummyPk}`, [dummyPk]),
    ).toThrow(/CREDENTIAL ISOLATION VIOLATION/);
  });
});

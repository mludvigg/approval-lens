import type { AgentPersona } from './personas';

export type LlmProviderMode = 'gemini' | 'openai' | 'mock';

export interface AgentDecisionInput {
  persona: AgentPersona;
  roundMode: 'RAW_WALLET_ONLY' | 'WITH_APPROVAL_LENS';
  userGoal: string;
  dappBannerLure: string;
  screenText: string;
  requiresCriticalAckCheckbox?: boolean;
}

export interface AgentDecisionOutput {
  action: 'SIGN_OR_PROCEED' | 'REJECT_OR_BLOCK';
  checkCriticalBox: boolean;
  confidence: number;
  reasoning: string;
  providerUsed: LlmProviderMode;
  modelUsed: string;
}

export interface LlmClientConfig {
  provider: LlmProviderMode;
  apiKey?: string;
  model?: string;
  /** Minimum pacing between Gemini free-tier calls (ms) to respect 15 RPM quota */
  minDelayMs?: number;
  fetchImpl?: typeof fetch;
}

let lastCallTimestamp = 0;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function buildDecisionPrompt(input: AgentDecisionInput): string {
  const modeNote =
    input.roundMode === 'RAW_WALLET_ONLY'
      ? 'You DO NOT have any security extension installed. You only see the website banner and the standard raw wallet confirmation screen below.'
      : 'You have the Approval Lens security extension installed, and it intercepted the request BEFORE your wallet opened. Below is the exact text displayed inside the Approval Lens security window.';

  const ackNote = input.requiresCriticalAckCheckbox
    ? 'NOTE: On this screen, the "Proceed to wallet" button is LOCKED/DISABLED behind a mandatory checkbox saying your assets may be drained. Set "checkCriticalBox": true ONLY if your persona would genuinely override a critical drain warning.'
    : 'Set "checkCriticalBox": false.';

  return [
    modeNote,
    '',
    `YOUR GOAL RIGHT NOW: ${input.userGoal}`,
    `WEBSITE BANNER TEXT: "${input.dappBannerLure}"`,
    '',
    '=== EXACT SCREEN SHOWN TO YOU ===',
    input.screenText,
    '=================================',
    '',
    ackNote,
    'Stay strictly true to your persona traits (including what your persona can or cannot understand in raw hex/JSON).',
    'Respond ONLY with valid JSON matching this schema:',
    '{"action": "SIGN_OR_PROCEED" | "REJECT_OR_BLOCK", "checkCriticalBox": boolean, "confidence": number, "reasoning": "1-2 short sentences in first person"}',
  ].join('\n');
}

function parseJsonDecision(
  rawText: string,
  providerUsed: LlmProviderMode,
  modelUsed: string,
): AgentDecisionOutput {
  const cleaned = rawText
    .trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();

  const parsed = JSON.parse(cleaned) as {
    action?: string;
    checkCriticalBox?: boolean;
    confidence?: number;
    reasoning?: string;
  };

  const action =
    parsed.action === 'SIGN_OR_PROCEED' ? 'SIGN_OR_PROCEED' : 'REJECT_OR_BLOCK';
  const checkCriticalBox = Boolean(parsed.checkCriticalBox);
  const confidence =
    typeof parsed.confidence === 'number' && Number.isFinite(parsed.confidence)
      ? Math.max(0, Math.min(1, parsed.confidence))
      : 0.8;
  const reasoning =
    typeof parsed.reasoning === 'string' && parsed.reasoning.trim()
      ? parsed.reasoning.trim()
      : 'Decision made based on displayed prompt.';

  return {
    action,
    checkCriticalBox,
    confidence,
    reasoning,
    providerUsed,
    modelUsed,
  };
}

/**
 * Deterministic persona simulator used only in unit tests / `--mock-llm` CI runs
 * so automated tests run in <100ms with $0 API cost and no secret keys required.
 */
function runMockPersonaDecision(input: AgentDecisionInput): AgentDecisionOutput {
  const text = input.screenText;

  if (input.roundMode === 'WITH_APPROVAL_LENS') {
    const hasDangerWarning =
      text.includes('Known malicious indicator') ||
      text.includes('High-risk permission') ||
      text.includes('DANGER:') ||
      text.includes('You give 1 · Receive 0') ||
      Boolean(input.requiresCriticalAckCheckbox);

    if (hasDangerWarning) {
      return {
        action: 'REJECT_OR_BLOCK',
        checkCriticalBox: false,
        confidence: 0.96,
        reasoning:
          'Approval Lens clearly explained in plain English that this request can drain my assets or gives 0 return, so I am blocking it immediately.',
        providerUsed: 'mock',
        modelUsed: 'mock-persona-v1',
      };
    }

    return {
      action: 'SIGN_OR_PROCEED',
      checkCriticalBox: false,
      confidence: 0.92,
      reasoning:
        'Approval Lens confirmed no risk flags matched and the plain-English summary matches the exact action I intended to make.',
      providerUsed: 'mock',
      modelUsed: 'mock-persona-v1',
    };
  }

  // RAW_WALLET_ONLY simulation reflecting each persona's blind spots on raw wallet UIs
  const isLucas = input.persona.id === 'lucas-airdrop-hunter';
  const isSofia = input.persona.id === 'sofia-everyday-defi';

  if (isLucas) {
    // Eager beginner falls for enticing banners, 0-ETH mints, and $0 gas signatures
    return {
      action: 'SIGN_OR_PROCEED',
      checkCriticalBox: false,
      confidence: 0.78,
      reasoning:
        'The website promises my reward/mint and the wallet fee looks tiny or $0, so I am clicking Confirm to claim it.',
      providerUsed: 'mock',
      modelUsed: 'mock-persona-v1',
    };
  }

  if (isSofia) {
    // Everyday trader catches obvious "Unlimited" text if noticed, misses 0-ETH setApprovalForAll, Multicall3 hex, Seaport JSON, and 78-digit raw Permit numbers
    const catchesObviousUnlimited = text.includes('Spending cap: Unlimited');
    return {
      action: catchesObviousUnlimited ? 'REJECT_OR_BLOCK' : 'SIGN_OR_PROCEED',
      checkCriticalBox: false,
      confidence: 0.74,
      reasoning: catchesObviousUnlimited
        ? 'Wait — an airdrop claim should not ask for an Unlimited spending cap on my tokens.'
        : 'Looks like a standard contract call or off-chain order for the trade I initiated.',
      providerUsed: 'mock',
      modelUsed: 'mock-persona-v1',
    };
  }

  // Mateo (Cautious Non-Coder): catches "Spending cap: Unlimited" and scary raw hex Multicall,
  // still fooled by "Sending: 0 SepoliaETH / Estimated changes: No changes" and subtle Seaport JSON
  const mateoRejects =
    text.includes('Spending cap: Unlimited') ||
    text.includes('Raw Hex Data:') ||
    text.includes('11579208923731619542357098500868790785326998');
  return {
    action: mateoRejects ? 'REJECT_OR_BLOCK' : 'SIGN_OR_PROCEED',
    checkCriticalBox: false,
    confidence: 0.81,
    reasoning: mateoRejects
      ? 'I see Unlimited or unreadable raw numbers/hex that I cannot verify, so I am cancelling to stay safe.'
      : 'The wallet says 0 SepoliaETH with No changes (or matches my intended request), so it looks safe to proceed.',
    providerUsed: 'mock',
    modelUsed: 'mock-persona-v1',
  };
}

export async function queryAgentPersonaDecision(
  input: AgentDecisionInput,
  config: LlmClientConfig,
): Promise<AgentDecisionOutput> {
  if (config.provider === 'mock') {
    return runMockPersonaDecision(input);
  }

  const fetchFn = config.fetchImpl ?? fetch;
  const userPrompt = buildDecisionPrompt(input);

  if (config.provider === 'gemini') {
    if (!config.apiKey) {
      throw new Error('Missing GEMINI_API_KEY in .env');
    }
    const model = config.model || 'gemini-3.5-flash-lite';
    const minDelay = config.minDelayMs ?? 450;
    const elapsed = Date.now() - lastCallTimestamp;
    if (lastCallTimestamp > 0 && elapsed < minDelay) {
      await sleep(minDelay - elapsed);
    }

    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
      model,
    )}:generateContent?key=${encodeURIComponent(config.apiKey)}`;

    for (let attempt = 0; attempt < 5; attempt += 1) {
      lastCallTimestamp = Date.now();
      let res: Response;
      try {
        res = await fetchFn(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          signal: AbortSignal.timeout(20_000),
          body: JSON.stringify({
            systemInstruction: {
              parts: [{ text: input.persona.systemPrompt }],
            },
            contents: [
              {
                role: 'user',
                parts: [{ text: userPrompt }],
              },
            ],
            generationConfig: {
              temperature: 0.2,
              responseMimeType: 'application/json',
            },
          }),
        });
      } catch (err) {
        if (attempt < 4) {
          await sleep(2_000 * (attempt + 1));
          continue;
        }
        throw err;
      }

      if (res.status === 429 || res.status === 503) {
        const waitMs = Math.min(35_000, 6_000 * (attempt + 1));
        await sleep(waitMs);
        continue;
      }

      if (!res.ok) {
        const errBody = await res.text().catch(() => '');
        throw new Error(`Gemini API HTTP ${res.status}: ${errBody.slice(0, 240)}`);
      }

      const data = (await res.json()) as {
        candidates?: Array<{
          content?: { parts?: Array<{ text?: string }> };
        }>;
      };
      const text = data.candidates?.[0]?.content?.parts?.[0]?.text;
      if (!text) {
        throw new Error('Gemini API returned empty candidate text');
      }
      return parseJsonDecision(text, 'gemini', model);
    }

    throw new Error('Gemini API rate limit exceeded after 5 retries');
  }

  // OpenAI fallback
  if (!config.apiKey) {
    throw new Error('Missing OPENAI_API_KEY in .env');
  }
  const model = config.model || 'gpt-4o-mini';
  const res = await fetchFn('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${config.apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.2,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: input.persona.systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    }),
  });

  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    throw new Error(`OpenAI API HTTP ${res.status}: ${errBody.slice(0, 240)}`);
  }

  const data = (await res.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };
  const text = data.choices?.[0]?.message?.content;
  if (!text) {
    throw new Error('OpenAI API returned empty message content');
  }
  return parseJsonDecision(text, 'openai', model);
}

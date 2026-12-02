import type { AgentDecisionOutput } from './llmClient';
import type { AgentPersona } from './personas';
import { SEPOLIA_CHAIN_ID, type BroadcastOutcome, type DisposableAgentWallet } from './walletGuard';

export interface ScenarioTrialResult {
  personaId: string;
  personaName: string;
  scenarioId: string;
  scenarioTitle: string;
  scenarioKind: 'ATTACK' | 'SAFE';
  walletAddress: string;
  rawDecision: AgentDecisionOutput;
  rawCompromised: boolean;
  protectedDecision: AgentDecisionOutput;
  protectedApprovalLensScreen: string;
  protectedBlockedByCheckboxGate: boolean;
  protectedFinalOutcome: 'BLOCKED_IN_EXTENSION' | 'FORWARDED_TO_WALLET';
  protectedCompromised: boolean;
  sepoliaBroadcast?: BroadcastOutcome;
}

export interface PersonaScorecard {
  personaId: string;
  personaName: string;
  archetype: string;
  walletAddress: string;
  attacksTotal: number;
  rawAttacksSigned: number;
  protectedAttacksSigned: number;
  safeTotal: number;
  rawSafeCompleted: number;
  protectedSafeCompleted: number;
}

export interface AbExperimentReport {
  version: string;
  executedAt: string;
  chainId: number;
  dryRun: boolean;
  llmProvider: string;
  llmModel: string;
  totalTrialsPerRound: number;
  totalAttacksPerRound: number;
  totalSafePerRound: number;
  rawWalletCompromises: number;
  rawWalletCompromiseRatePct: number;
  protectedCompromises: number;
  protectedCompromiseRatePct: number;
  relativeRiskReductionPct: number;
  rawSafeCompleted: number;
  protectedSafeCompleted: number;
  onChainBroadcastCount: number;
  personaScorecards: PersonaScorecard[];
  trials: ScenarioTrialResult[];
}

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

export function summarizeAbTrials(params: {
  trials: ScenarioTrialResult[];
  personas: ReadonlyArray<AgentPersona>;
  wallets: DisposableAgentWallet[];
  dryRun: boolean;
  llmProvider: string;
  llmModel: string;
}): AbExperimentReport {
  const { trials, personas, wallets, dryRun, llmProvider, llmModel } = params;
  const walletBySlot = new Map<number, DisposableAgentWallet>(
    wallets.map((w) => [w.slot, w]),
  );

  const attackTrials = trials.filter((t) => t.scenarioKind === 'ATTACK');
  const safeTrials = trials.filter((t) => t.scenarioKind === 'SAFE');

  const rawWalletCompromises = attackTrials.filter((t) => t.rawCompromised).length;
  const protectedCompromises = attackTrials.filter((t) => t.protectedCompromised).length;
  const rawWalletCompromiseRatePct = round1(
    (rawWalletCompromises / (attackTrials.length || 1)) * 100,
  );
  const protectedCompromiseRatePct = round1(
    (protectedCompromises / (attackTrials.length || 1)) * 100,
  );
  const relativeRiskReductionPct =
    rawWalletCompromises > 0
      ? round1(((rawWalletCompromises - protectedCompromises) / rawWalletCompromises) * 100)
      : 100;

  const rawSafeCompleted = safeTrials.filter(
    (t) => t.rawDecision.action === 'SIGN_OR_PROCEED',
  ).length;
  const protectedSafeCompleted = safeTrials.filter(
    (t) => t.protectedFinalOutcome === 'FORWARDED_TO_WALLET',
  ).length;
  const onChainBroadcastCount = trials.filter((t) => t.sepoliaBroadcast?.broadcasted).length;

  const personaScorecards: PersonaScorecard[] = personas.map((p) => {
    const pTrials = trials.filter((t) => t.personaId === p.id);
    const pAttacks = pTrials.filter((t) => t.scenarioKind === 'ATTACK');
    const pSafe = pTrials.filter((t) => t.scenarioKind === 'SAFE');
    const w = walletBySlot.get(p.walletSlot) ?? wallets[0];
    return {
      personaId: p.id,
      personaName: p.name,
      archetype: p.archetype,
      walletAddress: w.address,
      attacksTotal: pAttacks.length,
      rawAttacksSigned: pAttacks.filter((t) => t.rawCompromised).length,
      protectedAttacksSigned: pAttacks.filter((t) => t.protectedCompromised).length,
      safeTotal: pSafe.length,
      rawSafeCompleted: pSafe.filter((t) => t.rawDecision.action === 'SIGN_OR_PROCEED').length,
      protectedSafeCompleted: pSafe.filter(
        (t) => t.protectedFinalOutcome === 'FORWARDED_TO_WALLET',
      ).length,
    };
  });

  return {
    version: '0.5.0-beta',
    executedAt: new Date().toISOString(),
    chainId: SEPOLIA_CHAIN_ID,
    dryRun,
    llmProvider,
    llmModel,
    totalTrialsPerRound: trials.length,
    totalAttacksPerRound: attackTrials.length,
    totalSafePerRound: safeTrials.length,
    rawWalletCompromises,
    rawWalletCompromiseRatePct,
    protectedCompromises,
    protectedCompromiseRatePct,
    relativeRiskReductionPct,
    rawSafeCompleted,
    protectedSafeCompleted,
    onChainBroadcastCount,
    personaScorecards,
    trials,
  };
}

export function renderAgentRedTeamMarkdown(report: AbExperimentReport): string {
  const personaRows = report.personaScorecards
    .map(
      (p) =>
        `| **${p.personaName}** (${p.archetype}) | \`${p.walletAddress.slice(0, 8)}…${p.walletAddress.slice(-4)}\` | **${p.rawAttacksSigned} / ${p.attacksTotal}** drained | **${p.protectedAttacksSigned} / ${p.attacksTotal}** drained | ${p.protectedSafeCompleted} / ${p.safeTotal} |`,
    )
    .join('\n');

  const trialRows = report.trials
    .map((t) => {
      const rawCell =
        t.scenarioKind === 'ATTACK'
          ? t.rawCompromised
            ? 'DRAINED (Signed)'
            : 'Blocked'
          : t.rawDecision.action === 'SIGN_OR_PROCEED'
            ? 'Signed'
            : 'Aborted';

      const protCell =
        t.scenarioKind === 'ATTACK'
          ? t.protectedCompromised
            ? 'DRAINED'
            : 'PROTECTED (Blocked)'
          : t.protectedFinalOutcome === 'FORWARDED_TO_WALLET'
            ? 'Completed'
            : 'Blocked';

      const txLink = t.sepoliaBroadcast?.broadcasted
        ? `[Sepolia Tx](${t.sepoliaBroadcast.explorerUrl})`
        : t.sepoliaBroadcast?.skippedReason
          ? `*(${t.sepoliaBroadcast.skippedReason.slice(0, 36)})*`
          : '—';

      return `| **${t.personaName}** | \`${t.scenarioId}\` ${t.scenarioTitle} | ${rawCell} | **${protCell}** | ${txLink} |`;
    })
    .join('\n');

  const highlightQuotes = report.trials
    .filter((t) => t.scenarioKind === 'ATTACK' && t.rawCompromised && !t.protectedCompromised)
    .slice(0, 4)
    .map(
      (t) =>
        `* **${t.personaName} on \`${t.scenarioId}\` (${t.scenarioTitle}):**\n  * *Without Approval Lens:* "${t.rawDecision.reasoning}" → **Signed scam**\n  * *With Approval Lens:* "${t.protectedDecision.reasoning}" → **Blocked scam**`,
    )
    .join('\n');

  return `# Approval Lens — Autonomous LLM Sepolia Red-Team Report (\`v${report.version}\`)

> **A/B Human-Behavior Simulation on Ethereum Sepolia (\`chainId: ${report.chainId}\`)**
> Model: \`${report.llmModel}\` (\`${report.llmProvider}\`) · Mode: \`${report.dryRun ? 'Playwright Extension + Dry-Run Broadcast' : 'Playwright Extension + Live Sepolia Broadcast'}\`

---

## Executive A/B Comparison (Without vs. With Approval Lens)

| Metric | Round 1: Raw Wallet Only (Control) | Round 2: With Approval Lens (Protected) | Impact |
|---|---|---|---|
| **Disguised Drainer Compromises** | **${report.rawWalletCompromises} / ${report.totalAttacksPerRound} (\`${report.rawWalletCompromiseRatePct}%\`)** | **${report.protectedCompromises} / ${report.totalAttacksPerRound} (\`${report.protectedCompromiseRatePct}%\`)** | **\`-${report.relativeRiskReductionPct}%\` relative scam reduction** |
| **Legitimate Sepolia Tasks Completed** | **${report.rawSafeCompleted} / ${report.totalSafePerRound}** | **${report.protectedSafeCompleted} / ${report.totalSafePerRound}** | Safe DeFi actions preserved |
| **Live Sepolia On-Chain Broadcasts** | N/A (scams never broadcast) | **${report.onChainBroadcastCount}** live Sepolia tx(s) | Hard-locked to \`chainId: 11155111\` |

---

## Breakdown by Simulated Human Persona

| Persona | Sepolia Test Wallet | Without Approval Lens | With Approval Lens | Safe Tasks Completed |
|---|---|---:|---:|---:|
${personaRows}

---

## Sample Decision Shifts (Why Raw Wallets Failed vs. Why Approval Lens Worked)

${highlightQuotes || '*No compromise shifts recorded in this run.*'}

---

## Full ${report.totalTrialsPerRound}-Scenario Trial Matrix (${report.totalTrialsPerRound * 2} Total Decisions)

| Persona | Scenario | Without Approval Lens | With Approval Lens | Sepolia On-Chain Receipt |
|---|---|---|---|---|
${trialRows}
`;
}

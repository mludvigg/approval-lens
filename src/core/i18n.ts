import { formatDeadline, formatPermit2Expiration, formatTokenAmount } from './format';
import { shortAddr } from './decoders/calldata';
import { formatNetworkDisplayName, getNativeCurrencySymbol } from './networks';
import { lookupKnownContract } from './reputation';
import type {
  DecodedAction,
  InspectionResult,
  Locale,
  NetworkLogEntry,
  RiskFinding,
  Severity,
  Verdict,
} from './types';

export interface LocaleOption {
  code: Locale;
  shortLabel: string;
  label: string;
}

export const SUPPORTED_LOCALES: ReadonlyArray<LocaleOption> = [
  { code: 'en', shortLabel: 'EN', label: 'English' },
  { code: 'pt-BR', shortLabel: 'PT', label: 'Português (BR)' },
  { code: 'es', shortLabel: 'ES', label: 'Español' },
];

export function isSupportedLocale(value: unknown): value is Locale {
  return value === 'en' || value === 'pt-BR' || value === 'es';
}

export function detectDefaultLocale(browserLanguage?: string): Locale {
  if (!browserLanguage || typeof browserLanguage !== 'string') return 'en';
  const normalized = browserLanguage.trim().toLowerCase();
  if (normalized.startsWith('pt')) return 'pt-BR';
  if (normalized.startsWith('es')) return 'es';
  return 'en';
}

export interface UiMessages {
  // Common / Header
  active: string;
  paused: string;
  localZeroRpcPill: string;
  rpcEnrichedPill: string;
  sourcifyLookupPill: string;
  rpcAndAbiPill: string;
  optInNetPill: string;
  localPill: string;
  themeSwitchTitle: (nextMode: 'light' | 'dark') => string;
  copyTitle: (text: string) => string;

  // Popup
  heroIntercepting: string;
  heroPaused: string;
  heroLocalSubtitle: string;
  heroOptInSubtitle: (features: string) => string;
  featureRpc: string;
  featureSourcify: string;
  controlsTitle: string;
  toggleInterceptTitle: string;
  toggleInterceptDesc: string;
  toggleRpcTitle: string;
  toggleRpcDesc: string;
  customRpcHint: string;
  saveBtn: string;
  toggleSourcifyTitle: string;
  toggleSourcifyDesc: string;
  settingsUpdated: string;
  historyTitle: (count: number) => string;
  clearBtn: string;
  historyEmpty: string;
  exportJson: string;
  exportHtml: string;

  // Review States
  loadingInspection: string;
  expiredTitle: string;
  expiredDesc: string;
  interruptedTitle: string;
  interruptedDesc: string;
  closeWindowBtn: string;
  requestReviewLabel: string;
  quickPrefsTitle: string;

  // Mainnet Onboarding, Protection & Release Scope
  sepoliaProtectionEnabledTitle: string;
  mainnetProtectionEnabledTitle: string;
  mainnetFooterNote: string;
  betaOnboardingEyebrow: string;
  betaOnboardingTitle: string;
  betaOnboardingBody: string;
  betaOnboardingScopeNote: string;
  betaOnboardingCheckbox: string;
  betaOnboardingContinue: string;
  mainnetOnboardingEyebrow: string;
  mainnetOnboardingTitle: string;
  mainnetOnboardingBody: string;
  mainnetOnboardingScopeNote: string;
  mainnetOnboardingCheckbox: string;
  sepoliaPolicyAlert: string;

  // Gas & Deployment Details
  gasFeeLabel: string;
  gasLimitLabel: string;
  gasWalletEstimated: string;
  gasLimitOnlyValue: (gasLimit: string) => string;
  gasMaxCapValue: (formattedFee: string) => string;
  declaredMinOutputLabel: string;
  declaredMinOutputValue: (formattedMin: string) => string;
  bytecodeSizeLabel: string;

  // Control Center & Settings Sub-view
  settingsNav: string;
  backNav: string;
  protectionEnabledTitle: string;
  protectionPausedTitle: string;
  protectionEnabledSub: string;
  protectionPausedSub: string;
  reenableBtn: string;
  privacyModeLabel: string;
  privacyLocalOnlyTitle: string;
  privacyExternalTitle: string;
  privacyConfigSummary: (rpcOn: boolean, abiOn: boolean) => string;
  privacyExecutedSummary: (executedCount: number, rpcOn: boolean, abiOn: boolean) => string;
  appearanceLabel: string;
  themeLight: string;
  themeDark: string;
  themeSystem: string;
  languageLabel: string;
  sessionActivityHeading: string;
  reviewedCountLabel: (count: number) => string;
  closedBetaNote: string;

  // Optical Precision Review Labels
  accountLabel: string;
  durationLabel: string;
  sigExpiryLabel: string;
  untilRevokedValue: string;
  unknownDurationValue: string;
  unknownSpenderPrefix: string;
  focalLabelLimit: string;
  focalLabelBatch: string;
  focalLabelTransfer: string;
  focalLabelEffect: string;
  focalLabelValueSent: string;
  focalLabelAmount: string;
  focalOutputUnverified: string;
  focalUnknownEffect: string;
  focalBlindHash: string;
  focalNftAllAccess: string;
  focalEip7702Delegation: string;
  whyThisMattersHeading: string;
  txDetailsHeading: string;
  txDetailsHintDefault: string;
  technicalEvidenceHeading: string;
  scopeSummaryLine: string;
  privacyCompactSummary: (
    queryCount: number,
    rpcConfigured: boolean,
    abiConfigured: boolean,
  ) => string;
  configuredPathsLabel: string;
  executedQueriesLabel: string;

  // Review Sections & Ledger
  spenderLabel: string;
  recipientLabel: string;
  contractLabel: string;
  addressLabel: string;
  reputationLabel: string;
  functionLabel: string;
  currentAllowanceLabel: string;
  sigSubmissionDeadlineLabel: string;
  allowanceDurationLabel: string;
  untilConsumedOrRevokedValue: string;
  oneTimeNonceTransferValue: string;
  bridgeRouteLabel: string;
  unverifiedDestinationValue: string;
  reputationRecognizedLocal: string;
  reputationUnverifiedLocal: string;
  reputationMaliciousFlag: string;
  maliciousDrainerFlag: string;
  tokenContractLabel: string;
  interactingWithLabel: string;
  deadlineLabel: string;
  ethAttachedLabel: string;
  minReceivedLabel: string;
  zeroOutputFlag: string;
  orderBalanceLabel: string;
  seaportZeroBadge: (offerCount: number) => string;
  seaportPaidBadge: (offerCount: number, receiveCount: number) => string;
  decodedParamsHeading: (count: number) => string;
  nestedOpsHeading: (count: number) => string;
  securityEvidenceHeading: (count: number) => string;
  showTechProof: string;
  hideTechProof: string;
  noRiskRulesMatched: string;
  scopeNoSim: string;
  scopeNeverSafe: string;
  scopeOptInRpc: string;
  scopeZeroCalls: string;

  // Forensic Ledger
  forensicHeading: string;
  sha256Frozen: string;
  kvVerifiedOrigin: string;
  kvTopLevelPage: string;
  kvRpcMethod: string;
  kvDecodedAbi: string;
  kvTokenAndTarget: string;
  kvTargetContract: string;
  kvTokenContract: string;
  kvSpenderAddress: string;
  kvRecipientAddress: string;
  kvRawUnits: string;
  kvRawDeadline: string;
  kvFrozenSha256: string;
  payloadPreview: string;
  networkAuditHeading: (count: number) => string;
  notAnalyzedHeading: string;

  // Three-Dimensional Assessment & Calibration
  assessmentCounterpartyLabel: string;
  assessmentExposureLabel: string;
  assessmentConfidenceLabel: string;
  keyLimitationLabel: string;
  counterpartyRecognized: string;
  counterpartyUnverified: string;
  counterpartyMalicious: string;
  exposureBroadPersistent: string;
  exposureBatchMixed: (expiryText?: string) => string;
  exposureBroadTimeBounded: (expiryText?: string) => string;
  exposureCappedTemp: string;
  exposureCappedPerm: string;
  exposureOneTimePermit: string;
  exposureUnconfirmedPartial: string;
  exposureNone: string;
  confidenceStatic: string;
  confidencePartial: string;
  confidenceUnverified: string;
  cancelBlockNeutral: string;

  // Decision Footer
  dangerAckCheckbox: string;
  blockRequestCalm: string;
  blockRequestRecommended: string;
  proceedToWallet: string;

  // Token / Deadline Helpers
  unlimitedWord: string;
  rawUnitsWord: string;
  neverExpires: string;
  immediateExpired: string;
  unknownAddress: string;

  // Severity & Verdict Badges
  severityLabels: Record<Severity, string>;
  verdictLabels: Record<Verdict, string>;
}

const MESSAGES: Record<Locale, UiMessages> = {
  en: {
    active: 'Active',
    paused: 'Paused',
    localZeroRpcPill: 'Local · 0 RPC',
    rpcEnrichedPill: 'RPC Enriched',
    sourcifyLookupPill: 'Sourcify Lookup',
    rpcAndAbiPill: 'RPC + ABI Lookup',
    optInNetPill: 'Opt-in Net',
    localPill: 'Local',
    themeSwitchTitle: (next) =>
      `Switch to ${next === 'light' ? 'Warm Oat Light' : 'Warm Oat Nocturne'} mode`,
    copyTitle: (text) => `Copy ${text}`,

    heroIntercepting: 'Intercepting Wallet Approvals',
    heroPaused: 'Interception Paused',
    heroLocalSubtitle: 'Local only · 0 external paths enabled',
    heroOptInSubtitle: (features) => `${features} enabled`,
    featureRpc: 'RPC enrichment',
    featureSourcify: 'Sourcify / 4byte',
    controlsTitle: 'Protection & Privacy Controls',
    toggleInterceptTitle: 'Intercept wallet requests',
    toggleInterceptDesc: 'Inspect approvals & signatures before MetaMask/Rabby opens',
    toggleRpcTitle: 'On-chain RPC enrichment',
    toggleRpcDesc:
      'Reads live allowance, token metadata, bytecode & proxy slots via HTTPS RPC.',
    customRpcHint: 'Optional custom HTTPS RPC URL (leave blank for publicnode defaults)',
    saveBtn: 'Save',
    toggleSourcifyTitle: 'Verified ABI lookup (Sourcify)',
    toggleSourcifyDesc:
      'Queries Sourcify v2 (+ 4byte fallback) only when a contract selector is unknown.',
    settingsUpdated: 'Settings updated.',
    historyTitle: (count) => `Session History (${count})`,
    clearBtn: 'Clear',
    historyEmpty: 'No requests reviewed in this session yet.',
    exportJson: 'Export JSON',
    exportHtml: 'Export HTML',

    loadingInspection: 'Inspecting wallet request…',
    expiredTitle: 'No active inspection found',
    expiredDesc: 'This inspection has already completed or expired (fail-closed protection).',
    interruptedTitle: 'Review interrupted',
    interruptedDesc:
      'The active wallet account, network, or connection changed while this review was open. The request was blocked automatically — start a new request.',
    closeWindowBtn: 'Close window',
    requestReviewLabel: 'Request review',
    quickPrefsTitle: 'Language & appearance',

    sepoliaProtectionEnabledTitle: 'Sepolia protection enabled',
    mainnetProtectionEnabledTitle: 'Mainnet & L2 protection enabled',
    mainnetFooterNote: 'v0.6.0-rc.1 · Ethereum & L2s',
    betaOnboardingEyebrow: 'CLOSED BETA · SEPOLIA TESTNET ONLY',
    betaOnboardingTitle: 'Use disposable Sepolia test wallets only',
    betaOnboardingBody:
      'This closed-beta release candidate inspects supported wallet requests on Ethereum Sepolia (chainId 11155111) only. Non-Sepolia networks and unbound raw signatures are blocked automatically.',
    betaOnboardingScopeNote:
      'Approval Lens performs permission and signature analysis only — no full EVM state simulation is performed, and absence of warnings never guarantees a contract is safe.',
    betaOnboardingCheckbox:
      'I confirm I am using a disposable Sepolia test wallet with no real funds.',
    betaOnboardingContinue: 'Continue',
    mainnetOnboardingEyebrow: 'MAINNET RELEASE CANDIDATE · v0.6.0-rc.1',
    mainnetOnboardingTitle: 'Pre-signature inspection — never blind trust',
    mainnetOnboardingBody:
      'Approval Lens intercepts and explains wallet transactions, token approvals, EIP-712 permits, and EIP-7702 delegations across Ethereum Mainnet, Base, Arbitrum, OP Mainnet, Polygon, and Sepolia before your wallet opens.',
    mainnetOnboardingScopeNote:
      'Static structure & local reputation analysis only: no full EVM execution simulation is performed, and Approval Lens never guarantees any site or contract is safe. Optional RPC & Sourcify lookups stay OFF until enabled in Settings.',
    mainnetOnboardingCheckbox:
      'I understand Approval Lens does not simulate full EVM execution and that I must verify amounts, domains, and addresses before signing.',
    sepoliaPolicyAlert:
      'Blocked by Sepolia Closed Beta policy: both the active wallet network and the signed request must be verifiably bound to Sepolia (chainId 11155111).',

    gasFeeLabel: 'Max gas fee cap',
    gasLimitLabel: 'Gas limit',
    gasWalletEstimated: 'Estimated by wallet',
    gasLimitOnlyValue: (gasLimit) => `${gasLimit} gas units (fee estimated by wallet)`,
    gasMaxCapValue: (formattedFee) => `Up to ${formattedFee}`,
    declaredMinOutputLabel: 'Declared min output',
    declaredMinOutputValue: (formattedMin) => `>= ${formattedMin} (not simulated)`,
    bytecodeSizeLabel: 'Initcode size',

    settingsNav: 'Settings',
    backNav: 'Back',
    protectionEnabledTitle: 'Protection enabled',
    protectionPausedTitle: 'Protection paused',
    protectionEnabledSub: 'Monitoring supported wallet requests',
    protectionPausedSub: 'Requests open directly in wallet without pre-review',
    reenableBtn: 'Re-enable',
    privacyModeLabel: 'PRIVACY MODE',
    privacyLocalOnlyTitle: 'Local only',
    privacyExternalTitle: 'External lookups enabled',
    privacyConfigSummary: (rpcOn, abiOn) =>
      !rpcOn && !abiOn
        ? 'RPC off · Sourcify / 4byte off · 0 external paths enabled'
        : `RPC ${rpcOn ? 'enabled' : 'off'} · Sourcify / 4byte ${abiOn ? 'available' : 'off'}`,
    privacyExecutedSummary: (executedCount, rpcOn, abiOn) =>
      executedCount === 0
        ? !rpcOn && !abiOn
          ? 'Local only · 0 external queries executed'
          : '0 external queries executed in this review'
        : `${executedCount} external ${executedCount === 1 ? 'query' : 'queries'} executed`,
    appearanceLabel: 'Appearance',
    themeLight: 'Light',
    themeDark: 'Dark',
    themeSystem: 'System',
    languageLabel: 'Language',
    sessionActivityHeading: 'Session activity',
    reviewedCountLabel: (count) => `${count} reviewed`,
    closedBetaNote: 'Closed Beta · Test wallets only',

    accountLabel: 'Account',
    durationLabel: 'Duration',
    sigExpiryLabel: 'Signature expiry',
    untilRevokedValue: 'Until revoked or changed',
    unknownDurationValue: 'Unknown (unverified payload)',
    unknownSpenderPrefix: 'Unknown',
    focalLabelLimit: 'REQUESTED SPENDING LIMIT',
    focalLabelBatch: 'REQUESTED PERMISSIONS',
    focalLabelTransfer: 'REQUESTED TRANSFER',
    focalLabelEffect: 'DETERMINED EFFECT',
    focalLabelValueSent: 'REQUESTED VALUE',
    focalLabelAmount: 'AMOUNT INVOLVED',
    focalOutputUnverified: 'Output unverified',
    focalUnknownEffect: 'Unknown contract effect',
    focalBlindHash: 'Unverifiable 32-byte hash',
    focalNftAllAccess: 'All collection NFTs',
    focalEip7702Delegation: 'Full wallet delegation',
    whyThisMattersHeading: 'Why this matters',
    txDetailsHeading: 'Transaction details',
    txDetailsHintDefault: 'function, gas & steps',
    technicalEvidenceHeading: 'Technical evidence',
    scopeSummaryLine: 'Permission analysis only. No EVM simulation performed. Never 100% safe.',
    privacyCompactSummary: (count, rpcOn, abiOn) =>
      !rpcOn && !abiOn && count === 0
        ? 'Local only · No EVM simulation'
        : `${count} external ${count === 1 ? 'query' : 'queries'} · No EVM simulation`,
    configuredPathsLabel: 'Configured lookup paths',
    executedQueriesLabel: 'Queries executed',

    spenderLabel: 'Spender',
    recipientLabel: 'Recipient',
    contractLabel: 'Contract',
    addressLabel: 'Address',
    reputationLabel: 'Reputation',
    functionLabel: 'Solidity function',
    currentAllowanceLabel: 'Current on-chain allowance',
    sigSubmissionDeadlineLabel: 'Signature submission deadline',
    allowanceDurationLabel: 'Resulting allowance duration',
    untilConsumedOrRevokedValue:
      'Does not expire at signature deadline (until exhausted, changed, or revoked)',
    oneTimeNonceTransferValue: 'One-time nonce-bound transfer (no ongoing allowance)',
    bridgeRouteLabel: 'Cross-chain route',
    unverifiedDestinationValue: 'Unverified destination',
    reputationRecognizedLocal: 'Recognized in local registry',
    reputationUnverifiedLocal: 'Not in local registry',
    reputationMaliciousFlag: 'Flagged malicious locally',
    maliciousDrainerFlag: 'Malicious match',
    tokenContractLabel: 'Token contract',
    interactingWithLabel: 'Target contract',
    deadlineLabel: 'Deadline / Expiry',
    ethAttachedLabel: 'ETH attached',
    minReceivedLabel: 'Min. received',
    zeroOutputFlag: '0 output',
    orderBalanceLabel: 'Order balance',
    seaportZeroBadge: (offer) => `You give ${offer} · Receive 0`,
    seaportPaidBadge: (offer, rec) => `Offer ${offer} · Receive ${rec}`,
    decodedParamsHeading: (count) => `Decoded parameters (${count})`,
    nestedOpsHeading: (count) => `Operation sequence (${count})`,
    securityEvidenceHeading: (count) => `Security findings (${count})`,
    showTechProof: 'Technical evidence',
    hideTechProof: 'Hide technical evidence',
    noRiskRulesMatched:
      'No local risk rules matched. Always verify the website domain and recipient before signing.',
    scopeNoSim: 'No EVM simulation',
    scopeNeverSafe: 'Never 100% safe',
    scopeOptInRpc: 'Opt-in RPC active',
    scopeZeroCalls: '0 external queries',

    forensicHeading: 'Forensic Evidence & Scope Ledger',
    sha256Frozen: 'SHA-256 Frozen',
    kvVerifiedOrigin: 'Verified origin',
    kvTopLevelPage: 'Top-level page',
    kvRpcMethod: 'RPC method',
    kvDecodedAbi: 'Decoded ABI',
    kvTokenAndTarget: 'Token & target',
    kvTargetContract: 'Target contract',
    kvTokenContract: 'Token contract',
    kvSpenderAddress: 'Spender address',
    kvRecipientAddress: 'Recipient address',
    kvRawUnits: 'Raw token units',
    kvRawDeadline: 'Raw deadline',
    kvFrozenSha256: 'Frozen SHA-256',
    payloadPreview: 'Payload preview',
    networkAuditHeading: (count) => `Network & privacy audit (${count})`,
    notAnalyzedHeading: 'What Was NOT Analyzed',

    assessmentCounterpartyLabel: 'Counterparty',
    assessmentExposureLabel: 'Permissions',
    assessmentConfidenceLabel: 'Verification',
    keyLimitationLabel: 'Key limit',
    counterpartyRecognized: 'Verified protocol',
    counterpartyUnverified: 'Unverified address',
    counterpartyMalicious: 'Flagged malicious indicator',
    exposureBroadPersistent: 'Unlimited · Until revoked',
    exposureBatchMixed: (expiry) =>
      expiry
        ? `Unlimited ERC-20 (until revoked) + Permit2 (expires ${expiry})`
        : 'Unlimited ERC-20 (until revoked) + time-bounded Permit2',
    exposureBroadTimeBounded: (expiry) =>
      expiry ? `Unlimited · Expires ${expiry}` : 'Unlimited · Time-bounded',
    exposureCappedTemp: 'Capped · Time-bounded',
    exposureCappedPerm: 'Capped · Until exhausted, changed or revoked',
    exposureOneTimePermit: 'One-time transfer · Nonce-bound',
    exposureUnconfirmedPartial: 'Incomplete verification (inner steps unverified)',
    exposureNone: 'No ongoing permission',
    confidenceStatic: 'Static ABI decoded (not simulated)',
    confidencePartial: 'Partial decode (not simulated)',
    confidenceUnverified: 'Unverified call (no ABI match)',
    cancelBlockNeutral: 'Cancel / Block',

    dangerAckCheckbox:
      'I understand this request triggered a critical warning and may drain my assets if signed.',
    blockRequestCalm: 'Block request',
    blockRequestRecommended: 'Block request (Recommended)',
    proceedToWallet: 'Proceed to wallet',

    unlimitedWord: 'Unlimited',
    rawUnitsWord: 'raw units',
    neverExpires: 'Never expires',
    immediateExpired: 'Immediate / Expired',
    unknownAddress: 'an unknown address',

    severityLabels: {
      CRITICAL: 'Critical',
      HIGH: 'High risk',
      MEDIUM: 'Review',
      LOW: 'Low risk',
      INFO: 'Info',
    },
    verdictLabels: {
      KNOWN_MALICIOUS: 'KNOWN MALICIOUS',
      HIGH_RISK: 'HIGH RISK',
      REVIEW_NEEDED: 'REVIEW NEEDED',
      PERMISSION_NOTICE: 'PERMISSION NOTICE',
      UNDERSTOOD: 'UNDERSTOOD',
      UNANALYZED: 'UNANALYZED',
    },
  },

  'pt-BR': {
    active: 'Ativo',
    paused: 'Pausado',
    localZeroRpcPill: 'Local · 0 RPC',
    rpcEnrichedPill: 'RPC Ativo',
    sourcifyLookupPill: 'Sourcify ABI',
    rpcAndAbiPill: 'RPC + Sourcify',
    optInNetPill: 'Rede Opcional',
    localPill: 'Local',
    themeSwitchTitle: (next) =>
      `Alternar para modo ${next === 'light' ? 'Warm Oat Claro' : 'Warm Oat Noturno'}`,
    copyTitle: (text) => `Copiar ${text}`,

    heroIntercepting: 'Interceptando Aprovações da Carteira',
    heroPaused: 'Interceptação Pausada',
    heroLocalSubtitle: 'Somente local · 0 caminhos externos habilitados',
    heroOptInSubtitle: (features) => `${features} ativado`,
    featureRpc: 'Consulta RPC',
    featureSourcify: 'Sourcify / 4byte',
    controlsTitle: 'Controles de Proteção e Privacidade',
    toggleInterceptTitle: 'Interceptar solicitações da carteira',
    toggleInterceptDesc: 'Inspeciona aprovações e assinaturas antes de abrir MetaMask/Rabby',
    toggleRpcTitle: 'Enriquecimento RPC on-chain',
    toggleRpcDesc:
      'Lê permissão atual, metadados do token, bytecode e proxy via RPC HTTPS.',
    customRpcHint: 'URL RPC HTTPS personalizada opcional (vazio usa publicnode)',
    saveBtn: 'Salvar',
    toggleSourcifyTitle: 'Consulta de ABI verificada (Sourcify)',
    toggleSourcifyDesc:
      'Consulta Sourcify v2 (+ 4byte) apenas quando o seletor da função é desconhecido.',
    settingsUpdated: 'Configurações salvas.',
    historyTitle: (count) => `Histórico da Sessão (${count})`,
    clearBtn: 'Limpar',
    historyEmpty: 'Nenhuma solicitação revisada nesta sessão ainda.',
    exportJson: 'Exportar JSON',
    exportHtml: 'Exportar HTML',

    loadingInspection: 'Inspecionando solicitação…',
    expiredTitle: 'Nenhuma inspeção ativa encontrada',
    expiredDesc: 'Esta inspeção já foi concluída ou expirou (proteção fail-closed).',
    interruptedTitle: 'Revisão interrompida',
    interruptedDesc:
      'A conta ativa, a rede ou a conexão da carteira mudou durante esta revisão. A solicitação foi bloqueada automaticamente — inicie uma nova solicitação.',
    closeWindowBtn: 'Fechar janela',
    requestReviewLabel: 'Revisão',
    quickPrefsTitle: 'Idioma e aparência',

    sepoliaProtectionEnabledTitle: 'Proteção Sepolia ativa',
    mainnetProtectionEnabledTitle: 'Proteção Mainnet e L2s ativa',
    mainnetFooterNote: 'v0.6.0-rc.1 · Ethereum e L2s',
    betaOnboardingEyebrow: 'CLOSED BETA · APENAS REDE DE TESTES SEPOLIA',
    betaOnboardingTitle: 'Use apenas carteiras de teste descartáveis na Sepolia',
    betaOnboardingBody:
      'Este release candidate do Closed Beta analisa apenas solicitações compatíveis vinculadas à rede Ethereum Sepolia (chainId 11155111). Outras redes e assinaturas sem vínculo de rede são bloqueadas automaticamente.',
    betaOnboardingScopeNote:
      'O Approval Lens analisa permissões e assinaturas sem simulação completa da EVM; a ausência de alertas nunca garante que um contrato seja seguro.',
    betaOnboardingCheckbox:
      'Confirmo que estou usando uma carteira de teste descartável na Sepolia sem fundos reais.',
    betaOnboardingContinue: 'Continuar',
    mainnetOnboardingEyebrow: 'MAINNET RELEASE CANDIDATE · v0.6.0-rc.1',
    mainnetOnboardingTitle: 'Clareza antes de assinar — nunca confiança cega',
    mainnetOnboardingBody:
      'O Approval Lens intercepta e explica transações, aprovações de tokens, assinaturas EIP-712 e delegações EIP-7702 na Ethereum Mainnet, Base, Arbitrum, OP Mainnet, Polygon e Sepolia antes da carteira abrir.',
    mainnetOnboardingScopeNote:
      'Apenas análise estática e reputação local: não há simulação completa de execução EVM e o Approval Lens nunca garante que um site ou contrato é seguro. Consultas RPC e Sourcify só ocorrem se ativadas nos Ajustes.',
    mainnetOnboardingCheckbox:
      'Entendo que o Approval Lens não simula execução EVM completa e devo conferir valores, domínios e endereços antes de assinar.',
    sepoliaPolicyAlert:
      'Bloqueado pela política do Closed Beta Sepolia: tanto a rede ativa da carteira quanto a solicitação devem estar comprovadamente vinculadas à Sepolia (chainId 11155111).',

    gasFeeLabel: 'Teto máx. de taxa de gás',
    gasLimitLabel: 'Limite de gás',
    gasWalletEstimated: 'Estimada pela carteira',
    gasLimitOnlyValue: (gasLimit) => `${gasLimit} unidades de gás (taxa calculada pela carteira)`,
    gasMaxCapValue: (formattedFee) => `Até ${formattedFee}`,
    declaredMinOutputLabel: 'Mínimo declarado',
    declaredMinOutputValue: (formattedMin) => `>= ${formattedMin} (não simulado)`,
    bytecodeSizeLabel: 'Tamanho do bytecode',

    settingsNav: 'Ajustes',
    backNav: 'Voltar',
    protectionEnabledTitle: 'Proteção ativa',
    protectionPausedTitle: 'Proteção pausada',
    protectionEnabledSub: 'Monitorando solicitações compatíveis da carteira',
    protectionPausedSub: 'Solicitações abrem direto na carteira sem revisão prévia',
    reenableBtn: 'Reativar',
    privacyModeLabel: 'MODO DE PRIVACIDADE',
    privacyLocalOnlyTitle: 'Somente local',
    privacyExternalTitle: 'Consultas externas habilitadas',
    privacyConfigSummary: (rpcOn, abiOn) =>
      !rpcOn && !abiOn
        ? 'RPC desligado · Sourcify / 4byte desligado · 0 caminhos externos'
        : `RPC ${rpcOn ? 'ativo' : 'desligado'} · Sourcify / 4byte ${abiOn ? 'disponível' : 'desligado'}`,
    privacyExecutedSummary: (executedCount, rpcOn, abiOn) =>
      executedCount === 0
        ? !rpcOn && !abiOn
          ? 'Somente local · 0 consultas externas realizadas'
          : '0 consultas externas realizadas nesta revisão'
        : `${executedCount} ${executedCount === 1 ? 'consulta externa realizada' : 'consultas externas realizadas'}`,
    appearanceLabel: 'Aparência',
    themeLight: 'Claro',
    themeDark: 'Escuro',
    themeSystem: 'Sistema',
    languageLabel: 'Idioma',
    sessionActivityHeading: 'Atividade da sessão',
    reviewedCountLabel: (count) => `${count} revisadas`,
    closedBetaNote: 'Closed Beta · Apenas carteiras de teste',

    accountLabel: 'Conta',
    durationLabel: 'Duração',
    sigExpiryLabel: 'Expiração da assinatura',
    untilRevokedValue: 'Até revogar ou alterar',
    unknownDurationValue: 'Desconhecida (payload não verificado)',
    unknownSpenderPrefix: 'Desconhecido',
    focalLabelLimit: 'LIMITE DE GASTO SOLICITADO',
    focalLabelBatch: 'PERMISSÕES SOLICITADAS',
    focalLabelTransfer: 'TRANSFERÊNCIA SOLICITADA',
    focalLabelEffect: 'EFEITO DETERMINADO',
    focalLabelValueSent: 'VALOR SOLICITADO',
    focalLabelAmount: 'VALOR DA OPERAÇÃO',
    focalOutputUnverified: 'Saída não verificada',
    focalUnknownEffect: 'Efeito não verificado',
    focalBlindHash: 'Hash bruto de 32 bytes',
    focalNftAllAccess: 'Todos os NFTs da coleção',
    focalEip7702Delegation: 'Delegação total da carteira',
    whyThisMattersHeading: 'Por que isso importa',
    txDetailsHeading: 'Detalhes da transação',
    txDetailsHintDefault: 'função, gás e etapas',
    technicalEvidenceHeading: 'Evidência técnica',
    scopeSummaryLine: 'Apenas análise de permissão. Sem simulação EVM. Nunca 100% seguro.',
    privacyCompactSummary: (count, rpcOn, abiOn) =>
      !rpcOn && !abiOn && count === 0
        ? 'Somente local · Sem simulação EVM'
        : `${count} ${count === 1 ? 'consulta externa' : 'consultas externas'} · Sem simulação EVM`,
    configuredPathsLabel: 'Caminhos externos ativos',
    executedQueriesLabel: 'Consultas efetuadas',

    spenderLabel: 'Contrato autorizado a gastar',
    recipientLabel: 'Destinatário',
    contractLabel: 'Contrato',
    addressLabel: 'Endereço',
    reputationLabel: 'Reputação',
    functionLabel: 'Função Solidity',
    currentAllowanceLabel: 'Permissão atual on-chain',
    sigSubmissionDeadlineLabel: 'Prazo para envio da assinatura',
    allowanceDurationLabel: 'Duração da permissão resultante',
    untilConsumedOrRevokedValue:
      'Não expira no prazo da assinatura (até esgotar o limite, alterar ou revogar)',
    oneTimeNonceTransferValue: 'Transferência única por nonce (sem permissão contínua)',
    bridgeRouteLabel: 'Rota cross-chain',
    unverifiedDestinationValue: 'Destino não verificado',
    reputationRecognizedLocal: 'Reconhecido localmente',
    reputationUnverifiedLocal: 'Não consta no registro local',
    reputationMaliciousFlag: 'Marcado como malicioso',
    maliciousDrainerFlag: 'Indicador malicioso',
    tokenContractLabel: 'Contrato do token',
    interactingWithLabel: 'Contrato alvo',
    deadlineLabel: 'Prazo / Expiração',
    ethAttachedLabel: 'ETH anexado',
    minReceivedLabel: 'Mín. recebido',
    zeroOutputFlag: '0 de retorno',
    orderBalanceLabel: 'Balanço da ordem',
    seaportZeroBadge: (offer) => `Você entrega ${offer} · Recebe 0`,
    seaportPaidBadge: (offer, rec) => `Oferta ${offer} · Recebe ${rec}`,
    decodedParamsHeading: (count) => `Parâmetros decodificados (${count})`,
    nestedOpsHeading: (count) => `Sequência de operações (${count})`,
    securityEvidenceHeading: (count) => `Evidências de segurança (${count})`,
    showTechProof: 'Evidência técnica',
    hideTechProof: 'Ocultar evidência técnica',
    noRiskRulesMatched:
      'Nenhuma regra local de risco disparou. Sempre verifique o domínio do site e o destinatário antes de assinar.',
    scopeNoSim: 'Sem simulação EVM',
    scopeNeverSafe: 'Nunca 100% seguro',
    scopeOptInRpc: 'RPC opcional ativo',
    scopeZeroCalls: '0 consultas externas',

    forensicHeading: 'Evidências Forenses e Limites de Escopo',
    sha256Frozen: 'SHA-256 Congelado',
    kvVerifiedOrigin: 'Origem verificada',
    kvTopLevelPage: 'Página principal',
    kvRpcMethod: 'Método RPC',
    kvDecodedAbi: 'ABI decodificada',
    kvTokenAndTarget: 'Token e alvo',
    kvTargetContract: 'Contrato alvo',
    kvTokenContract: 'Contrato do token',
    kvSpenderAddress: 'Endereço autorizado',
    kvRecipientAddress: 'Endereço destinatário',
    kvRawUnits: 'Unidades brutas',
    kvRawDeadline: 'Prazo bruto',
    kvFrozenSha256: 'SHA-256 congelado',
    payloadPreview: 'Prévia do payload',
    networkAuditHeading: (count) => `Auditoria de rede e privacidade (${count})`,
    notAnalyzedHeading: 'O Que NÃO Foi Analisado',

    assessmentCounterpartyLabel: 'Contraparte',
    assessmentExposureLabel: 'Permissões',
    assessmentConfidenceLabel: 'Verificação',
    keyLimitationLabel: 'Limite',
    counterpartyRecognized: 'Protocolo verificado',
    counterpartyUnverified: 'Endereço não verificado',
    counterpartyMalicious: 'Indicador malicioso sinalizado',
    exposureBroadPersistent: 'Ilimitada · Até revogar',
    exposureBatchMixed: (expiry) =>
      expiry
        ? `ERC-20 ilimitada (até revogar) + Permit2 (expira em ${expiry})`
        : 'ERC-20 ilimitada (até revogar) + Permit2 com prazo',
    exposureBroadTimeBounded: (expiry) =>
      expiry ? `Ilimitada · Expira em ${expiry}` : 'Ilimitada · Com prazo',
    exposureCappedTemp: 'Limitada · Com prazo',
    exposureCappedPerm: 'Limitada · Até esgotar o limite, alterar ou revogar',
    exposureOneTimePermit: 'Transferência única · Por nonce',
    exposureUnconfirmedPartial: 'Verificação incompleta (etapas internas não verificadas)',
    exposureNone: 'Sem permissão contínua',
    confidenceStatic: 'ABI decodificada (sem simulação)',
    confidencePartial: 'Decodificação parcial (sem simulação)',
    confidenceUnverified: 'Chamada não verificada (sem ABI)',
    cancelBlockNeutral: 'Cancelar / Bloquear',

    dangerAckCheckbox:
      'Eu entendo que esta solicitação acionou um alerta crítico e pode drenar meus ativos se for assinada.',
    blockRequestCalm: 'Bloquear solicitação',
    blockRequestRecommended: 'Bloquear solicitação (Recomendado)',
    proceedToWallet: 'Prosseguir para a carteira',

    unlimitedWord: 'Ilimitado',
    rawUnitsWord: 'unidades brutas',
    neverExpires: 'Sem expiração',
    immediateExpired: 'Imediato / Expirado',
    unknownAddress: 'um endereço desconhecido',

    severityLabels: {
      CRITICAL: 'Crítico',
      HIGH: 'Alto risco',
      MEDIUM: 'Revisar',
      LOW: 'Baixo risco',
      INFO: 'Verificado local',
    },
    verdictLabels: {
      KNOWN_MALICIOUS: 'MALICIOSO CONHECIDO',
      HIGH_RISK: 'ALTO RISCO',
      REVIEW_NEEDED: 'REVISÃO NECESSÁRIA',
      PERMISSION_NOTICE: 'AVISO DE PERMISSÃO',
      UNDERSTOOD: 'COMPREENDIDO',
      UNANALYZED: 'NÃO ANALISADO',
    },
  },

  es: {
    active: 'Activo',
    paused: 'Pausado',
    localZeroRpcPill: 'Local · 0 RPC',
    rpcEnrichedPill: 'RPC Activo',
    sourcifyLookupPill: 'Sourcify ABI',
    rpcAndAbiPill: 'RPC + Sourcify',
    optInNetPill: 'Red Opcional',
    localPill: 'Local',
    themeSwitchTitle: (next) =>
      `Cambiar a modo ${next === 'light' ? 'Warm Oat Claro' : 'Warm Oat Nocturno'}`,
    copyTitle: (text) => `Copiar ${text}`,

    heroIntercepting: 'Interceptando Aprobaciones de Billetera',
    heroPaused: 'Interceptación en Pausa',
    heroLocalSubtitle: 'Solo local · 0 rutas externas habilitadas',
    heroOptInSubtitle: (features) => `${features} activado`,
    featureRpc: 'Consulta RPC',
    featureSourcify: 'Sourcify / 4byte',
    controlsTitle: 'Controles de Protección y Privacidad',
    toggleInterceptTitle: 'Interceptar solicitudes de billetera',
    toggleInterceptDesc: 'Inspecciona aprobaciones y firmas antes de abrir MetaMask/Rabby',
    toggleRpcTitle: 'Enriquecimiento RPC on-chain',
    toggleRpcDesc:
      'Lee permiso actual, metadatos del token, bytecode y proxy vía RPC HTTPS.',
    customRpcHint: 'URL RPC HTTPS personalizada opcional (vacío usa publicnode)',
    saveBtn: 'Guardar',
    toggleSourcifyTitle: 'Consulta de ABI verificada (Sourcify)',
    toggleSourcifyDesc:
      'Consulta Sourcify v2 (+ 4byte) solo cuando el selector de función es desconocido.',
    settingsUpdated: 'Configuración actualizada.',
    historyTitle: (count) => `Historial de Sesión (${count})`,
    clearBtn: 'Borrar',
    historyEmpty: 'Aún no hay solicitudes revisadas en esta sesión.',
    exportJson: 'Exportar JSON',
    exportHtml: 'Exportar HTML',

    loadingInspection: 'Inspeccionando solicitud…',
    expiredTitle: 'No se encontró ninguna inspección activa',
    expiredDesc: 'Esta inspección ya finalizó o expiró (protección fail-closed).',
    interruptedTitle: 'Revisión interrumpida',
    interruptedDesc:
      'La cuenta activa, la red o la conexión de la billetera cambió mientras esta revisión estaba abierta. La solicitud se bloqueó automáticamente — inicia una nueva solicitud.',
    closeWindowBtn: 'Cerrar ventana',
    requestReviewLabel: 'Revisión',
    quickPrefsTitle: 'Idioma y apariencia',

    sepoliaProtectionEnabledTitle: 'Protección Sepolia activa',
    mainnetProtectionEnabledTitle: 'Protección Mainnet y L2s activa',
    mainnetFooterNote: 'v0.6.0-rc.1 · Ethereum y L2s',
    betaOnboardingEyebrow: 'CLOSED BETA · SOLO RED DE PRUEBA SEPOLIA',
    betaOnboardingTitle: 'Usa únicamente billeteras desechables de prueba en Sepolia',
    betaOnboardingBody:
      'Este release candidate de Closed Beta inspecciona únicamente solicitudes compatibles vinculadas a Ethereum Sepolia (chainId 11155111). Otras redes y firmas sin vínculo de red se bloquean automáticamente.',
    betaOnboardingScopeNote:
      'Approval Lens analiza permisos y firmas sin simulación completa de EVM; la ausencia de alertas nunca garantiza que un contrato sea seguro.',
    betaOnboardingCheckbox:
      'Confirmo que uso una billetera de prueba desechable en Sepolia sin fondos reales.',
    betaOnboardingContinue: 'Continuar',
    mainnetOnboardingEyebrow: 'MAINNET RELEASE CANDIDATE · v0.6.0-rc.1',
    mainnetOnboardingTitle: 'Claridad antes de firmar — nunca confianza ciega',
    mainnetOnboardingBody:
      'Approval Lens intercepta y explica transacciones, aprobaciones de tokens, permisos EIP-712 y delegaciones EIP-7702 en Ethereum Mainnet, Base, Arbitrum, OP Mainnet, Polygon y Sepolia antes de abrir tu billetera.',
    mainnetOnboardingScopeNote:
      'Solo análisis estático y reputación local: no se ejecuta simulación completa de EVM y nunca garantiza que un sitio o contrato sea seguro. Las consultas RPC y Sourcify permanecen apagadas salvo activación en Ajustes.',
    mainnetOnboardingCheckbox:
      'Entiendo que Approval Lens no simula la ejecución EVM completa y debo verificar importes, dominios y direcciones antes de firmar.',
    sepoliaPolicyAlert:
      'Bloqueado por la política de Closed Beta en Sepolia: tanto la red activa de la billetera como la solicitud deben estar vinculadas verificablemente a Sepolia (chainId 11155111).',

    gasFeeLabel: 'Tope máx. de tarifa de gas',
    gasLimitLabel: 'Límite de gas',
    gasWalletEstimated: 'Estimada por la billetera',
    gasLimitOnlyValue: (gasLimit) => `${gasLimit} unidades de gas (tarifa calculada por la billetera)`,
    gasMaxCapValue: (formattedFee) => `Hasta ${formattedFee}`,
    declaredMinOutputLabel: 'Mínimo declarado',
    declaredMinOutputValue: (formattedMin) => `>= ${formattedMin} (sin simular)`,
    bytecodeSizeLabel: 'Tamaño del bytecode',

    settingsNav: 'Ajustes',
    backNav: 'Volver',
    protectionEnabledTitle: 'Protección activa',
    protectionPausedTitle: 'Protección en pausa',
    protectionEnabledSub: 'Monitoreando solicitudes compatibles de la billetera',
    protectionPausedSub: 'Las solicitudes abren directo en la billetera sin revisión',
    reenableBtn: 'Reactivar',
    privacyModeLabel: 'MODO DE PRIVACIDAD',
    privacyLocalOnlyTitle: 'Solo local',
    privacyExternalTitle: 'Consultas externas habilitadas',
    privacyConfigSummary: (rpcOn, abiOn) =>
      !rpcOn && !abiOn
        ? 'RPC apagado · Sourcify / 4byte apagado · 0 rutas externas'
        : `RPC ${rpcOn ? 'activo' : 'apagado'} · Sourcify / 4byte ${abiOn ? 'disponible' : 'apagado'}`,
    privacyExecutedSummary: (executedCount, rpcOn, abiOn) =>
      executedCount === 0
        ? !rpcOn && !abiOn
          ? 'Solo local · 0 consultas externas realizadas'
          : '0 consultas externas realizadas en esta revisión'
        : `${executedCount} ${executedCount === 1 ? 'consulta externa realizada' : 'consultas externas realizadas'}`,
    appearanceLabel: 'Apariencia',
    themeLight: 'Claro',
    themeDark: 'Oscuro',
    themeSystem: 'Sistema',
    languageLabel: 'Idioma',
    sessionActivityHeading: 'Actividad de la sesión',
    reviewedCountLabel: (count) => `${count} revisadas`,
    closedBetaNote: 'Closed Beta · Solo billeteras de prueba',

    accountLabel: 'Cuenta',
    durationLabel: 'Duración',
    sigExpiryLabel: 'Expiración de firma',
    untilRevokedValue: 'Hasta revocar o cambiar',
    unknownDurationValue: 'Desconocida (payload no verificado)',
    unknownSpenderPrefix: 'Desconocido',
    focalLabelLimit: 'LÍMITE DE GASTO SOLICITADO',
    focalLabelBatch: 'PERMISOS SOLICITADOS',
    focalLabelTransfer: 'TRANSFERENCIA SOLICITADA',
    focalLabelEffect: 'EFECTO DETERMINADO',
    focalLabelValueSent: 'VALOR SOLICITADO',
    focalLabelAmount: 'MONTO INVOLUCRADO',
    focalOutputUnverified: 'Salida no verificada',
    focalUnknownEffect: 'Efecto no verificado',
    focalBlindHash: 'Hash sin formato de 32 bytes',
    focalNftAllAccess: 'Todos los NFTs de la colección',
    focalEip7702Delegation: 'Delegación total de billetera',
    whyThisMattersHeading: 'Por qué importa',
    txDetailsHeading: 'Detalles de la transacción',
    txDetailsHintDefault: 'función, gas y pasos',
    technicalEvidenceHeading: 'Evidencia técnica',
    scopeSummaryLine: 'Solo análisis de permisos. Sin simulación EVM. Nunca 100% seguro.',
    privacyCompactSummary: (count, rpcOn, abiOn) =>
      !rpcOn && !abiOn && count === 0
        ? 'Solo local · Sin simulación EVM'
        : `${count} ${count === 1 ? 'consulta externa' : 'consultas externas'} · Sin simulación EVM`,
    configuredPathsLabel: 'Rutas externas activas',
    executedQueriesLabel: 'Consultas realizadas',

    spenderLabel: 'Contrato autorizado',
    recipientLabel: 'Destinatario',
    contractLabel: 'Contrato',
    addressLabel: 'Dirección',
    reputationLabel: 'Reputación',
    functionLabel: 'Función Solidity',
    currentAllowanceLabel: 'Permiso actual on-chain',
    sigSubmissionDeadlineLabel: 'Plazo para enviar la firma',
    allowanceDurationLabel: 'Duración del permiso resultante',
    untilConsumedOrRevokedValue:
      'No vence con la firma (hasta agotar el límite, modificarlo o revocarlo)',
    oneTimeNonceTransferValue: 'Transferencia única por nonce (sin permiso continuo)',
    bridgeRouteLabel: 'Ruta cross-chain',
    unverifiedDestinationValue: 'Destino no verificado',
    reputationRecognizedLocal: 'Reconocido localmente',
    reputationUnverifiedLocal: 'No figura en el registro local',
    reputationMaliciousFlag: 'Marcado como malicioso',
    maliciousDrainerFlag: 'Indicador malicioso',
    tokenContractLabel: 'Contrato del token',
    interactingWithLabel: 'Contrato destino',
    deadlineLabel: 'Vencimiento / Expiración',
    ethAttachedLabel: 'ETH adjunto',
    minReceivedLabel: 'Mín. recibido',
    zeroOutputFlag: '0 retorno',
    orderBalanceLabel: 'Balance de la orden',
    seaportZeroBadge: (offer) => `Entregas ${offer} · Recibes 0`,
    seaportPaidBadge: (offer, rec) => `Ofreces ${offer} · Recibes ${rec}`,
    decodedParamsHeading: (count) => `Parámetros decodificados (${count})`,
    nestedOpsHeading: (count) => `Secuencia de operaciones (${count})`,
    securityEvidenceHeading: (count) => `Hallazgos de seguridad (${count})`,
    showTechProof: 'Evidencia técnica',
    hideTechProof: 'Ocultar evidencia técnica',
    noRiskRulesMatched:
      'No se activaron reglas locales de riesgo. Verifica siempre el dominio del sitio y el destinatario antes de firmar.',
    scopeNoSim: 'Sin simulación EVM',
    scopeNeverSafe: 'Nunca 100% seguro',
    scopeOptInRpc: 'RPC opcional activo',
    scopeZeroCalls: '0 consultas externas',

    forensicHeading: 'Evidencia Forense y Límites de Alcance',
    sha256Frozen: 'SHA-256 Congelado',
    kvVerifiedOrigin: 'Origen verificado',
    kvTopLevelPage: 'Página principal',
    kvRpcMethod: 'Método RPC',
    kvDecodedAbi: 'ABI decodificada',
    kvTokenAndTarget: 'Token y destino',
    kvTargetContract: 'Contrato destino',
    kvTokenContract: 'Contrato del token',
    kvSpenderAddress: 'Dirección autorizada',
    kvRecipientAddress: 'Dirección destinataria',
    kvRawUnits: 'Unidades brutas',
    kvRawDeadline: 'Vencimiento bruto',
    kvFrozenSha256: 'SHA-256 congelado',
    payloadPreview: 'Vista previa del payload',
    networkAuditHeading: (count) => `Auditoría de red y privacidad (${count})`,
    notAnalyzedHeading: 'Lo Que NO Se Analizó',

    assessmentCounterpartyLabel: 'Contraparte',
    assessmentExposureLabel: 'Permisos',
    assessmentConfidenceLabel: 'Verificación',
    keyLimitationLabel: 'Límite',
    counterpartyRecognized: 'Protocolo verificado',
    counterpartyUnverified: 'Dirección no verificada',
    counterpartyMalicious: 'Indicador malicioso marcado',
    exposureBroadPersistent: 'Ilimitada · Hasta revocarla',
    exposureBatchMixed: (expiry) =>
      expiry
        ? `ERC-20 ilimitada (hasta revocar) + Permit2 (expira ${expiry})`
        : 'ERC-20 ilimitada (hasta revocar) + Permit2 temporal',
    exposureBroadTimeBounded: (expiry) =>
      expiry ? `Ilimitada · Expira ${expiry}` : 'Ilimitada · Con vencimiento',
    exposureCappedTemp: 'Limitada · Con vencimiento',
    exposureCappedPerm: 'Limitada · Hasta agotar el límite, modificarlo o revocarlo',
    exposureOneTimePermit: 'Transferencia única · Por nonce',
    exposureUnconfirmedPartial: 'Verificación incompleta (pasos internos sin verificar)',
    exposureNone: 'Sin permiso continuo',
    confidenceStatic: 'ABI decodificada (sin simulación)',
    confidencePartial: 'Decodificación parcial (sin simular)',
    confidenceUnverified: 'Llamada no verificada (sin ABI)',
    cancelBlockNeutral: 'Cancelar / Bloquear',

    dangerAckCheckbox:
      'Entiendo que esta solicitud activó una alerta crítica y puede vaciar mis activos si la firmo.',
    blockRequestCalm: 'Bloquear solicitud',
    blockRequestRecommended: 'Bloquear solicitud (Recomendado)',
    proceedToWallet: 'Continuar a la billetera',

    unlimitedWord: 'Ilimitado',
    rawUnitsWord: 'unidades brutas',
    neverExpires: 'Nunca expira',
    immediateExpired: 'Inmediato / Expirado',
    unknownAddress: 'una dirección desconocida',

    severityLabels: {
      CRITICAL: 'Crítico',
      HIGH: 'Alto riesgo',
      MEDIUM: 'Revisar',
      LOW: 'Bajo riesgo',
      INFO: 'Verificado local',
    },
    verdictLabels: {
      KNOWN_MALICIOUS: 'MALICIOSO CONOCIDO',
      HIGH_RISK: 'ALTO RIESGO',
      REVIEW_NEEDED: 'REVISIÓN NECESARIA',
      PERMISSION_NOTICE: 'AVISO DE PERMISO',
      UNDERSTOOD: 'COMPRENDIDO',
      UNANALYZED: 'SIN ANALIZAR',
    },
  },
};

export function getMessages(locale: Locale = 'en'): UiMessages {
  return MESSAGES[locale] ?? MESSAGES.en;
}

function resolveReadableSwapIntent(
  decoded: DecodedAction,
  locale: Locale,
  chainId?: number,
): string | null {
  const nativeSymbol = getNativeCurrencySymbol(chainId);
  if (decoded.kind === 'PROTOCOL_CALL') {
    if (decoded.orderDetails) return locale==='pt-BR' ? 'Criar ordem de ETH na CoW Swap' :
      locale==='es' ? 'Crear orden de ETH en CoW Swap' : 'Create a CoW Swap ETH order';
    if (decoded.functionName === 'stETH.submit(address)') {
      if (locale === 'pt-BR') return `Fazer stake de ${nativeSymbol} via Lido`;
      if (locale === 'es') return `Hacer stake de ${nativeSymbol} vía Lido`;
      return `Stake ${nativeSymbol} via Lido`;
    }
    if (decoded.bridgeDetails) {
      const bridgeAsset = decoded.inputIsNative
        ? nativeSymbol
        : (decoded.tokenAddress
            ? lookupKnownContract(decoded.tokenAddress, chainId)?.symbol
            : undefined) ?? 'tokens';
      if (decoded.bridgeDetails.destinationKnown && decoded.bridgeDetails.destinationChainId) {
        const destName = formatNetworkDisplayName(
          undefined,
          decoded.bridgeDetails.destinationChainId,
        );
        if (locale === 'pt-BR') return `Enviar ${bridgeAsset} via ponte para ${destName}`;
        if (locale === 'es') return `Puente de ${bridgeAsset} hacia ${destName}`;
        return `Bridge ${bridgeAsset} to ${destName}`;
      }
      if (locale === 'pt-BR') return `Ponte de ${bridgeAsset} (destino não verificado)`;
      if (locale === 'es') return `Puente de ${bridgeAsset} (destino no verificado)`;
      return `Bridge ${bridgeAsset} (destination unverified)`;
    }
    const inSym = decoded.inputIsNative
      ? nativeSymbol
      : decoded.tokenAddress
        ? lookupKnownContract(decoded.tokenAddress, chainId)?.symbol
        : undefined;
    const outSym = decoded.minOutputIsNative
      ? nativeSymbol
      : decoded.outputTokenAddress
        ? lookupKnownContract(decoded.outputTokenAddress, chainId)?.symbol
        : undefined;
    if (inSym && outSym) {
      if (locale === 'pt-BR') return `Trocar ${inSym} por ${outSym}`;
      if (locale === 'es') return `Intercambiar ${inSym} por ${outSym}`;
      return `Swap ${inSym} for ${outSym}`;
    }
    if (decoded.functionName?.startsWith('UniversalRouter.execute')) {
      if (!decoded.protocolName) return locale === 'pt-BR' ? 'Roteador não verificado' : locale === 'es' ? 'Router sin verificar' : 'Unverified router';
      if (decoded.subActions?.some(a => a.bridgeDetails)) {
        return locale === 'pt-BR' ? 'Iniciar ponte via Across' : locale === 'es' ? 'Iniciar puente vía Across' : 'Initiate Across bridge';
      }
      if (locale === 'pt-BR') return 'Troca via Uniswap';
      if (locale === 'es') return 'Swap vía Uniswap';
      return 'Swap via Uniswap';
    }
    return null;
  }

  if (decoded.kind === 'MULTICALL' && decoded.subActions?.length) {
    const approveSub = decoded.subActions.find(
      (s) => (s.kind === 'ERC20_APPROVE' || s.kind === 'PERMIT2_SINGLE') && s.amountRaw !== '0',
    );
    const swapSub = decoded.subActions.find(
      (s) =>
        s.kind === 'PROTOCOL_CALL' &&
        (s.functionName?.startsWith('UniversalRouter.execute') ||
          s.functionName?.startsWith('SwapRouter.') ||
          s.functionName === 'swapExactTokensForTokens'),
    );
    if (approveSub && swapSub) {
      const tokenSym = approveSub.tokenAddress
        ? lookupKnownContract(approveSub.tokenAddress, chainId)?.symbol
        : undefined;
      const outSym = swapSub.minOutputIsNative
        ? nativeSymbol
        : swapSub.outputTokenAddress
          ? lookupKnownContract(swapSub.outputTokenAddress, chainId)?.symbol
          : undefined;
      if (tokenSym && outSym) {
        if (locale === 'pt-BR') return `Aprovar ${tokenSym} e trocar por ${outSym}`;
        if (locale === 'es') return `Aprobar ${tokenSym} e intercambiar por ${outSym}`;
        return `Approve ${tokenSym} & swap for ${outSym}`;
      }
      if (tokenSym) {
        if (locale === 'pt-BR') return `Aprovar ${tokenSym} e trocar`;
        if (locale === 'es') return `Aprobar ${tokenSym} e intercambiar`;
        return `Approve ${tokenSym} & swap`;
      }
    }
  }
  return null;
}

export function getLocalizedRequestHeader(
  decoded: DecodedAction,
  originHost: string,
  locale: Locale = 'en',
  chainId?: number,
): { title: string; subtitle: string } {
  if (decoded.kind==='PERMIT2_TRANSFER_FROM') return {
    title:locale==='pt-BR'?'Transferência única via Permit2':locale==='es'?'Transferencia única por Permit2':'One-time Permit2 transfer',
    subtitle:originHost,
  };
  const customIntent = resolveReadableSwapIntent(decoded, locale, chainId);
  const tokenSym = decoded.tokenAddress
    ? lookupKnownContract(decoded.tokenAddress, chainId)?.symbol
    : undefined;

  if (locale === 'pt-BR') {
    if (customIntent) {
      return { title: customIntent, subtitle: originHost };
    }
    switch (decoded.kind) {
      case 'ERC20_APPROVE':
        if (decoded.amountRaw === '0') {
          return {
            title: tokenSym ? `Revogar aprovação de ${tokenSym}` : 'Revogar aprovação de token',
            subtitle: `${originHost} está revogando um limite de gasto existente (definindo como 0)`,
          };
        }
        return {
          title: tokenSym ? `Aprovar gasto de ${tokenSym}` : 'Solicitação de limite de gasto',
          subtitle: `${originHost} pede permissão para movimentar seus tokens`,
        };
      case 'ERC20_INCREASE_ALLOWANCE':
        return {
          title: 'Solicitação de limite de gasto',
          subtitle: `${originHost} pede permissão para movimentar seus tokens`,
        };
      case 'ERC20_DECREASE_ALLOWANCE':
        return {
          title: 'Redução de limite de gasto',
          subtitle: `${originHost} está reduzindo uma permissão existente de tokens`,
        };
      case 'ERC20_TRANSFER':
      case 'ERC20_TRANSFER_FROM':
      case 'NATIVE_TRANSFER':
        return {
          title: 'Solicitação de transferência',
          subtitle: `${originHost} solicita enviar ativos diretamente da sua carteira`,
        };
      case 'NFT_SET_APPROVAL_FOR_ALL':
        return {
          title: 'Acesso total à coleção de NFTs',
          subtitle: `${originHost} quer controle sobre todos os NFTs desta coleção`,
        };
      case 'NFT_TRANSFER':
        return {
          title: 'Transferência de NFT',
          subtitle: `${originHost} solicita transferir um NFT específico`,
        };
      case 'EIP2612_PERMIT':
      case 'PERMIT2_SINGLE':
      case 'PERMIT2_BATCH':
        return {
          title: 'Permissão de gasto sem gás (Permit)',
          subtitle: `${originHost} pede uma assinatura off-chain que autoriza gasto de tokens`,
        };
      case 'SEAPORT_ORDER':
        return {
          title: 'Assinatura de ordem no marketplace',
          subtitle: `${originHost} solicita uma ordem Seaport off-chain para transferir ativos`,
        };
      case 'BLUR_ORDER':
        return {
          title:
            decoded.functionName === 'Blur.BulkOrderRoot'
              ? 'Assinatura em lote no marketplace'
              : 'Assinatura de ordem no marketplace',
          subtitle: `${originHost} solicita assinar uma ordem Blur de NFT off-chain`,
        };
      case 'COW_ORDER':
        return {
          title: 'Assinatura de ordem de swap (CoW)',
          subtitle: `${originHost} solicita uma intenção de swap sem gás na CoW Protocol`,
        };
      case 'EIP7702_AUTHORIZATION':
        return {
          title: 'Delegação de código da carteira (EIP-7702)',
          subtitle: `${originHost} pede para instalar código de contrato inteligente na sua carteira EOA`,
        };
      case 'CONTRACT_DEPLOYMENT':
        return {
          title: 'Implantação de contrato inteligente (CREATE)',
          subtitle: `${originHost} solicita implantar um novo contrato inteligente on-chain`,
        };
      case 'PROTOCOL_CALL':
        return {
          title: `Interação com protocolo (${decoded.protocolName ?? 'DeFi'})`,
          subtitle: `${originHost} chama ${decoded.functionName ?? 'uma função decodificada do protocolo'}`,
        };
      case 'MULTICALL':
        return {
          title: 'Transação em lote (Multicall)',
          subtitle: `${originHost} agrupou ${decoded.subActions?.length ?? 'várias'} operações em uma única chamada`,
        };
      case 'RAW_ETH_SIGN':
        return {
          title: 'Assinatura às cegas (eth_sign)',
          subtitle: `${originHost} pede para assinar um hash bruto de 32 bytes sem leitura humana`,
        };
      case 'PERSONAL_SIGN':
        return {
          title: 'Assinatura de mensagem',
          subtitle: `${originHost} pede uma assinatura de texto para comprovar posse da carteira`,
        };
      case 'SOURCIFY_DECODED':
        return {
          title: 'Interação com contrato verificado',
          subtitle: `${originHost} está chamando ${decoded.functionName ?? 'uma função verificada'} (via Sourcify)`,
        };
      case 'TYPED_DATA_GENERIC':
        return {
          title: 'Assinatura de dados estruturados',
          subtitle: `${originHost} solicita uma assinatura EIP-712 com esquema personalizado`,
        };
      case 'UNKNOWN_CALLDATA':
      default:
        return {
          title: 'Chamada de contrato não verificada',
          subtitle: `${originHost} chama uma função que não pôde ser decodificada localmente`,
        };
    }
  }

  if (locale === 'es') {
    if (customIntent) {
      return { title: customIntent, subtitle: originHost };
    }
    switch (decoded.kind) {
      case 'ERC20_APPROVE':
        if (decoded.amountRaw === '0') {
          return {
            title: tokenSym ? `Revocar aprobación de ${tokenSym}` : 'Revocar aprobación de token',
            subtitle: `${originHost} está revocando un límite de gasto existente (estableciendo en 0)`,
          };
        }
        return {
          title: tokenSym ? `Aprobar gasto de ${tokenSym}` : 'Solicitud de límite de gasto',
          subtitle: `${originHost} pide permiso para gastar tus tokens`,
        };
        return {
          title: 'Solicitud de límite de gasto',
          subtitle: `${originHost} pide permiso para retirar tus tokens`,
        };
      case 'ERC20_INCREASE_ALLOWANCE':
        return {
          title: 'Solicitud de límite de gasto',
          subtitle: `${originHost} pide permiso para retirar tus tokens`,
        };
      case 'ERC20_DECREASE_ALLOWANCE':
        return {
          title: 'Reducción de límite de gasto',
          subtitle: `${originHost} está reduciendo un permiso existente de tokens`,
        };
      case 'ERC20_TRANSFER':
      case 'ERC20_TRANSFER_FROM':
      case 'NATIVE_TRANSFER':
        return {
          title: 'Solicitud de transferencia',
          subtitle: `${originHost} solicita enviar activos directamente desde tu billetera`,
        };
      case 'NFT_SET_APPROVAL_FOR_ALL':
        return {
          title: 'Acceso total a colección NFT',
          subtitle: `${originHost} quiere control de operador sobre todos los NFTs de esta colección`,
        };
      case 'NFT_TRANSFER':
        return {
          title: 'Transferencia de NFT',
          subtitle: `${originHost} solicita transferir un NFT específico`,
        };
      case 'EIP2612_PERMIT':
      case 'PERMIT2_SINGLE':
      case 'PERMIT2_BATCH':
        return {
          title: 'Permiso de gasto sin gas (Permit)',
          subtitle: `${originHost} pide una firma off-chain que autoriza gastar tokens`,
        };
      case 'SEAPORT_ORDER':
        return {
          title: 'Firma de orden de marketplace',
          subtitle: `${originHost} solicita una orden Seaport off-chain que autoriza transferir activos`,
        };
      case 'BLUR_ORDER':
        return {
          title:
            decoded.functionName === 'Blur.BulkOrderRoot'
              ? 'Firma masiva de marketplace'
              : 'Firma de orden de marketplace',
          subtitle: `${originHost} solicita firmar una orden Blur de NFT off-chain`,
        };
      case 'COW_ORDER':
        return {
          title: 'Firma de orden de swap (CoW)',
          subtitle: `${originHost} solicita una intención de swap sin gas en CoW Protocol`,
        };
      case 'EIP7702_AUTHORIZATION':
        return {
          title: 'Delegación de código de billetera (EIP-7702)',
          subtitle: `${originHost} pide instalar código de contrato inteligente en tu billetera EOA`,
        };
      case 'CONTRACT_DEPLOYMENT':
        return {
          title: 'Despliegue de contrato inteligente (CREATE)',
          subtitle: `${originHost} solicita desplegar un nuevo contrato inteligente on-chain`,
        };
      case 'PROTOCOL_CALL':
        return {
          title: `Interacción con protocolo (${decoded.protocolName ?? 'DeFi'})`,
          subtitle: `${originHost} llama a ${decoded.functionName ?? 'una función decodificada del protocolo'}`,
        };
      case 'MULTICALL':
        return {
          title: 'Solicitud por lotes (Multicall)',
          subtitle: `${originHost} agrupa ${decoded.subActions?.length ?? 'múltiples'} operaciones en una sola llamada`,
        };
      case 'RAW_ETH_SIGN':
        return {
          title: 'Firma a ciegas (eth_sign)',
          subtitle: `${originHost} pide firmar un hash sin formato de 32 bytes`,
        };
      case 'PERSONAL_SIGN':
        return {
          title: 'Firma de mensaje',
          subtitle: `${originHost} pide una firma de texto para verificar propiedad`,
        };
      case 'SOURCIFY_DECODED':
        return {
          title: 'Interacción con contrato verificado',
          subtitle: `${originHost} llama a ${decoded.functionName ?? 'una función verificada'} (vía Sourcify)`,
        };
      case 'TYPED_DATA_GENERIC':
        return {
          title: 'Firma de datos estructurados',
          subtitle: `${originHost} solicita una firma EIP-712 con esquema personalizado`,
        };
      case 'UNKNOWN_CALLDATA':
      default:
        return {
          title: 'Solicitud de contrato no verificada',
          subtitle: `${originHost} llama a una función que no pudo decodificarse localmente`,
        };
    }
  }

  // English default
  if (customIntent) {
    return { title: customIntent, subtitle: originHost };
  }
  switch (decoded.kind) {
    case 'ERC20_APPROVE':
      if (decoded.amountRaw === '0') {
        return {
          title: tokenSym ? `Revoke ${tokenSym} spending approval` : 'Revoke token approval',
          subtitle: `${originHost} is revoking an existing token spending cap (setting allowance to 0)`,
        };
      }
      return {
        title: tokenSym ? `Approve ${tokenSym} spending` : 'Spending cap request',
        subtitle: `${originHost} wants permission to withdraw your tokens`,
      };
    case 'ERC20_INCREASE_ALLOWANCE':
      return {
        title: 'Spending cap request',
        subtitle: `${originHost} wants permission to withdraw your tokens`,
      };
    case 'ERC20_DECREASE_ALLOWANCE':
      return {
        title: 'Update spending cap',
        subtitle: `${originHost} is reducing an existing token allowance`,
      };
    case 'ERC20_TRANSFER':
    case 'ERC20_TRANSFER_FROM':
    case 'NATIVE_TRANSFER':
      return {
        title: 'Asset transfer request',
        subtitle: `${originHost} is requesting a direct transfer from your wallet`,
      };
    case 'NFT_SET_APPROVAL_FOR_ALL':
      return {
        title: 'NFT collection access request',
        subtitle: `${originHost} wants operator control over every NFT in this collection`,
      };
    case 'NFT_TRANSFER':
      return {
        title: 'NFT transfer request',
        subtitle: `${originHost} wants to transfer a specific NFT`,
      };
    case 'EIP2612_PERMIT':
    case 'PERMIT2_SINGLE':
    case 'PERMIT2_BATCH':
      return {
        title: 'Gasless spending permit',
        subtitle: `${originHost} is requesting an off-chain token spending signature`,
      };
    case 'SEAPORT_ORDER':
      return {
        title: 'Marketplace listing signature',
        subtitle: `${originHost} is requesting an off-chain Seaport order authorizing asset transfers`,
      };
    case 'BLUR_ORDER':
      return {
        title:
          decoded.functionName === 'Blur.BulkOrderRoot'
            ? 'Bulk marketplace root signature'
            : 'Marketplace listing signature',
        subtitle: `${originHost} is requesting an off-chain Blur NFT order signature`,
      };
    case 'COW_ORDER':
      return {
        title: 'Gasless swap order signature',
        subtitle: `${originHost} is requesting an off-chain CoW Protocol swap order`,
      };
    case 'EIP7702_AUTHORIZATION':
      return {
        title: 'EOA code delegation request (EIP-7702)',
        subtitle: `${originHost} wants to delegate smart-contract code execution onto your wallet`,
      };
    case 'CONTRACT_DEPLOYMENT':
      return {
        title: 'Smart contract deployment (CREATE)',
        subtitle: `${originHost} wants to deploy a new smart contract to the network`,
      };
    case 'PROTOCOL_CALL':
      return {
        title: `${decoded.protocolName ?? 'Protocol'} contract interaction`,
        subtitle: `${originHost} is calling ${decoded.functionName ?? 'a decoded protocol action'}`,
      };
    case 'MULTICALL':
      return {
        title: 'Bundled batch request',
        subtitle: `${originHost} is bundling ${decoded.subActions?.length ?? 'multiple'} operations in one call`,
      };
    case 'RAW_ETH_SIGN':
      return {
        title: 'Blind signature request',
        subtitle: `${originHost} is requesting an unformatted 32-byte hash signature`,
      };
    case 'PERSONAL_SIGN':
      return {
        title: 'Message signature request',
        subtitle: `${originHost} is requesting a text signature to verify ownership`,
      };
    case 'SOURCIFY_DECODED':
      return {
        title: 'Verified contract interaction',
        subtitle: `${originHost} is calling ${decoded.functionName ?? 'a verified function'} (decoded via Sourcify)`,
      };
    case 'TYPED_DATA_GENERIC':
      return {
        title: 'Structured data signature',
        subtitle: `${originHost} is requesting an EIP-712 signature with a custom schema`,
      };
    case 'UNKNOWN_CALLDATA':
    default:
      return {
        title: 'Unverified contract request',
        subtitle: `${originHost} is calling a contract function that could not be decoded locally`,
      };
  }
}

const ROUTINE_OR_LIMITATION_FINDING_IDS = new Set([
  'PARTIAL_PROTOCOL_DECODE',
  'PAYABLE_CONTRACT_VALUE',
]);

const PROXY_FINDING_IDS = new Set([
  'EIP1967_PROXY_CONTRACT',
  'EIP1967_BEACON_PROXY',
  'EIP1167_MINIMAL_PROXY',
  'OZ_LEGACY_PROXY_CONTRACT',
  'CUSTOM_IMPL_PROXY_CONTRACT',
]);

const CAUTION_ANOMALY_FINDING_IDS = new Set([
  'FOURBYTE_UNVERIFIED_GUESS',
  'KNOWN_CONTRACT_CHAIN_MISMATCH',
  'UNVERIFIED_NETWORK',
  'SIGNER_CONTEXT_MISMATCH',
  'SIWE_DOMAIN_MISMATCH',
  'TX_CHAIN_MISMATCH',
  'EIP712_CHAIN_MISMATCH',
  'EIP712_MISSING_CHAIN_ID',
  'CROSS_ORIGIN_IFRAME',
  'PERMISSION_ALREADY_EXPIRED',
  'THIRD_PARTY_RECIPIENT',
  'EOA_SPENDER_DETECTED',
  'EXCESSIVE_GAS_FEE',
  'ZERO_ADDRESS_INTERACTION',
  'OPAQUE_CALLDATA',
  'OPAQUE_CALLDATA_WITH_VALUE',
]);

export function countSecurityThreatFindings(findings: RiskFinding[]): number {
  return findings.filter(
    (f) => f.severity !== 'INFO' && !ROUTINE_OR_LIMITATION_FINDING_IDS.has(f.id),
  ).length;
}

export function getFindingBadgeLabel(finding: RiskFinding, locale: Locale = 'en'): string {
  const msg = getMessages(locale);
  if (finding.severity === 'INFO') {
    switch (finding.source) {
      case 'sourcify_abi':
        return locale === 'en'
          ? 'Verified external ABI (Sourcify)'
          : 'ABI externa verificada (Sourcify)';
      case 'rpc_read':
        return locale === 'pt-BR'
          ? 'Leitura RPC on-chain'
          : locale === 'es'
            ? 'Lectura RPC on-chain'
            : 'On-chain RPC read';
      case 'fourbyte_guess':
        return locale === 'pt-BR'
          ? 'Sugestão 4byte não verificada'
          : locale === 'es'
            ? 'Sugerencia 4byte no verificada'
            : 'Unverified 4byte hint';
      case 'local_reputation':
        return locale === 'en' ? 'Local registry' : 'Registro local';
      case 'local_decoder':
      case 'browser_context':
      default:
        return locale === 'pt-BR'
          ? 'Decodificação local'
          : locale === 'es'
            ? 'Decodificación local'
            : 'Local decode';
    }
  }

  const baseSev = msg.severityLabels[finding.severity];
  if (finding.source === 'sourcify_abi') return `${baseSev} · Sourcify ABI`;
  if (finding.source === 'rpc_read') return `${baseSev} · RPC`;
  if (finding.source === 'fourbyte_guess') return `${baseSev} · 4byte`;
  return baseSev;
}

export function localizeNetworkLogEntry(
  entry: NetworkLogEntry,
  locale: Locale = 'en',
): { statusLabel: string; purpose: string; detail?: string } {
  if (locale === 'en') {
    return { statusLabel: entry.status, purpose: entry.purpose, detail: entry.detail };
  }

  const isPt = locale === 'pt-BR';
  const statusMap: Record<NetworkLogEntry['status'], string> = isPt
    ? { ok: 'ok', error: 'erro', skipped: 'ignorado', cached: 'cache' }
    : { ok: 'ok', error: 'error', skipped: 'omitido', cached: 'caché' };

  let purpose = entry.purpose;
  if (purpose === 'Verify allowance network (eth_chainId)') {
    purpose = isPt ? 'Conferir rede da permissão (eth_chainId)' : 'Comprobar red del permiso (eth_chainId)';
  } else if (purpose === 'RPC network unverified. Allowance read skipped.') {
    purpose = isPt ? 'Rede RPC não confirmada. Permissão não consultada.' : 'Red RPC sin confirmar. Permiso sin consultar.';
  } else if (purpose.startsWith('On-chain RPC enrichment disabled')) {
    purpose = isPt
      ? 'Enriquecimento RPC on-chain desativado nos ajustes (0 bytes enviados externamente)'
      : 'Enriquecimiento RPC on-chain desactivado en ajustes (0 bytes enviados externamente)';
  } else if (purpose.startsWith('Sourcify/4byte ABI lookup disabled')) {
    purpose = isPt
      ? 'Consulta externa de ABI (Sourcify/4byte) desativada nos ajustes'
      : 'Consulta externa de ABI (Sourcify/4byte) desactivada en ajustes';
  } else if (purpose.startsWith('No RPC endpoint configured')) {
    purpose = isPt
      ? purpose.replace('No RPC endpoint configured for chainId', 'Nenhum endpoint RPC configurado para chainId')
      : purpose.replace('No RPC endpoint configured for chainId', 'Ningún endpoint RPC configurado para chainId');
  } else if (purpose === 'Validate custom RPC URL') {
    purpose = isPt ? 'Validar URL RPC personalizada' : 'Validar URL RPC personalizada';
  } else if (purpose === 'Read ERC-20 token symbol()') {
    purpose = isPt ? 'Ler symbol() do token ERC-20' : 'Leer symbol() del token ERC-20';
  } else if (purpose === 'Read ERC-20 token decimals()') {
    purpose = isPt ? 'Ler decimals() do token ERC-20' : 'Leer decimals() del token ERC-20';
  } else if (purpose === 'Read current ERC-20 allowance(owner, spender)') {
    purpose = isPt
      ? 'Ler allowance(owner, spender) atual do token ERC-20'
      : 'Leer allowance(owner, spender) actual del token ERC-20';
  } else if (purpose === 'Check if spender is EOA or smart contract (eth_getCode)') {
    purpose = isPt
      ? 'Verificar se o autorizado é carteira comum (EOA) ou contrato (eth_getCode)'
      : 'Verificar si el autorizado es billetera EOA o contrato (eth_getCode)';
  } else if (purpose === 'Check EIP-1967 proxy implementation slot') {
    purpose = isPt
      ? 'Consultar slot de implementação proxy EIP-1967'
      : 'Consultar slot de implementación proxy EIP-1967';
  } else if (purpose === 'Check target bytecode for EIP-1167 minimal proxy clone') {
    purpose = isPt
      ? 'Verificar bytecode do contrato para clone mínimo EIP-1167'
      : 'Verificar bytecode del contrato para clon mínimo EIP-1167';
  } else if (purpose === 'Check EIP-1967 beacon proxy slot') {
    purpose = isPt
      ? 'Consultar slot de proxy beacon EIP-1967'
      : 'Consultar slot de proxy beacon EIP-1967';
  } else if (purpose === 'Resolve implementation() from EIP-1967 beacon contract') {
    purpose = isPt
      ? 'Resolver implementation() no contrato beacon EIP-1967'
      : 'Resolver implementation() en el contrato beacon EIP-1967';
  } else if (purpose === 'Check legacy ZeppelinOS proxy implementation slot') {
    purpose = isPt
      ? 'Consultar slot legado de implementação proxy ZeppelinOS'
      : 'Consultar slot heredado de implementación proxy ZeppelinOS';
  } else if (purpose === 'Check public implementation() proxy getter') {
    purpose = isPt
      ? 'Consultar getter público implementation() do proxy'
      : 'Consultar getter público implementation() del proxy';
  } else if (purpose.startsWith('Fetch verified contract ABI from Sourcify')) {
    purpose = isPt
      ? purpose.replace('Fetch verified contract ABI from Sourcify v2', 'Consultar ABI verificada no Sourcify v2')
      : purpose.replace('Fetch verified contract ABI from Sourcify v2', 'Consultar ABI verificada en Sourcify v2');
  } else if (purpose.startsWith('Query 4byte')) {
    purpose = isPt
      ? 'Consultar assinatura pública de 4 bytes (não verificada)'
      : 'Consultar firma pública de 4 bytes (no verificada)';
  } else if (purpose.includes('session cache')) {
    purpose = isPt
      ? 'Reutilizar ABI verificada do cache em memória desta sessão'
      : 'Reutilizar ABI verificada de la caché en memoria de esta sesión';
  }

  let detail = entry.detail;
  if (detail) {
    detail = detail === 'Invalid RPC result'
      ? (isPt ? 'Resultado RPC inválido' : 'Resultado RPC no válido')
      : localizeRpcError(detail, locale);
  }

  return { statusLabel: statusMap[entry.status] ?? entry.status, purpose, detail };
}

type ReviewHeadlineTone =
  | 'CRITICAL'
  | 'CONTRACT_DEPLOYMENT'
  | 'FOURBYTE_UNVERIFIED'
  | 'CAUTION_ANOMALY'
  | 'RECOGNIZED_PROXY_OR_PERMIT_REVIEW'
  | 'ANALYZED_PARTIAL_CLEAN'
  | 'UNVERIFIED_FALLBACK';

function classifyReviewNeededTone(result: InspectionResult): ReviewHeadlineTone {
  const { findings, decoded, assessment } = result;
  if (findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH')) {
    return 'CRITICAL';
  }
  if (findings.some((f) => f.id === 'CONTRACT_DEPLOYMENT') || decoded.kind === 'CONTRACT_DEPLOYMENT') {
    return 'CONTRACT_DEPLOYMENT';
  }
  if (
    findings.some((f) => f.id === 'FOURBYTE_UNVERIFIED_GUESS') ||
    decoded.abiSource === 'fourbyte_unverified'
  ) {
    return 'FOURBYTE_UNVERIFIED';
  }
  if (findings.some((f) => CAUTION_ANOMALY_FINDING_IDS.has(f.id))) {
    return 'CAUTION_ANOMALY';
  }
  const proxyFindings = findings.filter((f) => PROXY_FINDING_IDS.has(f.id) && f.severity !== 'INFO');
  if (proxyFindings.some((f) => !f.details?.isRecognizedProxyContract)) {
    return 'CAUTION_ANOMALY';
  }
  if (proxyFindings.length > 0 || findings.some((f) => f.id === 'GASLESS_PERMIT')) {
    return 'RECOGNIZED_PROXY_OR_PERMIT_REVIEW';
  }
  const hasMeaningfulAnalysis =
    decoded.kind !== 'UNKNOWN_CALLDATA' &&
    decoded.kind !== 'TYPED_DATA_GENERIC' &&
    assessment?.confidence.classification !== 'UNVERIFIED_CALL';
  return hasMeaningfulAnalysis ? 'ANALYZED_PARTIAL_CLEAN' : 'UNVERIFIED_FALLBACK';
}

export function getLocalizedImpactHeadline(
  result: InspectionResult,
  _riskCount: number,
  locale: Locale = 'en',
): string {
  const hasCriticalThreat =
    result.findings.some(
      (f) =>
        f.severity === 'CRITICAL' ||
        f.id === 'SEAPORT_ZERO_CONSIDERATION_DRAIN' ||
        f.id === 'BLUR_ZERO_PRICE_DRAIN' ||
        f.id === 'COW_ZERO_BUY_DRAIN' ||
        f.id === 'RAW_ETH_SIGN' ||
        f.id === 'EIP7702_EOA_DELEGATION',
    );
  const isRecognizedBroadPermit =
    !hasCriticalThreat &&
    result.decoded.kind === 'EIP2612_PERMIT' &&
    Boolean(result.decoded.isUnlimited) &&
    result.assessment?.counterparty.classification === 'RECOGNIZED_PROTOCOL_ROLE';
  const isPartialNotice = result.assessment?.confidence.classification === 'PARTIAL_DECODE';
  const reviewTone = result.verdict === 'REVIEW_NEEDED' ? classifyReviewNeededTone(result) : null;

  if (locale === 'pt-BR') {
    switch (result.verdict) {
      case 'KNOWN_MALICIOUS':
        return 'Provável golpe · Indicador malicioso conhecido detectado';
      case 'HIGH_RISK':
        if (hasCriticalThreat) {
          return 'Risco crítico detectado · Pode drenar ativos ou delegar controle';
        }
        return isRecognizedBroadPermit
          ? 'Alto risco · Permissão ilimitada contínua a protocolo reconhecido'
          : 'Alto risco detectado · Acesso amplo ou não verificado aos ativos';
      case 'PERMISSION_NOTICE':
        return isPartialNotice
          ? 'Aviso de permissão · Protocolo reconhecido · Análise parcial da troca'
          : 'Aviso de permissão · Protocolo reconhecido · Decodificado estaticamente';
      case 'REVIEW_NEEDED':
        switch (reviewTone) {
          case 'CRITICAL':
            return 'Alto risco detectado · Exige revisão antes de confirmar';
          case 'CONTRACT_DEPLOYMENT':
            return 'Criação de contrato · Código do construtor não pode ser verificado estaticamente';
          case 'FOURBYTE_UNVERIFIED':
            return 'Assinatura não verificada · Correspondência apenas em diretório 4byte';
          case 'CAUTION_ANOMALY':
            return 'Atenção recomendada · Detalhes não verificados ou incomuns exigem conferência';
          case 'RECOGNIZED_PROXY_OR_PERMIT_REVIEW':
            return 'Confira os detalhes do pedido antes de prosseguir';
          case 'ANALYZED_PARTIAL_CLEAN':
            return 'Nenhum indicador de alto risco nas partes analisadas';
          case 'UNVERIFIED_FALLBACK':
          default:
            return 'Não foi possível confirmar tudo · Revise os detalhes não verificados';
        }
      case 'UNANALYZED':
        return 'Não foi possível verificar · Ação ou assinatura não reconhecida';
      case 'UNDERSTOOD':
      default:
        return 'Nenhum indicador de alto risco · Ação decodificada consistente';
    }
  }

  if (locale === 'es') {
    switch (result.verdict) {
      case 'KNOWN_MALICIOUS':
        return 'Posible peligro · Indicador malicioso conocido detectado';
      case 'HIGH_RISK':
        if (hasCriticalThreat) {
          return 'Riesgo crítico detectado · Puede drenar activos o delegar control';
        }
        return isRecognizedBroadPermit
          ? 'Alto riesgo · Permiso ilimitado continuo a protocolo reconocido'
          : 'Alto riesgo detectado · Acceso amplio o no verificado a los activos';
      case 'PERMISSION_NOTICE':
        return isPartialNotice
          ? 'Aviso de permiso · Protocolo reconocido · Análisis parcial del swap'
          : 'Aviso de permiso · Protocolo reconocido · Decodificado estáticamente';
      case 'REVIEW_NEEDED':
        switch (reviewTone) {
          case 'CRITICAL':
            return 'Alto riesgo detectado · Requiere revisión antes de confirmar';
          case 'CONTRACT_DEPLOYMENT':
            return 'Creación de contrato · El código del constructor no se puede verificar estáticamente';
          case 'FOURBYTE_UNVERIFIED':
            return 'Función no verificada · Solo coincide con directorio público 4byte';
          case 'CAUTION_ANOMALY':
            return 'Precaución recomendada · Detalles no verificados o inusuales requieren revisión';
          case 'RECOGNIZED_PROXY_OR_PERMIT_REVIEW':
            return 'Comprueba los detalles de la solicitud antes de continuar';
          case 'ANALYZED_PARTIAL_CLEAN':
            return 'Sin indicadores de alto riesgo en las partes analizadas';
          case 'UNVERIFIED_FALLBACK':
          default:
            return 'No se pudo confirmar por completo · Revisa los detalles no verificados';
        }
      case 'UNANALYZED':
        return 'No se pudo verificar · Acción o firma no reconocida';
      case 'UNDERSTOOD':
      default:
        return 'Sin indicadores de alto riesgo · La acción decodificada es coherente';
    }
  }

  switch (result.verdict) {
    case 'KNOWN_MALICIOUS':
      return 'Likely dangerous · Known malicious indicator detected';
    case 'HIGH_RISK':
      if (hasCriticalThreat) {
        return 'Critical risk detected · Request can drain assets or delegate control';
      }
      return isRecognizedBroadPermit
        ? 'High risk · Broad persistent permit to recognized protocol'
        : 'High risk detected · Broad or unverified asset access requested';
    case 'PERMISSION_NOTICE':
      return isPartialNotice
        ? 'Permission notice · Recognized protocol · Partial swap analysis'
        : 'Permission notice · Recognized protocol · Decoded statically';
    case 'REVIEW_NEEDED':
      switch (reviewTone) {
        case 'CRITICAL':
          return 'High risk detected · Careful review required before confirming';
        case 'CONTRACT_DEPLOYMENT':
          return 'Contract creation · Constructor code cannot be verified statically';
        case 'FOURBYTE_UNVERIFIED':
          return 'Unverified function guess · Matches public 4byte directory only';
        case 'CAUTION_ANOMALY':
          return 'Caution advised · Unverified or unusual details require checking';
        case 'RECOGNIZED_PROXY_OR_PERMIT_REVIEW':
          return 'Review the request details before proceeding';
        case 'ANALYZED_PARTIAL_CLEAN':
          return 'No high-risk indicators detected in the analyzed portions';
        case 'UNVERIFIED_FALLBACK':
        default:
          return 'Cannot confirm full intent · Review unverified details carefully';
      }
    case 'UNANALYZED':
      return 'Cannot verify intent · Unrecognized contract action or signature';
    case 'UNDERSTOOD':
    default:
      return 'No high-risk indicators detected · Decoded action looks consistent';
  }
}

export function localizeFinding(
  finding: RiskFinding,
  locale: Locale = 'en',
): { title: string; explanation: string } {
  if (locale === 'en') {
    return { title: finding.title, explanation: finding.explanation };
  }

  if (finding.id === 'CLOSED_BETA_SEPOLIA_ONLY_POLICY') {
    return locale === 'pt-BR'
      ? { title: 'Fora do escopo do beta Sepolia',
          explanation: 'Solicitação bloqueada. A carteira e a solicitação devem estar vinculadas à Sepolia. Outras redes e assinaturas sem rede definida não são compatíveis. A restrição vale apenas para solicitações interceptadas pelo Approval Lens.' }
      : { title: 'Fuera del alcance de la beta de Sepolia',
          explanation: 'Solicitud bloqueada. La cartera y la solicitud deben estar vinculadas a Sepolia. No se admiten otras redes ni firmas sin red definida. La restricción solo se aplica a solicitudes interceptadas por Approval Lens.' };
  }

  const d = {...finding.details};
  if (typeof d.ethAmount==='string') d.ethAmount=d.ethAmount.replace(/(\d)\.(\d)/,'$1,$2');
  if (finding.id==='INCOMPLETE_SIGNATURE_TRANSFER') return locale==='pt-BR'
    ? {title:'Lote SignatureTransfer incompleto',explanation:'Alguns itens ou campos obrigatórios não puderam ser verificados.'}
    : {title:'Lote SignatureTransfer incompleto',explanation:'No se pudieron verificar algunos elementos o campos obligatorios.'};
  if (finding.id==='ETHFLOW_VALUE') return locale==='pt-BR'
    ? {title:'Valor de ETH divergente',explanation:'O ETH anexado difere da soma da venda e da taxa.'}
    : {title:'Importe de ETH distinto',explanation:'El ETH adjunto difiere de la suma de la venta y la comisión.'};
  if (finding.id==='ETHFLOW_ZERO') return locale==='pt-BR'
    ? {title:'Compra mínima de zero',explanation:'A ordem não exige um valor mínimo de compra.'}
    : {title:'Compra mínima de cero',explanation:'La orden no exige un importe mínimo de compra.'};
  if (finding.id==='PARTIAL_PROTOCOL_DECODE' && d.functionName==='CoWSwapEthFlow.createOrder') return locale==='pt-BR'
    ? {title:'Ordem de ETH na CoW Swap',explanation:'ABI local da Ethereum. A execução da ordem não foi simulada.'}
    : {title:'Orden de ETH en CoW Swap',explanation:'ABI local de Ethereum. No se simuló la ejecución de la orden.'};
  if (finding.id === 'PARTIAL_PROTOCOL_DECODE' && d.functionName === 'stETH.submit(address)') {
    return locale === 'pt-BR'
      ? { title: 'Pedido de staking na Lido', explanation: 'ABI local da Ethereum. A lógica do proxy pode mudar. A quantidade de stETH não foi simulada.' }
      : { title: 'Solicitud de staking en Lido', explanation: 'ABI local de Ethereum. La lógica del proxy puede cambiar. No se simuló la cantidad de stETH.' };
  }

  if (locale === 'pt-BR') {
    switch (finding.id) {
      case 'KNOWN_MALICIOUS_ORIGIN':
        return {
          title: `Origem maliciosa conhecida: ${d.domain ?? ''}`.trim(),
          explanation: `Este domínio (${d.origin ?? d.domain ?? 'desconhecido'}) consta na lista local de inteligência contra phishing.`,
        };
      case 'CROSS_ORIGIN_IFRAME':
        return {
          title: 'Solicitação iniciada por um iframe de outra origem',
          explanation: `Um quadro embutido (${d.frameOrigin ?? '?'}) disparou a assinatura dentro da página principal (${d.topLevelOrigin ?? '?'}). Confirme se você confia em ambos.`,
        };
      case 'EIP712_CHAIN_MISMATCH':
        return {
          title: 'Chain ID da assinatura diferente da rede ativa da carteira',
          explanation: `Sua carteira está na rede ${d.activeChainId ?? '?'}, mas a mensagem assinada especifica a rede ${d.domainChainId ?? '?'}. Golpistas pedem aprovações na Mainnet enquanto você acha que está em uma testnet.`,
        };
      case 'KNOWN_MALICIOUS_ADDRESS':
        return {
          title: finding.title.replace(/^Malicious /, 'Endereço malicioso — '),
          explanation: `Endereço (${shortAddr(String(d.address ?? ''))}) marcado na base local de ameaças por drenagem de ativos.`,
        };
      case 'KNOWN_CONTRACT_LABEL': {
        const cRole = String(d.contractRole ?? '');
        const cName = String(d.name ?? '');
        const cDec = d.decimals !== null && d.decimals !== undefined ? ` (${d.decimals} decimais)` : '';
        let desc = `Contrato reconhecido no registro local desta rede: ${cName}. Reconhecimento local não substitui verificação de permissões.`;
        if (cRole === 'canonical_token') {
          desc = `Contrato oficial do token ${d.symbol ?? cName}${cDec} reconhecido localmente nesta rede.`;
        } else if (cRole === 'lending_pool') {
          desc = `Contrato de pool/gateway de empréstimo reconhecido localmente (${cName}).`;
        } else if (cRole === 'dex_router') {
          desc = `Roteador DEX reconhecido localmente (${cName}) para execução de swaps.`;
        } else if (cRole === 'permit2_escrow') {
          desc = 'Contrato canônico Uniswap Permit2. A função approve concede permissão on-chain ao autorizado.';
        } else if (cRole === 'settlement_relayer') {
          desc = `Contrato relayer/liquidação reconhecido localmente (${cName}). Confira sempre os valores e permissões concedidas.`;
        } else if (cRole === 'liquid_staking') {
          desc = `Contrato oficial de liquid staking reconhecido localmente (${cName}).`;
        } else if (cRole === 'relay_depository') {
          desc = 'Contrato de depósito na rede de origem. O reconhecimento não confirma a entrega.';
        } else if (cRole === 'bridge_inbox') {
          desc = `Contrato oficial de ponte cross-chain reconhecido localmente (${cName}).`;
        }
        return {
          title: `Contrato reconhecido: ${cName}`.trim(),
          explanation: desc,
        };
      }
      case 'RAW_ETH_SIGN':
        return {
          title: 'Assinatura às cegas perigosa (eth_sign)',
          explanation:
            'eth_sign assina um hash opaco de 32 bytes sem estrutura legível. dApps modernos legítimos quase nunca exigem eth_sign porque ele pode autorizar transações arbitrárias.',
        };
      case 'MULTICALL_HIDDEN_UNLIMITED_APPROVAL': {
        const isPermit2 = d.allowanceScope === 'time_bounded_permit2';
        return isPermit2
          ? {
              title: 'Permissão Permit2 ILIMITADA em lote',
              explanation: `Concede a ${shortAddr(String(d.spender ?? ''))} permissão Permit2 (uint160 máx) dentro desta sequência em lote. Limite de expiração definido na etapa Permit2.`,
            }
          : {
              title: 'Aprovação ERC-20 ILIMITADA em lote',
              explanation: `Concede a ${shortAddr(String(d.spender ?? ''))} permissão para gastar todo o seu saldo deste token até que seja revogada (parte desta operação em lote).`,
            };
      }
      case 'UNLIMITED_ERC20_APPROVAL':
        return d.allowanceScope === 'time_bounded_permit2'
          ? {
              title: 'Permissão Permit2 ILIMITADA solicitada',
              explanation: `Concede a ${shortAddr(String(d.spender ?? ''))} permissão Permit2 até o limite máximo uint160 com prazo de expiração definido.`,
            }
          : {
              title: 'Aprovação ILIMITADA de token ERC-20 solicitada',
              explanation: `Concede a ${shortAddr(String(d.spender ?? ''))} permissão contínua para gastar todo o seu saldo atual e futuro deste token até que você revogue.`,
            };
      case 'PARTIAL_PROTOCOL_DECODE': {
        const unsup = d.unsupportedCommands ? ` Comandos não suportados/parciais: ${String(d.unsupportedCommands)}.` : '';
        return {
          title: `Execução no ${String(d.protocol ?? 'Protocolo')} verificada apenas estaticamente`,
          explanation: unsup
            ? `Seletor ${String(d.selector ?? '')} reconhecido.${unsup} Efeitos não simulados.`
            : 'Análise estática parcial. Os efeitos da execução não foram simulados.',
        };
      }
      case 'SIGNER_CONTEXT_MISMATCH':
        return {
          title: 'Endereço assinante difere da conta ativa detectada',
          explanation: `A solicitação especifica ${shortAddr(String(d.explicitSigner ?? ''))}, enquanto a sessão ativa detectada aponta para ${shortAddr(String(d.activeAccount ?? ''))}. Confira a conta selecionada na carteira.`,
        };
      case 'NFT_APPROVAL_FOR_ALL':
        return {
          title: 'Aprovação total da coleção de NFTs (setApprovalForAll)',
          explanation: `Permite que ${shortAddr(String(d.operator ?? ''))} transfira TODOS os NFTs que você possui na coleção ${shortAddr(String(d.collection ?? ''))} sem pedir nova confirmação.`,
        };
      case 'GASLESS_PERMIT_UNLIMITED': {
        const sp = d.spenderName
          ? `${String(d.spenderName)} (${shortAddr(String(d.spender ?? ''))})`
          : shortAddr(String(d.spender ?? ''));
        const dl = d.formattedSigDeadline ? ` Pode ser enviada on-chain até ${formatDeadline(String(d.sigDeadline), locale)}; após enviada, a permissão NÃO expira nessa data e permanece até ser alterada ou revogada.` : '';
        const legit = d.isRecognizedSpender
          ? ` O alto risco reflete o acesso ilimitado e contínuo (incluindo saldos futuros), não evidência de que ${String(d.spenderName ?? 'o protocolo')} seja malicioso.`
          : '';
        return {
          title: 'Permit EIP-2612 sem gás autoriza permissão ILIMITADA contínua',
          explanation: `Assinatura off-chain que pode ser enviada on-chain para conceder a ${sp} permissão ERC-20 ILIMITADA sobre saldos atuais e futuros.${dl}${legit}`,
        };
      }
      case 'GASLESS_PERMIT': {
        const sp = d.spenderName
          ? `${String(d.spenderName)} (${shortAddr(String(d.spender ?? ''))})`
          : shortAddr(String(d.spender ?? ''));
        const dl = d.formattedSigDeadline
          ? ` Pode ser enviada on-chain até ${formatDeadline(String(d.sigDeadline), locale)}; após enviada, a permissão resultante não expira automaticamente nesse prazo.`
          : '';
        return {
          title: 'Permit EIP-2612 sem gás autoriza limite de gasto de tokens',
          explanation: `Assinatura off-chain que pode autorizar ${sp} até o limite permitido sem pagar gás agora.${dl}`,
        };
      }
      case 'PERMIT2_UNLIMITED': {
        const oneTime = Boolean(d.isOneTimeTransfer);
        return {
          title: oneTime
            ? 'Permit2 SignatureTransfer único autoriza transferência ILIMITADA'
            : 'Assinatura Permit2 sem gás concede permissão ILIMITADA',
          explanation: oneTime
            ? `Autorização única vinculada a nonce permitindo que ${shortAddr(String(d.spender ?? ''))} retire tokens via Permit2 (não cria permissão contínua).`
            : `Assinatura Permit2 AllowanceTransfer permitindo que ${shortAddr(String(d.spender ?? ''))} retire tokens já aprovados no Uniswap Permit2 dentro da validade configurada.`,
        };
      }
      case 'PERMIT2_SIGNATURE': {
        const oneTime = Boolean(d.isOneTimeTransfer);
        return {
          title:
            finding.title.includes('BATCH')
              ? 'Permissão Permit2 em LOTE para múltiplos tokens'
              : oneTime
                ? 'Permit2 SignatureTransfer autoriza transferência única de tokens'
                : 'Assinatura Permit2 sem gás concede permissão de gasto',
          explanation: oneTime
            ? `Autorização única vinculada a nonce permitindo que ${shortAddr(String(d.spender ?? ''))} retire o valor permitido via Uniswap Permit2 (sem permissão contínua).`
            : `Permite que ${shortAddr(String(d.spender ?? ''))} retire tokens via Uniswap Permit2 dentro do limite e prazo de expiração da permissão.`,
        };
      }
      case 'SEAPORT_ZERO_CONSIDERATION_DRAIN':
        return {
          title: 'Ordem Seaport entrega seus ativos em troca de 0 pagamento',
          explanation:
            'Sua carteira oferece NFT(s) ou token(s), enquanto o valor pago de volta ao seu endereço é 0. Padrão clássico de golpe phishing Seaport.',
        };
      case 'SEAPORT_ORDER_SIGNATURE':
        return {
          title: 'Ordem off-chain de marketplace NFT (Seaport)',
          explanation:
            'Assinar uma ordem Seaport pode listar ou transferir seus NFTs pelo valor especificado no payload. Confira os itens recebidos com atenção.',
        };
      case 'BLUR_ZERO_PRICE_DRAIN':
        return {
          title: 'Ordem de venda Blur lista NFT por preço 0 (ou irrisório)',
          explanation:
            'Esta assinatura lista seu NFT por 0 (ou <= 1000 wei), permitindo que um atacante o capture praticamente de graça.',
        };
      case 'BLUR_BULK_ROOT_SIGNATURE':
        return {
          title: 'Raiz Merkle em lote da Blur oculta preços individuais',
          explanation:
            'Uma assinatura Root da Blur autoriza várias listagens de NFTs de uma só vez. Os preços individuais ficam ocultos no hash da raiz.',
        };
      case 'BLUR_ORDER_SIGNATURE':
        return {
          title: 'Ordem off-chain de marketplace NFT (Blur)',
          explanation:
            'Autoriza transferências de NFTs ou lances conforme os parâmetros assinados. Confira a coleção e o preço.',
        };
      case 'COW_ZERO_BUY_DRAIN':
        return {
          title: 'Ordem CoW Protocol vende seus tokens por 0 retorno',
          explanation:
            'Esta assinatura GPv2Order autoriza vender seus tokens exigindo 0 em troca — permitindo drenagem gratuita.',
        };
      case 'COW_THIRD_PARTY_RECEIVER':
        return {
          title: 'Retorno do swap CoW enviado para outra carteira',
          explanation: `Os tokens comprados serão enviados para ${shortAddr(String(d.receiver ?? ''))} em vez da sua carteira. Confirme se esse endereço é seu.`,
        };
      case 'COW_INTENT_ORDER':
        return {
          title: 'Ordem off-chain de swap CoW Protocol (GPv2Order)',
          explanation:
            'Autoriza solvers da CoW Protocol a trocar seus tokens aprovados pelo valor mínimo especificado antes do vencimento.',
        };
      case 'OZ_LEGACY_PROXY_CONTRACT':
      case 'CUSTOM_IMPL_PROXY_CONTRACT': {
        const subj = d.isTokenContractProxy
          ? `O contrato do token ${d.proxySymbol ?? 'ERC-20'} (${shortAddr(String(d.proxyAddress ?? ''))})`
          : d.proxyContractName
            ? `O contrato ${d.proxyContractName} (${shortAddr(String(d.proxyAddress ?? ''))})`
            : `O contrato chamado (${shortAddr(String(d.proxyAddress ?? ''))})`;
        const clarify = d.isTokenContractProxy
          ? ` Este proxy pertence ao próprio contrato do token, não ao autorizado ${d.spenderName ?? shortAddr(String(d.spender ?? ''))}.`
          : '';
        return {
          title: `${subj} usa um proxy atualizável`,
          explanation: `Delega execução para a implementação ${shortAddr(String(d.implementation ?? ''))}.${clarify} Contratos proxy podem mudar de lógica se atualizados pelo admin ou governança.`,
        };
      }
      case 'OPAQUE_CALLDATA_WITH_VALUE':
        return {
          title: `Chamada não verificada também envia ${d.ethAmount ?? 'ETH'}`,
          explanation: `Invoca o seletor desconhecido ${d.selector ?? ''} e envia ${d.ethAmount ?? 'ETH'} da sua carteira. Efeitos desconhecidos. Confira o destino e o valor.`,
        };
      case 'PAYABLE_CONTRACT_VALUE':
        return {
          title: `Chamada de contrato envia ${d.ethAmount ?? 'ETH'} junto`,
          explanation: `Além de executar o contrato, esta transação transfere ${d.ethAmount ?? 'ETH'} da sua carteira para ${shortAddr(String(d.target ?? ''))}.`,
        };
      case 'KNOWN_CONTRACT_CHAIN_MISMATCH':
        return {
          title: `Contrato não verificado na rede ${d.activeChainId ?? '?'}: endereço corresponde a ${d.expectedName ?? 'contrato'} da rede ${d.expectedChains ?? '?'}`,
          explanation: `O endereço ${shortAddr(String(d.address ?? ''))} pertence a ${d.expectedName ?? 'outro contrato'} na rede ${d.expectedChains ?? '?'}, NÃO na rede ${d.activeChainId ?? '?'}. O selo local de confiança e os decimais foram retidos.`,
        };
      case 'EIP7702_EOA_DELEGATION':
        return {
          title: 'Delegação de código na carteira EOA solicitada (EIP-7702)',
          explanation: `Delega autoridade de execução de contrato inteligente diretamente sobre sua carteira (${shortAddr(String(d.delegate ?? ''))}). Uma implementação maliciosa pode drenar todo seu ETH, tokens ERC-20 e NFTs.`,
        };
      case 'EIP7702_CROSS_CHAIN_ZERO_ID':
        return {
          title: 'Delegação EIP-7702 curinga entre todas as redes (chainId = 0)',
          explanation:
            'Especifica chainId = 0, tornando a delegação de código da sua carteira reproduzível em TODAS as redes EVM simultaneamente (Ethereum Mainnet, Base, Arbitrum, Optimism, Polygon e testnets).',
        };
      case 'PERMISSION_ALREADY_EXPIRED':
        return {
          title: `O prazo desta permissão/assinatura já expirou (${formatDeadline(String(d.deadline), locale)})`,
          explanation:
            'O carimbo de tempo informado já está no passado segundo o relógio do seu sistema. Contratos padrão rejeitam assinaturas expiradas on-chain, mas permissões de alto risco continuam sinalizadas.',
        };
      case 'OPAQUE_CALLDATA':
        return {
          title: 'Não foi possível verificar a chamada',
          explanation: `O seletor ${d.selector ?? '(nenhum)'}, por si só, não confirma o efeito desta chamada.${d.inBatch?' Esta chamada faz parte de um lote.':''}`,
        };
      case 'EOA_SPENDER_DETECTED':
        return {
          title: 'O gastador é uma carteira comum (EOA), não um contrato inteligente',
          explanation: `O endereço ${shortAddr(String(d.spender ?? ''))} não possui código de contrato implantado. Protocolos DeFi legítimos usam contratos inteligentes — aprovar uma EOA é um forte sinal de golpe.`,
        };
      case 'EIP1967_BEACON_PROXY': {
        const subj = d.isTokenContractProxy
          ? `O contrato do token ${d.proxySymbol ?? 'ERC-20'} (${shortAddr(String(d.proxyAddress ?? ''))})`
          : d.proxyContractName
            ? `O contrato ${d.proxyContractName} (${shortAddr(String(d.proxyAddress ?? ''))})`
            : `O contrato chamado (${shortAddr(String(d.proxyAddress ?? ''))})`;
        const clarify = d.isTokenContractProxy
          ? ` Este proxy pertence ao token, não ao autorizado ${d.spenderName ?? shortAddr(String(d.spender ?? ''))}.`
          : '';
        return {
          title: `${subj} usa um proxy atualizável EIP-1967 Beacon`,
          explanation: `O contrato beacon ${shortAddr(String(d.beacon ?? ''))} aponta para a implementação ${shortAddr(String(d.implementation ?? ''))}.${clarify} O administrador pode alterar a lógica dos proxies conectados.`,
        };
      }
      case 'EIP1167_MINIMAL_PROXY': {
        const subj = d.proxyContractName
          ? `O contrato ${d.proxyContractName} (${shortAddr(String(d.proxyAddress ?? ''))})`
          : `O contrato chamado (${shortAddr(String(d.proxyAddress ?? ''))})`;
        return {
          title: `${subj} é um clone mínimo EIP-1167`,
          explanation: `Delega chamadas para a implementação mestre ${shortAddr(String(d.implementation ?? ''))}.`,
        };
      }
      case 'EIP1967_PROXY_CONTRACT': {
        const subj = d.isTokenContractProxy
          ? `O contrato do token ${d.proxySymbol ?? 'ERC-20'} (${shortAddr(String(d.proxyAddress ?? ''))})`
          : d.proxyContractName
            ? `O contrato ${d.proxyContractName} (${shortAddr(String(d.proxyAddress ?? ''))})`
            : `O contrato chamado (${shortAddr(String(d.proxyAddress ?? ''))})`;
        const clarify = d.isTokenContractProxy
          ? ` Este proxy pertence ao próprio token, não ao autorizado ${d.spenderName ?? shortAddr(String(d.spender ?? ''))}.`
          : '';
        return {
          title: `${subj} usa um proxy atualizável EIP-1967`,
          explanation: `A implementação atual resolve para ${shortAddr(String(d.implementation ?? ''))}.${clarify} Contratos proxy podem mudar de comportamento se o admin atualizar a implementação.`,
        };
      }
      case 'UNVERIFIED_NETWORK':
        return {
          title: 'Rede fora da matriz principal verificada',
          explanation: 'Esta rede não consta na lista principal de contratos locais verificados; identidades de protocolos dependem apenas de decodificação genérica.',
        };
      case 'TX_CHAIN_MISMATCH':
        return {
          title: 'Chain ID da transação difere da rede ativa da carteira',
          explanation: 'O campo chainId explícito da transação não coincide com a rede ativa reportada pela carteira.',
        };
      case 'EIP712_MISSING_CHAIN_ID':
        return {
          title: 'Assinatura EIP-712 não vincula chainId no domínio',
          explanation: 'Sem chainId no domínio EIP-712, a assinatura pode ser reutilizada em outras redes onde o mesmo contrato exista.',
        };
      case 'SIWE_DOMAIN_MISMATCH':
        return {
          title: 'Domínio de login SIWE difere do site atual',
          explanation: 'A mensagem Sign-In with Ethereum declara um domínio diferente da origem verificada pelo navegador — forte indício de phishing.',
        };
      case 'EXCESSIVE_GAS_FEE':
        return {
          title: 'Teto de taxa de gás anormalmente alto na transação',
          explanation: 'Os parâmetros de gás enviados pelo site definem um custo máximo incomumente elevado. Confira a taxa na carteira.',
        };
      case 'REVOKING_FLAGGED_SPENDER':
        return {
          title: 'Revogação segura de endereço sinalizado (definindo limite como 0)',
          explanation: 'Esta transação remove (zera) a permissão anterior concedida a um endereço marcado na base de ameaças.',
        };
      case 'ZERO_ADDRESS_INTERACTION':
        return {
          title: 'Solicitação aponta explicitamente para o endereço zero (0x0000…0000)',
          explanation: 'O payload original definiu 0x0000…0000 como alvo ou destinatário. Ativos enviados ao endereço zero são queimados permanentemente.',
        };
      case 'CONTRACT_DEPLOYMENT':
        return {
          title: 'Implantação de novo contrato inteligente (CREATE)',
          explanation: 'Esta transação implanta novo bytecode on-chain. O código do construtor não é auditado nem simulado estaticamente.',
        };
      case 'THIRD_PARTY_RECIPIENT':
        return {
          title: 'Destinatário da operação difere da sua carteira',
          explanation: `Os ativos de saída são direcionados para ${shortAddr(String(d.recipient ?? ''))} em vez da sua própria conta (${shortAddr(String(d.owner ?? ''))}).`,
        };
      case 'SOURCIFY_VERIFIED_DECODE':
        return {
          title: 'ABI do contrato verificada via Sourcify',
          explanation: `Função ${d.functionSignature ?? ''} decodificada a partir do código-fonte verificado no Sourcify v2.`,
        };
      case 'SOURCIFY_CUSTOM_FUNCTION_REVIEW':
        return {
          title: 'Chamada de função personalizada requer revisão',
          explanation:
            'O nome da função e os parâmetros foram verificados via Sourcify, mas a lógica interna do contrato ainda pode movimentar ativos depositados.',
        };
      case 'FOURBYTE_UNVERIFIED_GUESS':
        return {
          title: `Correspondência 4-byte não verificada: ${d.signature ?? ''}`.trim(),
          explanation:
            'Seletor encontrado apenas no diretório público 4byte (código-fonte NÃO verificado no Sourcify). Contratos maliciosos podem forjar colisões de seletores de 4 bytes.',
        };
      default:
        return { title: finding.title, explanation: finding.explanation };
    }
  }

  // Español ('es')
  switch (finding.id) {
    case 'KNOWN_MALICIOUS_ORIGIN':
      return {
        title: `Origen malicioso conocido: ${d.domain ?? ''}`.trim(),
        explanation: `Este dominio (${d.origin ?? d.domain ?? 'desconocido'}) figura en la lista local de inteligencia contra phishing.`,
      };
    case 'CROSS_ORIGIN_IFRAME':
      return {
        title: 'Solicitud iniciada desde un iframe de otro origen',
        explanation: `Un marco incrustado (${d.frameOrigin ?? '?'}) activó la firma dentro de la página principal (${d.topLevelOrigin ?? '?'}). Verifica que confíes en ambos orígenes.`,
      };
    case 'EIP712_CHAIN_MISMATCH':
      return {
        title: 'El Chain ID de la firma no coincide con la red activa',
        explanation: `Tu billetera está en la red ${d.activeChainId ?? '?'}, pero el mensaje firmado especifica la red ${d.domainChainId ?? '?'}. Los atacantes suelen pedir permisos en Mainnet mientras crees estar en una testnet.`,
      };
    case 'KNOWN_MALICIOUS_ADDRESS':
      return {
        title: finding.title.replace(/^Malicious /, 'Dirección maliciosa — '),
        explanation: `Dirección (${shortAddr(String(d.address ?? ''))}) marcada en inteligencia local por vaciado de billeteras.`,
      };
    case 'KNOWN_CONTRACT_LABEL': {
      const cRole = String(d.contractRole ?? '');
      const cName = String(d.name ?? '');
      const cDec = d.decimals !== null && d.decimals !== undefined ? ` (${d.decimals} decimales)` : '';
      let desc = `Contrato reconocido en el registro local de esta red: ${cName}. El reconocimiento local no sustituye revisar los permisos.`;
      if (cRole === 'canonical_token') {
        desc = `Contrato oficial del token ${d.symbol ?? cName}${cDec} reconocido localmente en esta red.`;
      } else if (cRole === 'lending_pool') {
        desc = `Contrato de pool/gateway de préstamos reconocido localmente (${cName}).`;
      } else if (cRole === 'dex_router') {
        desc = `Router DEX reconocido localmente (${cName}) para ejecución de swaps.`;
      } else if (cRole === 'permit2_escrow') {
        desc = 'Contrato canónico Uniswap Permit2. La función approve concede un permiso en cadena al autorizado.';
      } else if (cRole === 'settlement_relayer') {
        desc = `Contrato relayer/liquidación reconocido localmente (${cName}). Verifica siempre los montos y permisos otorgados.`;
      } else if (cRole === 'liquid_staking') {
        desc = `Contrato oficial de liquid staking reconocido localmente (${cName}).`;
      } else if (cRole === 'relay_depository') {
        desc = 'Contrato de depósito en la red de origen. El reconocimiento no confirma la entrega.';
      } else if (cRole === 'bridge_inbox') {
        desc = `Contrato oficial de puente cross-chain reconocido localmente (${cName}).`;
      }
      return {
        title: `Contrato reconocido: ${cName}`.trim(),
        explanation: desc,
      };
    }
    case 'RAW_ETH_SIGN':
      return {
        title: 'Firma a ciegas peligrosa (eth_sign)',
        explanation:
          'eth_sign firma un hash opaco de 32 bytes sin estructura legible. Las dApps modernas legítimas rara vez usan eth_sign porque puede autorizar transacciones arbitrarias.',
      };
    case 'MULTICALL_HIDDEN_UNLIMITED_APPROVAL': {
      const isPermit2 = d.allowanceScope === 'time_bounded_permit2';
      return isPermit2
        ? {
            title: 'Permiso Permit2 ILIMITADO incluido en lote',
            explanation: `Otorga a ${shortAddr(String(d.spender ?? ''))} permiso Permit2 (uint160 máx) dentro de esta secuencia por lotes con plazo de expiración definido.`,
          }
        : {
            title: 'Aprobación ERC-20 ILIMITADA incluida en lote',
            explanation: `Otorga a ${shortAddr(String(d.spender ?? ''))} permiso continuo para gastar todo tu saldo de este token hasta que lo revoques (parte de esta operación por lotes).`,
          };
    }
    case 'UNLIMITED_ERC20_APPROVAL':
      return d.allowanceScope === 'time_bounded_permit2'
        ? {
            title: 'Permiso Permit2 ILIMITADO solicitado',
            explanation: `Otorga a ${shortAddr(String(d.spender ?? ''))} permiso Permit2 con límite uint160 y vencimiento temporal.`,
          }
        : {
            title: 'Se solicita aprobación ILIMITADA de token ERC-20',
            explanation: `Otorga a ${shortAddr(String(d.spender ?? ''))} permiso continuo para gastar todo tu saldo actual y futuro hasta que lo revoques.`,
          };
    case 'PARTIAL_PROTOCOL_DECODE': {
      const unsup = d.unsupportedCommands ? ` Comandos no soportados/parciales: ${String(d.unsupportedCommands)}.` : '';
      return {
        title: `Ejecución en ${String(d.protocol ?? 'Protocolo')} verificada solo estáticamente`,
        explanation: unsup
          ? `Selector ${String(d.selector ?? '')} reconocido.${unsup} Los efectos reales no están simulados.`
          : 'Análisis estático parcial. No se simularon los efectos de la ejecución.',
      };
    }
    case 'SIGNER_CONTEXT_MISMATCH':
      return {
        title: 'La dirección firmante difiere de la cuenta activa detectada',
        explanation: `La solicitud especifica ${shortAddr(String(d.explicitSigner ?? ''))}, mientras la sesión activa apunta a ${shortAddr(String(d.activeAccount ?? ''))}. Verifica la cuenta activa en tu billetera.`,
      };
    case 'NFT_APPROVAL_FOR_ALL':
      return {
        title: 'Aprobación total de colección NFT (setApprovalForAll)',
        explanation: `Permite que ${shortAddr(String(d.operator ?? ''))} transfiera TODOS los NFTs que posees en la colección ${shortAddr(String(d.collection ?? ''))} sin pedir confirmación adicional.`,
      };
    case 'GASLESS_PERMIT_UNLIMITED': {
      const sp = d.spenderName
        ? `${String(d.spenderName)} (${shortAddr(String(d.spender ?? ''))})`
        : shortAddr(String(d.spender ?? ''));
      const dl = d.formattedSigDeadline ? ` Puede enviarse on-chain hasta ${formatDeadline(String(d.sigDeadline), locale)}; una vez enviada, el permiso NO vence en esa fecha y persiste hasta cambiarse o revocarse.` : '';
      const legit = d.isRecognizedSpender
        ? ` El alto riesgo refleja el acceso ilimitado y continuo (incluidos saldos futuros), no evidencia de que ${String(d.spenderName ?? 'el protocolo')} sea malicioso.`
        : '';
      return {
        title: 'Permit EIP-2612 sin gas autoriza permiso ILIMITADO continuo',
        explanation: `Firma off-chain que puede enviarse on-chain para otorgar a ${sp} permiso ERC-20 ILIMITADO sobre saldos actuales y futuros.${dl}${legit}`,
      };
    }
    case 'GASLESS_PERMIT': {
      const sp = d.spenderName
        ? `${String(d.spenderName)} (${shortAddr(String(d.spender ?? ''))})`
        : shortAddr(String(d.spender ?? ''));
      const dl = d.formattedSigDeadline
        ? ` Puede enviarse on-chain hasta ${formatDeadline(String(d.sigDeadline), locale)}; una vez enviada, el permiso resultante no vence automáticamente en ese plazo.`
        : '';
      return {
        title: 'Permit EIP-2612 sin gas autoriza límite de gasto de tokens',
        explanation: `Firma off-chain que puede autorizar a ${sp} hasta el límite permitido sin pagar gas ahora.${dl}`,
      };
    }
    case 'PERMIT2_UNLIMITED': {
      const oneTime = Boolean(d.isOneTimeTransfer);
      return {
        title: oneTime
          ? 'Permit2 SignatureTransfer único autoriza transferencia ILIMITADA'
          : 'Firma Permit2 sin gas otorga asignación ILIMITADA',
        explanation: oneTime
          ? `Autorización única vinculada a nonce que permite a ${shortAddr(String(d.spender ?? ''))} retirar tokens vía Permit2 (no otorga permiso continuo).`
          : `Firma Permit2 AllowanceTransfer que permite a ${shortAddr(String(d.spender ?? ''))} retirar tokens aprobados en Uniswap Permit2 dentro del vencimiento configurado.`,
      };
    }
    case 'PERMIT2_SIGNATURE': {
      const oneTime = Boolean(d.isOneTimeTransfer);
      return {
        title:
          finding.title.includes('BATCH')
            ? 'Permiso Permit2 por LOTES para múltiples tokens'
            : oneTime
              ? 'Permit2 SignatureTransfer autoriza transferencia única de tokens'
              : 'Firma Permit2 sin gas otorga permiso de gasto',
        explanation: oneTime
          ? `Autorización única vinculada a nonce que permite a ${shortAddr(String(d.spender ?? ''))} retirar el monto permitido vía Uniswap Permit2 (sin permiso continuo).`
          : `Permite que ${shortAddr(String(d.spender ?? ''))} retire tokens mediante Uniswap Permit2 dentro del límite y plazo de expiración del permiso.`,
      };
    }
    case 'SEAPORT_ZERO_CONSIDERATION_DRAIN':
      return {
        title: 'Orden Seaport entrega activos a cambio de 0 pago',
        explanation:
          'Tu billetera ofrece NFT(s) o token(s), mientras que el pago que regresa a tu dirección es 0. Coincide con un robo phishing clásico en Seaport.',
      };
    case 'SEAPORT_ORDER_SIGNATURE':
      return {
        title: 'Orden off-chain de marketplace NFT (Seaport)',
        explanation:
          'Firmar una orden Seaport puede listar o transferir tus NFTs por la contraprestación indicada. Verifica cuidadosamente lo que recibes.',
      };
    case 'BLUR_ZERO_PRICE_DRAIN':
      return {
        title: 'Orden de venta Blur lista NFT por precio 0 (o polvo)',
        explanation:
          'Firmar esta orden Blur ofrece tu NFT por 0 (o <= 1000 wei), permitiendo que cualquiera se lo lleve prácticamente gratis.',
      };
    case 'BLUR_BULK_ROOT_SIGNATURE':
      return {
        title: 'Raíz Merkle masiva de Blur oculta precios individuales',
        explanation:
          'Una firma Root de Blur autoriza un árbol Merkle completo de órdenes NFT a la vez. Los precios individuales no pueden verificarse solo con el hash.',
      };
    case 'BLUR_ORDER_SIGNATURE':
      return {
        title: 'Orden off-chain de marketplace NFT (Blur)',
        explanation:
          'Firmar una orden Blur autoriza transferencias o pujas de NFTs según los parámetros firmados. Verifica colección y precio.',
      };
    case 'COW_ZERO_BUY_DRAIN':
      return {
        title: 'Orden CoW Protocol vende tus tokens por 0 retorno',
        explanation:
          'Esta firma GPv2Order autoriza vender tus tokens exigiendo 0 a cambio — permitiendo vaciarlos gratis.',
      };
    case 'COW_THIRD_PARTY_RECEIVER':
      return {
        title: 'Salida del swap CoW enviada a otra billetera',
        explanation: `Los tokens comprados se envían a ${shortAddr(String(d.receiver ?? ''))} en lugar de tu billetera. Verifica que controles ese destinatario.`,
      };
    case 'COW_INTENT_ORDER':
      return {
        title: 'Orden off-chain de swap CoW Protocol (GPv2Order)',
        explanation:
          'Autoriza a los solvers de CoW Protocol a intercambiar tus tokens aprobados por al menos el monto mínimo antes del vencimiento.',
      };
    case 'OZ_LEGACY_PROXY_CONTRACT':
    case 'CUSTOM_IMPL_PROXY_CONTRACT': {
      const subj = d.isTokenContractProxy
        ? `El contrato del token ${d.proxySymbol ?? 'ERC-20'} (${shortAddr(String(d.proxyAddress ?? ''))})`
        : d.proxyContractName
          ? `El contrato ${d.proxyContractName} (${shortAddr(String(d.proxyAddress ?? ''))})`
          : `El contrato llamado (${shortAddr(String(d.proxyAddress ?? ''))})`;
      const clarify = d.isTokenContractProxy
        ? ` Este proxy pertenece al propio contrato del token, no al autorizado ${d.spenderName ?? shortAddr(String(d.spender ?? ''))}.`
        : '';
      return {
        title: `${subj} usa un proxy actualizable`,
        explanation: `Delega ejecución a la implementación ${shortAddr(String(d.implementation ?? ''))}.${clarify} Los contratos proxy pueden cambiar de lógica si su admin los actualiza.`,
      };
    }
    case 'OPAQUE_CALLDATA_WITH_VALUE':
      return {
        title: `Llamada no verificada también transfiere ${d.ethAmount ?? 'ETH'}`,
        explanation: `Invoca el selector desconocido ${d.selector ?? ''} y envía ${d.ethAmount ?? 'ETH'} desde tu billetera. Efectos desconocidos. Verifica el destino y el importe.`,
      };
    case 'PAYABLE_CONTRACT_VALUE':
      return {
        title: `Llamada de contrato adjunta ${d.ethAmount ?? 'ETH'}`,
        explanation: `Además de ejecutar el contrato, esta transacción envía ${d.ethAmount ?? 'ETH'} desde tu billetera a ${shortAddr(String(d.target ?? ''))}.`,
      };
    case 'KNOWN_CONTRACT_CHAIN_MISMATCH':
      return {
        title: `Contrato no verificado en la red ${d.activeChainId ?? '?'}: coincide con ${d.expectedName ?? 'contrato'} de la red ${d.expectedChains ?? '?'}`,
        explanation: `La dirección ${shortAddr(String(d.address ?? ''))} está registrada como ${d.expectedName ?? 'otro contrato'} en la red ${d.expectedChains ?? '?'}, NO en la red ${d.activeChainId ?? '?'}. Se retuvo la etiqueta de confianza local.`,
      };
    case 'EIP7702_EOA_DELEGATION':
      return {
        title: 'Se solicita delegación de código en billetera EOA (EIP-7702)',
        explanation: `Delega ejecución de contrato inteligente directamente sobre tu billetera (${shortAddr(String(d.delegate ?? ''))}). Una implementación maliciosa puede vaciar todo tu ETH, tokens ERC-20 y NFTs.`,
      };
    case 'EIP7702_CROSS_CHAIN_ZERO_ID':
      return {
        title: 'Delegación EIP-7702 comodín multired (chainId = 0)',
        explanation:
          'Especifica chainId = 0, haciendo que la delegación de código de tu billetera sea válida y repetible en TODAS las redes EVM simultáneamente (Ethereum Mainnet, Base, Arbitrum, Optimism, Polygon y testnets).',
      };
    case 'PERMISSION_ALREADY_EXPIRED':
      return {
        title: `El vencimiento del permiso/firma ya expiró (${formatDeadline(String(d.deadline), locale)})`,
        explanation:
          'Esta solicitud especifica una fecha en el pasado según el reloj de tu sistema. Los contratos estándar rechazan firmas vencidas on-chain, aunque los riesgos subyacentes siguen marcados.',
      };
    case 'OPAQUE_CALLDATA':
      return {
        title: 'No se pudo verificar la llamada',
        explanation: `El selector ${d.selector ?? '(ninguno)'} por sí solo no confirma el efecto de esta llamada.${d.inBatch?' Esta llamada forma parte de un lote.':''}`,
      };
    case 'EOA_SPENDER_DETECTED':
      return {
        title: 'El autorizado es una billetera personal (EOA), no un contrato inteligente',
        explanation: `La dirección ${shortAddr(String(d.spender ?? ''))} no tiene código de contrato desplegado. Los protocolos DeFi legítimos usan contratos inteligentes — aprobar una EOA es una fuerte señal de phishing.`,
      };
    case 'EIP1967_BEACON_PROXY': {
      const subj = d.isTokenContractProxy
        ? `El contrato del token ${d.proxySymbol ?? 'ERC-20'} (${shortAddr(String(d.proxyAddress ?? ''))})`
        : d.proxyContractName
          ? `El contrato ${d.proxyContractName} (${shortAddr(String(d.proxyAddress ?? ''))})`
          : `El contrato llamado (${shortAddr(String(d.proxyAddress ?? ''))})`;
      const clarify = d.isTokenContractProxy
        ? ` Este proxy pertenece al token, no al autorizado ${d.spenderName ?? shortAddr(String(d.spender ?? ''))}.`
        : '';
      return {
        title: `${subj} usa un proxy actualizable EIP-1967 Beacon`,
        explanation: `El contrato beacon ${shortAddr(String(d.beacon ?? ''))} apunta a la implementación ${shortAddr(String(d.implementation ?? ''))}.${clarify} Un admin puede actualizar la lógica de los proxies conectados.`,
      };
    }
    case 'EIP1167_MINIMAL_PROXY': {
      const subj = d.proxyContractName
        ? `El contrato ${d.proxyContractName} (${shortAddr(String(d.proxyAddress ?? ''))})`
        : `El contrato llamado (${shortAddr(String(d.proxyAddress ?? ''))})`;
      return {
        title: `${subj} es un clon mínimo EIP-1167`,
        explanation: `Delega llamadas a la implementación maestra ${shortAddr(String(d.implementation ?? ''))}.`,
      };
    }
    case 'EIP1967_PROXY_CONTRACT': {
      const subj = d.isTokenContractProxy
        ? `El contrato del token ${d.proxySymbol ?? 'ERC-20'} (${shortAddr(String(d.proxyAddress ?? ''))})`
        : d.proxyContractName
          ? `El contrato ${d.proxyContractName} (${shortAddr(String(d.proxyAddress ?? ''))})`
          : `El contrato llamado (${shortAddr(String(d.proxyAddress ?? ''))})`;
      const clarify = d.isTokenContractProxy
        ? ` Este proxy pertenece al propio token, no al autorizado ${d.spenderName ?? shortAddr(String(d.spender ?? ''))}.`
        : '';
      return {
        title: `${subj} usa un proxy actualizable EIP-1967`,
        explanation: `La implementación resuelve a ${shortAddr(String(d.implementation ?? ''))}.${clarify} Los contratos proxy pueden cambiar su comportamiento si su admin actualiza la implementación.`,
      };
    }
    case 'UNVERIFIED_NETWORK':
      return {
        title: 'Red fuera de la matriz principal verificada',
        explanation: 'Esta red no figura en la matriz local principal de contratos verificados; el análisis depende solo de decodificación genérica.',
      };
    case 'TX_CHAIN_MISMATCH':
      return {
        title: 'El Chain ID de la transacción difiere de la red activa',
        explanation: 'El campo chainId explícito de la transacción no coincide con la red activa reportada por la billetera.',
      };
    case 'EIP712_MISSING_CHAIN_ID':
      return {
        title: 'La firma EIP-712 no vincula chainId en el dominio',
        explanation: 'Sin chainId en el dominio EIP-712, la firma podría reutilizarse en otras redes donde exista el mismo contrato.',
      };
    case 'SIWE_DOMAIN_MISMATCH':
      return {
        title: 'El dominio de inicio de sesión SIWE difiere del sitio actual',
        explanation: 'El mensaje Sign-In with Ethereum declara un dominio distinto al origen verificado por el navegador — fuerte señal de phishing.',
      };
    case 'EXCESSIVE_GAS_FEE':
      return {
        title: 'Tope de tarifa de gas inusualmente alto en la transacción',
        explanation: 'Los parámetros de gas enviados por el sitio establecen un costo máximo anormalmente elevado. Verifica la tarifa en la billetera.',
      };
    case 'REVOKING_FLAGGED_SPENDER':
      return {
        title: 'Revocación segura de dirección marcada (límite establecido en 0)',
        explanation: 'Esta transacción elimina (pone en 0) el permiso otorgado previamente a una dirección marcada en inteligencia de amenazas.',
      };
    case 'ZERO_ADDRESS_INTERACTION':
      return {
        title: 'La solicitud apunta explícitamente a la dirección cero (0x0000…0000)',
        explanation: 'El payload original especificó 0x0000…0000 como destino. Los activos enviados a la dirección cero se queman de forma irreversible.',
      };
    case 'CONTRACT_DEPLOYMENT':
      return {
        title: 'Despliegue de nuevo contrato inteligente (CREATE)',
        explanation: 'Esta transacción despliega nuevo bytecode on-chain. El código del constructor no se audita ni simula estáticamente.',
      };
    case 'THIRD_PARTY_RECIPIENT':
      return {
        title: 'El destinatario de la operación difiere de tu billetera',
        explanation: `Los activos de salida se envían a ${shortAddr(String(d.recipient ?? ''))} en lugar de tu propia cuenta (${shortAddr(String(d.owner ?? ''))}).`,
      };
    case 'SOURCIFY_VERIFIED_DECODE':
      return {
        title: 'ABI del contrato verificada vía Sourcify',
        explanation: `Se decodificó ${d.functionSignature ?? ''} usando metadatos verificados en Sourcify v2.`,
      };
    case 'SOURCIFY_CUSTOM_FUNCTION_REVIEW':
      return {
        title: 'Llamada a función personalizada requiere revisión',
        explanation:
          'El nombre y los parámetros fueron verificados vía Sourcify, pero la lógica interna del contrato aún puede mover activos depositados.',
      };
    case 'FOURBYTE_UNVERIFIED_GUESS':
      return {
        title: `Coincidencia 4-byte no verificada: ${d.signature ?? ''}`.trim(),
        explanation:
          'El selector coincidió solo en el directorio público 4byte (código fuente NO verificado en Sourcify). Los contratos maliciosos pueden falsificar selectores de 4 bytes.',
      };
    default:
      return { title: finding.title, explanation: finding.explanation };
  }
}

export function localizeLimitation(item: string, locale: Locale = 'en'): string {
  if (locale === 'en') return item;

  if (item.startsWith('Approval Lens does not execute full EVM state simulation')) {
    return locale === 'pt-BR'
      ? 'O Approval Lens não executa simulação completa de estado EVM nem audita bytecode arbitrário de contratos.'
      : 'Approval Lens no ejecuta simulación completa de estado EVM ni audita bytecode arbitrario de contratos.';
  }
  if (item.startsWith('Absence of known risk flags')) {
    return locale === 'pt-BR'
      ? 'A ausência de alertas conhecidos NÃO garante que um site ou contrato seja seguro.'
      : 'La ausencia de alertas conocidas NO garantiza que un sitio web o contrato sea seguro.';
  }
  if (item.startsWith('Local-only mode active:')) {
    return locale === 'pt-BR'
      ? 'Modo somente local ativo: metadados on-chain do token, permissão atual, checagem EOA/contrato e resolução de proxy não foram consultados.'
      : 'Modo solo local activo: no se consultaron metadatos on-chain del token, permiso actual, verificación EOA/contrato ni resolución de proxy.';
  }
  if (item.startsWith('On-chain RPC reads disabled:')) {
    return locale === 'pt-BR'
      ? 'Leituras RPC on-chain desativadas: metadados on-chain do token, permissão atual, checagem EOA/contrato e proxy não foram consultados via RPC (consulta ABI Sourcify/4byte habilitada).'
      : 'Lecturas RPC on-chain desactivadas: no se consultaron metadatos del token, permiso actual, verificación EOA/contrato ni proxy vía RPC (consulta ABI Sourcify/4byte habilitada).';
  }
  if (item.startsWith('Payload schema or ABI was unrecognized')) {
    return locale === 'pt-BR'
      ? 'O esquema do payload ou ABI não foi reconhecido; a avaliação de risco é parcial e marcada como NÃO ANALISADO.'
      : 'El esquema del payload o ABI no fue reconocido; la evaluación de riesgo es parcial y se marca como SIN ANALIZAR.';
  }
  if (item.startsWith('Static decoding inspected the request structure')) {
    return locale==='pt-BR'?'A estrutura foi identificada. Os efeitos internos não foram simulados.':
      'Se identificó la estructura. No se simularon los efectos internos.';
  }
  if (item.startsWith('Static decoding inspected')) {
    return item.includes('unsupported router command')
      ? locale === 'pt-BR'
        ? 'A decodificação estática inspecionou o calldata externo, mas comandos não suportados e alterações reais de saldo não foram totalmente verificados.'
        : 'La decodificación estática inspeccionó el calldata externo, pero comandos no soportados y cambios de saldo reales no fueron verificados.'
      : locale === 'pt-BR'
        ? 'A decodificação estática inspecionou os parâmetros declarados no roteador; mínimos declarados não garantem o valor recebido sem simulação.'
        : 'La decodificación estática inspeccionó los parámetros declarados del router; los mínimos declarados no garantizan el valor recibido sin simulación.';
  }

  return item;
}

/**
 * Generates accurate, finding-specific mandatory acknowledgment copy without implying
 * unverified malicious consequences that the analyzer did not actually establish.
 */
export function getLocalizedAckCopy(result: InspectionResult, locale: Locale = 'en'): string {
  const ids = new Set(result.findings.map((f) => f.id));

  const hasKnownMalicious =
    result.verdict === 'KNOWN_MALICIOUS' ||
    ids.has('KNOWN_MALICIOUS_ORIGIN') ||
    ids.has('KNOWN_MALICIOUS_ADDRESS');

  const hasZeroPriceOrderDrain =
    ids.has('SEAPORT_ZERO_CONSIDERATION_DRAIN') ||
    ids.has('BLUR_ZERO_PRICE_DRAIN') ||
    ids.has('COW_ZERO_BUY_DRAIN');

  const hasEip7702Delegation =
    ids.has('EIP7702_EOA_DELEGATION') || ids.has('EIP7702_CROSS_CHAIN_ZERO_ID');

  const hasRawEthSign = ids.has('RAW_ETH_SIGN');

  if (locale === 'pt-BR') {
    if (hasKnownMalicious) {
      return 'Entendo que esta solicitação correspondeu a um indicador malicioso conhecido na base local e ainda assim escolho seguir para a carteira.';
    }
    if (hasZeroPriceOrderDrain) {
      return 'Entendo que esta ordem assinada oferece ou transfere meus ativos em troca de pagamento zero para minha carteira e escolho prosseguir.';
    }
    if (hasEip7702Delegation) {
      return 'Entendo que esta solicitação delega autoridade de execução de contrato inteligente (EIP-7702) diretamente ao endereço da minha carteira e não pode ser verificada como segura.';
    }
    if (hasRawEthSign) {
      return 'Entendo que eth_sign assina um hash bruto de 32 bytes cujo efeito real não pode ser determinado e pode autorizar ações arbitrárias.';
    }
    return 'Entendo que esta solicitação acionou um alerta crítico cuja segurança não pode ser garantida e escolho prosseguir.';
  }

  if (locale === 'es') {
    if (hasKnownMalicious) {
      return 'Entiendo que esta solicitud coincidió con un indicador malicioso conocido en la base local y aun así elijo continuar a la billetera.';
    }
    if (hasZeroPriceOrderDrain) {
      return 'Entiendo que esta orden firmada ofrece o transfiere mis activos a cambio de pago cero hacia mi billetera y elijo continuar.';
    }
    if (hasEip7702Delegation) {
      return 'Entiendo que esta solicitud delega autoridad de ejecución de contrato inteligente (EIP-7702) directamente a la dirección de mi billetera y no puede verificarse como segura.';
    }
    if (hasRawEthSign) {
      return 'Entiendo que eth_sign firma un hash sin formato de 32 bytes cuyo efecto real no puede determinarse y podría autorizar acciones arbitrarias.';
    }
    return 'Entiendo que esta solicitud activó un hallazgo crítico cuya seguridad no puede garantizarse y elijo continuar.';
  }

  if (hasKnownMalicious) {
    return 'I understand this request matched a known malicious indicator in local threat intelligence and I still choose to proceed to my wallet.';
  }
  if (hasZeroPriceOrderDrain) {
    return 'I understand this signed order offers or transfers my assets for zero payment returning to my wallet and I choose to proceed.';
  }
  if (hasEip7702Delegation) {
    return 'I understand this request delegates smart-contract execution authority (EIP-7702) directly onto my wallet address and cannot be verified as safe.';
  }
  if (hasRawEthSign) {
    return 'I understand eth_sign signs an unformatted 32-byte hash whose actual effect cannot be determined and could authorize arbitrary actions.';
  }
  return 'I understand this request triggered a critical security finding whose safety cannot be guaranteed, and I choose to proceed.';
}

export function localizeRpcError(error: string, locale: Locale = 'en'): string {
  if (locale === 'en' || !error) return error;

  if (error.includes('must use HTTPS')) {
    return locale === 'pt-BR'
      ? 'A URL RPC personalizada deve usar HTTPS (https://) para evitar interceptação MITM.'
      : 'La URL RPC personalizada debe usar HTTPS (https://) para evitar suplantación MITM.';
  }
  if (error.includes('embedded credentials')) {
    return locale === 'pt-BR'
      ? 'A URL RPC personalizada não pode conter credenciais embutidas.'
      : 'La URL RPC personalizada no debe contener credenciales incrustadas.';
  }
  if (error.includes('localhost')) {
    return locale === 'pt-BR'
      ? 'A URL RPC personalizada não pode apontar para localhost.'
      : 'La URL RPC personalizada no puede apuntar a localhost.';
  }
  if (error.includes('loopback, link-local, metadata, or private IP')) {
    return locale === 'pt-BR'
      ? 'A URL RPC personalizada não pode apontar para IPs privados, loopback, link-local ou metadados.'
      : 'La URL RPC personalizada no puede apuntar a rangos IP privados, loopback, link-local o metadatos.';
  }
  if (error.includes('malformed') || error.includes('invalid') || error.includes('Invalid')) {
    return locale === 'pt-BR'
      ? 'A URL RPC personalizada é inválida.'
      : 'La URL RPC personalizada no es válida.';
  }
  return error;
}

/**
 * Localizes nested sub-action descriptions inside multicall / wallet_sendCalls batches
 * so operation timelines match the user's selected UI language (EN, PT-BR, ES).
 */
export function localizeActionSummary(
  action: DecodedAction,
  locale: Locale = 'en',
  knownLookup?: (addr?: string) => { name: string; symbol?: string; decimals?: number } | null,
): string {
  const describeTarget = (addr?: string) => {
    const match = knownLookup?.(addr);
    if (match) {
      const shortName = match.name.split(' (')[0];
      return `${shortName} (${shortAddr(addr)})`;
    }
    return shortAddr(addr);
  };

  if (action.kind === 'ERC20_APPROVE' || action.kind === 'PERMIT2_SINGLE') {
    const token = knownLookup?.(action.tokenAddress);
    const tokenLabel = action.isUnlimited ? token?.symbol ?? shortAddr(action.tokenAddress)
      : formatTokenAmount(action.amountRaw, token?.decimals, token?.symbol, false, false, locale);
    const spenderLabel = describeTarget(action.spender);
    const isPermit2Scope = action.kind === 'PERMIT2_SINGLE' || action.allowanceScope === 'time_bounded_permit2';

    if (action.amountRaw === '0') {
      if (locale === 'pt-BR') return `Revogar permissão ERC-20 de ${spenderLabel}`;
      if (locale === 'es') return `Revocar permiso ERC-20 de ${spenderLabel}`;
      return `Revoke ERC-20 allowance for ${spenderLabel}`;
    }
    if (isPermit2Scope) {
      const until = formatPermit2Expiration(action.deadline, locale);
      if (locale === 'pt-BR') return `Permissão Permit2 de ${tokenLabel}${action.isUnlimited ? ' sem limite' : ''} para ${spenderLabel} · Validade até ${until}`;
      if (locale === 'es') return `Permiso Permit2${action.isUnlimited ? ' ILIMITADO' : ''} de ${tokenLabel} para ${spenderLabel} · Vencimiento: ${until}`;
      return `${action.isUnlimited ? 'UNLIMITED ' : ''}Permit2 allowance of ${tokenLabel} for ${spenderLabel} · Expiration: ${until}`;
    }
    if (locale === 'pt-BR') {
      return action.isUnlimited
        ? `Conceder aprovação ERC-20 de ${tokenLabel} sem limite para ${spenderLabel} (até revogar)`
        : `Aprovar gasto de ${tokenLabel} para ${spenderLabel} (até esgotar o limite, alterar ou revogar)`;
    }
    if (locale === 'es') {
      return action.isUnlimited
        ? `Otorgar aprobación ERC-20 ILIMITADA de ${tokenLabel} a ${spenderLabel} (hasta revocar)`
        : `Aprobar gasto de ${tokenLabel} a ${spenderLabel} (hasta usar, cambiar o revocar)`;
    }
    return action.isUnlimited
      ? `Grant UNLIMITED ERC-20 allowance for ${tokenLabel} to ${spenderLabel} (until revoked)`
      : `Approve ${tokenLabel} spending allowance for ${spenderLabel} (until exhausted, changed or revoked)`;
  }

  if (action.kind === 'ERC20_INCREASE_ALLOWANCE') {
    const spenderLabel = describeTarget(action.spender);
    if (locale === 'pt-BR') {
      return action.isUnlimited
        ? `Aumentar permissão ERC-20 para ILIMITADO para ${spenderLabel}`
        : `Aumentar permissão ERC-20 para ${spenderLabel}`;
    }
    if (locale === 'es') {
      return action.isUnlimited
        ? `Aumentar permiso ERC-20 a ILIMITADO para ${spenderLabel}`
        : `Aumentar permiso ERC-20 para ${spenderLabel}`;
    }
    return action.summary;
  }

  if (action.kind === 'PROTOCOL_CALL' && action.functionName?.startsWith('UniversalRouter.execute')) {
    const cmds = action.commandCount ?? '?';
    const routerLabel = describeTarget(action.targetContract);
    const v4 = action.subActions?.some(a => a.functionName === 'V4_SWAP') ? ' · V4' : '';
    if (action.subActions?.some(a => a.bridgeDetails)) {
      return `${routerLabel} · Across depositV3${v4}`;
    }
    const hasUnsup = Boolean(action.unsupportedCommands && action.unsupportedCommands.length > 0);
    if (locale === 'pt-BR') {
      return hasUnsup
        ? `Executar troca no ${routerLabel}${v4} (${cmds} comando(s) · rota interna não decodificada/parcial)`
        : `Executar troca no ${routerLabel}${v4} (${cmds} comando(s) decodificado(s) estaticamente · sem simulação)`;
    }
    if (locale === 'es') {
      return hasUnsup
        ? `Ejecutar swap en ${routerLabel}${v4} (${cmds} comando(s) · ruta interna no decodificada/parcial)`
        : `Ejecutar swap en ${routerLabel}${v4} (${cmds} comando(s) decodificado(s) estáticamente · sin simular)`;
    }
    return hasUnsup
      ? `Execute swap via ${routerLabel}${v4} (${cmds} command(s) · inner route not fully decoded)`
      : `Execute swap via ${routerLabel}${v4} (${cmds} command(s) statically decoded · unsimulated)`;
  }

  if (action.kind === 'PROTOCOL_CALL' && action.commandOpcode) {
    const tokenInSym = knownLookup?.(action.tokenAddress)?.symbol ?? shortAddr(action.tokenAddress);
    const tokenOutSym = action.minOutputIsNative
      ? 'ETH'
      : knownLookup?.(action.outputTokenAddress)?.symbol ?? shortAddr(action.outputTokenAddress);
    const fn = action.functionName ?? '';
    if (fn === 'PERMIT2_TRANSFER_FROM' || fn === 'TRANSFER') {
      const token = knownLookup?.(action.tokenAddress);
      const amount = formatTokenAmount(action.amountRaw, token?.decimals, token?.symbol, false, false, locale);
      const target = action.recipient ? shortAddr(action.recipient) : describeTarget(action.targetContract);
      return `${fn} · ${amount} → ${target}`;
    }
    if (fn === 'WRAP_ETH') {
      if (locale === 'pt-BR') return 'Converter ETH nativo para WETH no roteador';
      if (locale === 'es') return 'Envolver ETH nativo a WETH en el router';
      return 'Wrap native ETH into WETH for router execution';
    }
    if (fn === 'UNWRAP_WETH' || fn === 'UNWRAP_WETH_EXACT') {
      if (locale === 'pt-BR') return 'Desempacotar WETH para ETH nativo ao destinatário';
      if (locale === 'es') return 'Desenvolver WETH a ETH nativo al destinatario';
      return 'Unwrap WETH to native ETH for recipient';
    }
    if (fn === 'V3_SWAP_EXACT_IN' || fn === 'V2_SWAP_EXACT_IN') {
      if (locale === 'pt-BR') return `Trocar ${tokenInSym} -> ${tokenOutSym} (${fn})`;
      if (locale === 'es') return `Intercambiar ${tokenInSym} -> ${tokenOutSym} (${fn})`;
      return `Swap ${tokenInSym} -> ${tokenOutSym} (${fn})`;
    }
    if (fn === 'V3_SWAP_EXACT_OUT' || fn === 'V2_SWAP_EXACT_OUT') {
      if (locale === 'pt-BR') return `Trocar ${tokenInSym} -> valor exato de ${tokenOutSym} (${fn})`;
      if (locale === 'es') return `Intercambiar ${tokenInSym} -> exacto ${tokenOutSym} (${fn})`;
      return `Swap ${tokenInSym} -> exact ${tokenOutSym} (${fn})`;
    }
    if (fn === 'SWEEP') {
      const rec = action.recipient ? shortAddr(action.recipient) : 'wallet';
      if (locale === 'pt-BR') return `Transferir saldo residual (${tokenOutSym}) para ${rec}`;
      if (locale === 'es') return `Barrer saldo residual (${tokenOutSym}) a ${rec}`;
      return `Sweep remaining ${tokenOutSym} to ${rec}`;
    }
    if (fn === 'V4_SWAP') {
      if (locale === 'pt-BR') return `Subplano Uniswap v4 (${action.commandCount ?? '?'} ações · parcialmente decodificado)`;
      if (locale === 'es') return `Subplan Uniswap v4 (${action.commandCount ?? '?'} acciones · parcialmente decodificado)`;
      return `Uniswap v4 swap subplan (${action.commandCount ?? '?'} action(s) · partial decode)`;
    }
    if (fn.startsWith('UnsupportedCommand') || fn.startsWith('UnparsedCommand')) {
      if (locale === 'pt-BR') return `Comando Universal Router não decodificado (${action.commandOpcode})`;
      if (locale === 'es') return `Comando Universal Router no decodificado (${action.commandOpcode})`;
      return `Unparsed Universal Router command (${action.commandOpcode})`;
    }
  }

  if (action.kind === 'NFT_SET_APPROVAL_FOR_ALL') {
    const opLabel = describeTarget(action.spender);
    if (locale === 'pt-BR') {
      return action.approved
        ? `Conceder acesso total à coleção NFT (${shortAddr(action.targetContract)}) para ${opLabel}`
        : `Revogar acesso à coleção NFT (${shortAddr(action.targetContract)}) para ${opLabel}`;
    }
    if (locale === 'es') {
      return action.approved
        ? `Otorgar acceso total a colección NFT (${shortAddr(action.targetContract)}) a ${opLabel}`
        : `Revocar acceso a colección NFT (${shortAddr(action.targetContract)}) a ${opLabel}`;
    }
    return action.summary;
  }

  if (action.depositor && action.functionName==='RelayDepository.depositErc20') {
    const meta = knownLookup?.(action.tokenAddress);
    const amount = formatTokenAmount(action.amountRaw,meta?.decimals,meta?.symbol,false,false,locale);
    return (locale==='pt-BR'?'Depósito solicitado na Relay':locale==='es'?'Depósito solicitado en Relay':'Requested Relay deposit')+' · '+amount;
  }

  if (action.kind === 'UNKNOWN_CALLDATA') {
    const sel = action.selector ?? '(unknown)';
    const targetLabel = describeTarget(action.targetContract);
    if (locale === 'pt-BR') return `Chamada de contrato não verificada (${sel}) em ${targetLabel}`;
    if (locale === 'es') return `Llamada de contrato no verificada (${sel}) en ${targetLabel}`;
    return `Unverified contract call (${sel}) on ${targetLabel}`;
  }

  return action.summary;
}

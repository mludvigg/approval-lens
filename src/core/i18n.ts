import { shortAddr } from './decoders/calldata';
import type {
  DecodedAction,
  InspectionResult,
  Locale,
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
  gasWalletEstimated: string;
  gasLimitOnlyValue: (gasLimit: string) => string;
  gasMaxCapValue: (formattedFee: string) => string;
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
  focalUnknownEffect: string;
  focalBlindHash: string;
  focalNftAllAccess: string;
  focalEip7702Delegation: string;
  whyThisMattersHeading: string;
  technicalEvidenceHeading: string;
  scopeSummaryLine: string;
  configuredPathsLabel: string;
  executedQueriesLabel: string;

  // Review Sections & Ledger
  spenderLabel: string;
  recipientLabel: string;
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

    gasFeeLabel: 'Max gas fee',
    gasWalletEstimated: 'Estimated by wallet',
    gasLimitOnlyValue: (gasLimit) => `Gas ${gasLimit} (fee by wallet)`,
    gasMaxCapValue: (formattedFee) => `Up to ${formattedFee}`,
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
    focalLabelBatch: 'GREATEST BATCH CONSEQUENCE',
    focalLabelTransfer: 'REQUESTED TRANSFER',
    focalLabelEffect: 'DETERMINED EFFECT',
    focalUnknownEffect: 'Unknown contract effect',
    focalBlindHash: 'Unverifiable 32-byte hash',
    focalNftAllAccess: 'All collection NFTs',
    focalEip7702Delegation: 'Full wallet delegation',
    whyThisMattersHeading: 'Why this matters',
    technicalEvidenceHeading: 'Technical evidence',
    scopeSummaryLine: 'Permission analysis only. No EVM simulation performed. Never 100% safe.',
    configuredPathsLabel: 'Configured lookup paths',
    executedQueriesLabel: 'Queries executed',

    spenderLabel: 'Spender',
    recipientLabel: 'Recipient',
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
      INFO: 'Verified local',
    },
    verdictLabels: {
      KNOWN_MALICIOUS: 'KNOWN MALICIOUS',
      HIGH_RISK: 'HIGH RISK',
      REVIEW_NEEDED: 'REVIEW NEEDED',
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
      'Lê allowance atual, metadados do token, bytecode e proxy via RPC HTTPS.',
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

    gasFeeLabel: 'Taxa máx. de gás',
    gasWalletEstimated: 'Estimada pela carteira',
    gasLimitOnlyValue: (gasLimit) => `Gás ${gasLimit} (taxa na carteira)`,
    gasMaxCapValue: (formattedFee) => `Até ${formattedFee}`,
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
    focalLabelBatch: 'MAIOR EFEITO DO LOTE',
    focalLabelTransfer: 'TRANSFERÊNCIA SOLICITADA',
    focalLabelEffect: 'EFEITO DETERMINADO',
    focalUnknownEffect: 'Efeito não verificado',
    focalBlindHash: 'Hash bruto de 32 bytes',
    focalNftAllAccess: 'Todos os NFTs da coleção',
    focalEip7702Delegation: 'Delegação total da carteira',
    whyThisMattersHeading: 'Por que isso importa',
    technicalEvidenceHeading: 'Evidência técnica',
    scopeSummaryLine: 'Apenas análise de permissão. Sem simulação EVM. Nunca 100% seguro.',
    configuredPathsLabel: 'Caminhos externos ativos',
    executedQueriesLabel: 'Consultas efetuadas',

    spenderLabel: 'Spender',
    recipientLabel: 'Destinatário',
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
    kvSpenderAddress: 'Endereço gastador',
    kvRecipientAddress: 'Endereço destinatário',
    kvRawUnits: 'Unidades brutas',
    kvRawDeadline: 'Prazo bruto',
    kvFrozenSha256: 'SHA-256 congelado',
    payloadPreview: 'Prévia do payload',
    networkAuditHeading: (count) => `Auditoria de rede e privacidade (${count})`,
    notAnalyzedHeading: 'O Que NÃO Foi Analisado',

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
      'Lee allowance actual, metadatos del token, bytecode y proxy vía RPC HTTPS.',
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

    gasFeeLabel: 'Tarifa máx. de gas',
    gasWalletEstimated: 'Estimada por la billetera',
    gasLimitOnlyValue: (gasLimit) => `Gas ${gasLimit} (tarifa en billetera)`,
    gasMaxCapValue: (formattedFee) => `Hasta ${formattedFee}`,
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
    focalLabelBatch: 'MAYOR CONSECUENCIA DEL LOTE',
    focalLabelTransfer: 'TRANSFERENCIA SOLICITADA',
    focalLabelEffect: 'EFECTO DETERMINADO',
    focalUnknownEffect: 'Efecto no verificado',
    focalBlindHash: 'Hash sin formato de 32 bytes',
    focalNftAllAccess: 'Todos los NFTs de la colección',
    focalEip7702Delegation: 'Delegación total de billetera',
    whyThisMattersHeading: 'Por qué importa',
    technicalEvidenceHeading: 'Evidencia técnica',
    scopeSummaryLine: 'Solo análisis de permisos. Sin simulación EVM. Nunca 100% seguro.',
    configuredPathsLabel: 'Rutas externas activas',
    executedQueriesLabel: 'Consultas realizadas',

    spenderLabel: 'Spender',
    recipientLabel: 'Destinatario',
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
      UNDERSTOOD: 'COMPRENDIDO',
      UNANALYZED: 'SIN ANALIZAR',
    },
  },
};

export function getMessages(locale: Locale = 'en'): UiMessages {
  return MESSAGES[locale] ?? MESSAGES.en;
}

export function getLocalizedRequestHeader(
  decoded: DecodedAction,
  originHost: string,
  locale: Locale = 'en',
): { title: string; subtitle: string } {
  if (locale === 'pt-BR') {
    switch (decoded.kind) {
      case 'ERC20_APPROVE':
        if (decoded.amountRaw === '0') {
          return {
            title: 'Revogar aprovação de token',
            subtitle: `${originHost} está revogando um limite de gasto existente (definindo como 0)`,
          };
        }
        return {
          title: 'Solicitação de limite de gasto',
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
      case 'PERMIT2_TRANSFER_FROM':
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
    switch (decoded.kind) {
      case 'ERC20_APPROVE':
        if (decoded.amountRaw === '0') {
          return {
            title: 'Revocar aprobación de token',
            subtitle: `${originHost} está revocando un límite de gasto existente (estableciendo en 0)`,
          };
        }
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
      case 'PERMIT2_TRANSFER_FROM':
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
  switch (decoded.kind) {
    case 'ERC20_APPROVE':
      if (decoded.amountRaw === '0') {
        return {
          title: 'Revoke token approval',
          subtitle: `${originHost} is revoking an existing token spending cap (setting allowance to 0)`,
        };
      }
      return {
        title: 'Spending cap request',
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
    case 'PERMIT2_TRANSFER_FROM':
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

export function getLocalizedImpactHeadline(
  result: InspectionResult,
  riskCount: number,
  locale: Locale = 'en',
): string {
  if (locale === 'pt-BR') {
    switch (result.verdict) {
      case 'KNOWN_MALICIOUS':
        return `${riskCount} ${riskCount === 1 ? 'risco detectado' : 'riscos detectados'} · Indicador malicioso conhecido`;
      case 'HIGH_RISK':
        return `${riskCount} ${riskCount === 1 ? 'risco detectado' : 'riscos detectados'} · Permissão de alto risco`;
      case 'REVIEW_NEEDED':
        return `${riskCount} ${riskCount === 1 ? 'alerta detectado' : 'alertas detectados'} · Revise com atenção`;
      case 'UNANALYZED':
        return 'Chamada não verificada · Não é possível confirmar a intenção';
      case 'UNDERSTOOD':
      default:
        return 'Compreendido · Nenhum sinal de risco conhecido';
    }
  }

  if (locale === 'es') {
    switch (result.verdict) {
      case 'KNOWN_MALICIOUS':
        return `${riskCount} ${riskCount === 1 ? 'riesgo detectado' : 'riesgos detectados'} · Indicador malicioso conocido`;
      case 'HIGH_RISK':
        return `${riskCount} ${riskCount === 1 ? 'riesgo detectado' : 'riesgos detectados'} · Permiso de alto riesgo`;
      case 'REVIEW_NEEDED':
        return `${riskCount} ${riskCount === 1 ? 'alerta detectada' : 'alertas detectadas'} · Revisar con cuidado`;
      case 'UNANALYZED':
        return 'Llamada no verificada · No se puede confirmar la intención';
      case 'UNDERSTOOD':
      default:
        return 'Comprendido · Sin señales de riesgo conocidas';
    }
  }

  switch (result.verdict) {
    case 'KNOWN_MALICIOUS':
      return `${riskCount} ${riskCount === 1 ? 'risk' : 'risks'} detected · Known malicious indicator`;
    case 'HIGH_RISK':
      return `${riskCount} ${riskCount === 1 ? 'risk' : 'risks'} detected · High-risk permission`;
    case 'REVIEW_NEEDED':
      return `${riskCount} ${riskCount === 1 ? 'warning' : 'warnings'} detected · Review carefully`;
    case 'UNANALYZED':
      return 'Unverified contract call · Cannot confirm intent';
    case 'UNDERSTOOD':
    default:
      return 'Understood · No known risk flags matched';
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

  const d = finding.details ?? {};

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
      case 'KNOWN_CONTRACT_LABEL':
        return {
          title: `Contrato reconhecido: ${d.name ?? ''}`.trim(),
          explanation: finding.explanation,
        };
      case 'RAW_ETH_SIGN':
        return {
          title: 'Assinatura às cegas perigosa (eth_sign)',
          explanation:
            'eth_sign assina um hash opaco de 32 bytes sem estrutura legível. dApps modernos legítimos quase nunca exigem eth_sign porque ele pode autorizar transações arbitrárias.',
        };
      case 'MULTICALL_HIDDEN_UNLIMITED_APPROVAL':
        return {
          title: 'Aprovação ERC-20 ILIMITADA oculta dentro de multicall',
          explanation: `Concede a ${shortAddr(String(d.spender ?? ''))} permissão para gastar TODO o seu saldo deste token até ser revogada — descoberta oculta dentro de um lote multicall.`,
        };
      case 'UNLIMITED_ERC20_APPROVAL':
        return {
          title: 'Aprovação ILIMITADA de token ERC-20 solicitada',
          explanation: `Concede a ${shortAddr(String(d.spender ?? ''))} permissão para retirar TODO o seu saldo atual e futuro deste token até que você revogue.`,
        };
      case 'NFT_APPROVAL_FOR_ALL':
        return {
          title: 'Aprovação total da coleção de NFTs (setApprovalForAll)',
          explanation: `Permite que ${shortAddr(String(d.operator ?? ''))} transfira TODOS os NFTs que você possui na coleção ${shortAddr(String(d.collection ?? ''))} sem pedir nova confirmação.`,
        };
      case 'GASLESS_PERMIT_UNLIMITED':
        return {
          title: 'Permit EIP-2612 sem gás concede aprovação ILIMITADA',
          explanation: `Mesmo sendo uma assinatura gratuita off-chain agora, qualquer pessoa com ela pode enviá-la on-chain para permitir que ${shortAddr(String(d.spender ?? ''))} gaste todos os seus tokens.`,
        };
      case 'GASLESS_PERMIT':
        return {
          title: 'Permit EIP-2612 sem gás concede permissão de gasto',
          explanation: `Assinatura off-chain que autoriza ${shortAddr(String(d.spender ?? ''))} a movimentar seus tokens sem que você pague gás agora.`,
        };
      case 'PERMIT2_UNLIMITED':
        return {
          title: 'Assinatura Permit2 sem gás concede permissão ILIMITADA',
          explanation: `Assinaturas Permit2 permitem que ${shortAddr(String(d.spender ?? ''))} retire tokens já aprovados no Uniswap Permit2. Verifique o endereço com cuidado.`,
        };
      case 'PERMIT2_SIGNATURE':
        return {
          title:
            finding.title.includes('BATCH')
              ? 'Aprovação Permit2 em LOTE para múltiplos tokens'
              : 'Assinatura Permit2 sem gás autoriza gasto de tokens',
          explanation: `Permite que ${shortAddr(String(d.spender ?? ''))} retire tokens via Uniswap Permit2 sem taxa de gás imediata.`,
        };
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
      case 'CUSTOM_IMPL_PROXY_CONTRACT':
        return {
          title: 'Contrato alvo usa um proxy atualizável',
          explanation: `Delega execução para a implementação ${shortAddr(String(d.implementation ?? ''))}. Contratos proxy podem mudar de lógica se atualizados pelo admin ou governança.`,
        };
      case 'OPAQUE_CALLDATA_WITH_VALUE':
        return {
          title: `Chamada não verificada também envia ${d.ethAmount ?? 'ETH'}`,
          explanation: `Invoca o seletor desconhecido ${d.selector ?? ''} e envia ${d.ethAmount ?? 'ETH'} da sua carteira. Golpistas usam funções falsas Claim() / SecurityUpdate() para roubar ETH.`,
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
          title: `O prazo desta permissão/assinatura já expirou (${d.formattedDeadline ?? ''})`,
          explanation:
            'O carimbo de tempo informado já está no passado segundo o relógio do seu sistema. Contratos padrão rejeitam assinaturas expiradas on-chain, mas permissões de alto risco continuam sinalizadas.',
        };
      case 'OPAQUE_CALLDATA':
        return {
          title: 'Nenhuma ABI verificada correspondeu ao seletor',
          explanation: `O seletor ${d.selector ?? '(nenhum)'} não correspondeu a nenhuma definição de ABI verificada. O Approval Lens recusa adivinhar o comportamento do contrato.`,
        };
      case 'EOA_SPENDER_DETECTED':
        return {
          title: 'O gastador é uma carteira comum (EOA), não um contrato inteligente',
          explanation: `O endereço ${shortAddr(String(d.spender ?? ''))} não possui código de contrato implantado. Protocolos DeFi legítimos usam contratos inteligentes — aprovar uma EOA é um forte sinal de golpe.`,
        };
      case 'EIP1967_BEACON_PROXY':
        return {
          title: 'Contrato alvo usa um proxy atualizável EIP-1967 Beacon',
          explanation: `O contrato beacon ${shortAddr(String(d.beacon ?? ''))} aponta para a implementação ${shortAddr(String(d.implementation ?? ''))}. O administrador pode alterar a lógica de todos os proxies conectados.`,
        };
      case 'EIP1167_MINIMAL_PROXY':
        return {
          title: 'Contrato alvo é um clone mínimo EIP-1167',
          explanation: `Delega chamadas para a implementação mestre ${shortAddr(String(d.implementation ?? ''))}.`,
        };
      case 'EIP1967_PROXY_CONTRACT':
        return {
          title: 'Contrato alvo usa um proxy atualizável EIP-1967',
          explanation: `A implementação atual resolve para ${shortAddr(String(d.implementation ?? ''))}. Contratos proxy podem mudar de comportamento se o admin atualizar a implementação.`,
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
    case 'KNOWN_CONTRACT_LABEL':
      return {
        title: `Contrato reconocido: ${d.name ?? ''}`.trim(),
        explanation: finding.explanation,
      };
    case 'RAW_ETH_SIGN':
      return {
        title: 'Firma a ciegas peligrosa (eth_sign)',
        explanation:
          'eth_sign firma un hash opaco de 32 bytes sin estructura legible. Las dApps modernas legítimas rara vez usan eth_sign porque puede autorizar transacciones arbitrarias.',
      };
    case 'MULTICALL_HIDDEN_UNLIMITED_APPROVAL':
      return {
        title: 'Aprobación ERC-20 ILIMITADA oculta dentro de multicall',
        explanation: `Otorga a ${shortAddr(String(d.spender ?? ''))} permiso para gastar TODO tu saldo de este token hasta revocarlo — descubierta oculta dentro de un lote multicall.`,
      };
    case 'UNLIMITED_ERC20_APPROVAL':
      return {
        title: 'Se solicita aprobación ILIMITADA de token ERC-20',
        explanation: `Otorga a ${shortAddr(String(d.spender ?? ''))} permiso para gastar TODO tu saldo actual y futuro de este token hasta que lo revoques.`,
      };
    case 'NFT_APPROVAL_FOR_ALL':
      return {
        title: 'Aprobación total de colección NFT (setApprovalForAll)',
        explanation: `Permite que ${shortAddr(String(d.operator ?? ''))} transfiera TODOS los NFTs que posees en la colección ${shortAddr(String(d.collection ?? ''))} sin pedir confirmación adicional.`,
      };
    case 'GASLESS_PERMIT_UNLIMITED':
      return {
        title: 'Permit EIP-2612 sin gas otorga aprobación ILIMITADA',
        explanation: `Aunque es una firma off-chain sin gas ahora, cualquiera que la tenga puede enviarla on-chain para que ${shortAddr(String(d.spender ?? ''))} gaste tus tokens.`,
      };
    case 'GASLESS_PERMIT':
      return {
        title: 'Permit EIP-2612 sin gas otorga permiso de gasto',
        explanation: `Firma off-chain que autoriza a ${shortAddr(String(d.spender ?? ''))} a gastar tus tokens sin pagar gas en este momento.`,
      };
    case 'PERMIT2_UNLIMITED':
      return {
        title: 'Firma Permit2 sin gas otorga asignación ILIMITADA',
        explanation: `Las firmas Permit2 permiten que ${shortAddr(String(d.spender ?? ''))} retire tokens previamente aprobados en Uniswap Permit2. Verifica bien la dirección.`,
      };
    case 'PERMIT2_SIGNATURE':
      return {
        title:
          finding.title.includes('BATCH')
            ? 'Aprobación Permit2 por LOTES para múltiples tokens'
            : 'Firma Permit2 sin gas autoriza gasto de tokens',
        explanation: `Permite que ${shortAddr(String(d.spender ?? ''))} retire tokens mediante Uniswap Permit2 sin pagar gas por adelantado.`,
      };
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
    case 'CUSTOM_IMPL_PROXY_CONTRACT':
      return {
        title: 'El contrato destino usa un proxy actualizable',
        explanation: `Delega ejecución a la implementación ${shortAddr(String(d.implementation ?? ''))}. Los contratos proxy pueden cambiar de lógica si su admin los actualiza.`,
      };
    case 'OPAQUE_CALLDATA_WITH_VALUE':
      return {
        title: `Llamada no verificada también transfiere ${d.ethAmount ?? 'ETH'}`,
        explanation: `Invoca el selector desconocido ${d.selector ?? ''} y envía ${d.ethAmount ?? 'ETH'} desde tu billetera. Los drainers suelen ocultar robos de ETH tras funciones falsas Claim() o SecurityUpdate().`,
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
        title: `El vencimiento del permiso/firma ya expiró (${d.formattedDeadline ?? ''})`,
        explanation:
          'Esta solicitud especifica una fecha en el pasado según el reloj de tu sistema. Los contratos estándar rechazan firmas vencidas on-chain, aunque los riesgos subyacentes siguen marcados.',
      };
    case 'OPAQUE_CALLDATA':
      return {
        title: 'Ninguna ABI verificada coincidió con el selector',
        explanation: `El selector ${d.selector ?? '(ninguno)'} no coincidió con ninguna definición de ABI verificada. Approval Lens se niega a adivinar la lógica del contrato.`,
      };
    case 'EOA_SPENDER_DETECTED':
      return {
        title: 'El autorizado es una billetera personal (EOA), no un contrato inteligente',
        explanation: `La dirección ${shortAddr(String(d.spender ?? ''))} no tiene código de contrato desplegado. Los protocolos DeFi legítimos usan contratos inteligentes — aprobar una EOA es una fuerte señal de phishing.`,
      };
    case 'EIP1967_BEACON_PROXY':
      return {
        title: 'El contrato destino usa un proxy actualizable EIP-1967 Beacon',
        explanation: `El contrato beacon ${shortAddr(String(d.beacon ?? ''))} apunta a la implementación ${shortAddr(String(d.implementation ?? ''))}. Un admin puede actualizar la lógica para todos los proxies conectados.`,
      };
    case 'EIP1167_MINIMAL_PROXY':
      return {
        title: 'El contrato destino es un clon mínimo EIP-1167',
        explanation: `Delega llamadas a la implementación maestra ${shortAddr(String(d.implementation ?? ''))}.`,
      };
    case 'EIP1967_PROXY_CONTRACT':
      return {
        title: 'El contrato destino usa un proxy actualizable EIP-1967',
        explanation: `La implementación resuelve a ${shortAddr(String(d.implementation ?? ''))}. Los contratos proxy pueden cambiar su comportamiento si su admin actualiza la implementación.`,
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
      ? 'Modo somente local ativo: metadados on-chain do token, allowance atual, checagem EOA/contrato e resolução de proxy não foram consultados.'
      : 'Modo solo local activo: no se consultaron metadatos on-chain del token, allowance actual, verificación EOA/contrato ni resolución de proxy.';
  }
  if (item.startsWith('On-chain RPC reads disabled:')) {
    return locale === 'pt-BR'
      ? 'Leituras RPC on-chain desativadas: metadados on-chain do token, allowance atual, checagem EOA/contrato e proxy não foram consultados via RPC (consulta ABI Sourcify/4byte habilitada).'
      : 'Lecturas RPC on-chain desactivadas: no se consultaron metadatos del token, allowance actual, verificación EOA/contrato ni proxy vía RPC (consulta ABI Sourcify/4byte habilitada).';
  }
  if (item.startsWith('Payload schema or ABI was unrecognized')) {
    return locale === 'pt-BR'
      ? 'O esquema do payload ou ABI não foi reconhecido; a avaliação de risco é parcial e marcada como NÃO ANALISADO.'
      : 'El esquema del payload o ABI no fue reconocido; la evaluación de riesgo es parcial y se marca como SIN ANALIZAR.';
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

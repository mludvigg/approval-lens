export type Verdict =
  | 'KNOWN_MALICIOUS'
  | 'HIGH_RISK'
  | 'REVIEW_NEEDED'
  | 'PERMISSION_NOTICE'
  | 'UNDERSTOOD'
  | 'UNANALYZED';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type Locale = 'en' | 'pt-BR' | 'es';

export type ThemePreference = 'light' | 'dark' | 'system';

export type EvidenceSource =
  | 'local_decoder'
  | 'local_reputation'
  | 'rpc_read'
  | 'browser_context'
  | 'sourcify_abi'
  | 'fourbyte_guess';

export type InterceptedMethod =
  | 'eth_sendTransaction'
  | 'wallet_sendCalls'
  | 'wallet_signAuthorization'
  | 'eth_signAuthorization'
  | 'eth_signTypedData_v4'
  | 'eth_signTypedData_v3'
  | 'eth_signTypedData'
  | 'personal_sign'
  | 'eth_sign';

export interface NetworkLogEntry {
  timestamp: string;
  target: string;
  purpose: string;
  status: 'ok' | 'error' | 'skipped' | 'cached';
  detail?: string;
}

export interface RiskFinding {
  id: string;
  severity: Severity;
  title: string;
  explanation: string;
  source: EvidenceSource;
  details?: Record<string, string | number | boolean | null>;
}

export interface SeaportOrderDetails {
  offerCount: number;
  considerationCount: number;
  offererConsiderationCount: number;
  zeroConsiderationToOfferer: boolean;
  recipients: string[];
}

export interface CowOrderDetails {
  sellToken: string;
  buyToken: string;
  sellAmountRaw: string;
  buyAmountRaw: string;
  feeAmountRaw?: string;
  receiver?: string;
  thirdPartyReceiver: boolean;
  zeroBuyAmount: boolean;
  orderKind?: string;
}

export interface Eip7702Details {
  authorizationCount: number;
  delegates: string[];
  chainIds: number[];
  hasCrossChainWildcard: boolean;
}

export interface DecodedArgEntry {
  name: string;
  type: string;
  value: string;
}

export type ProxyKind =
  | 'EIP1967_IMPL'
  | 'EIP1967_BEACON'
  | 'EIP1167_MINIMAL'
  | 'OZ_LEGACY_PROXY'
  | 'CUSTOM_IMPL_PROXY';

export interface DecodedAction {
  kind:
    | 'ERC20_APPROVE'
    | 'ERC20_INCREASE_ALLOWANCE'
    | 'ERC20_DECREASE_ALLOWANCE'
    | 'ERC20_TRANSFER'
    | 'ERC20_TRANSFER_FROM'
    | 'NFT_SET_APPROVAL_FOR_ALL'
    | 'NFT_TRANSFER'
    | 'EIP2612_PERMIT'
    | 'PERMIT2_SINGLE'
    | 'PERMIT2_BATCH'
    | 'PERMIT2_TRANSFER_FROM'
    | 'SEAPORT_ORDER'
    | 'BLUR_ORDER'
    | 'COW_ORDER'
    | 'EIP7702_AUTHORIZATION'
    | 'MULTICALL'
    | 'PROTOCOL_CALL'
    | 'CONTRACT_DEPLOYMENT'
    | 'NATIVE_TRANSFER'
    | 'PERSONAL_SIGN'
    | 'RAW_ETH_SIGN'
    | 'SOURCIFY_DECODED'
    | 'TYPED_DATA_GENERIC'
    | 'UNKNOWN_CALLDATA';
  summary: string;
  functionName?: string;
  selector?: string;
  targetContract?: string;
  spender?: string;
  recipient?: string;
  owner?: string;
  amountRaw?: string;
  nativeValueRaw?: string;
  isUnlimited?: boolean;
  approved?: boolean;
  deadline?: string;
  sigDeadline?: string;
  allowanceScope?:
    | 'persistent_erc20'
    | 'time_bounded_permit2'
    | 'offchain_permit'
    | 'one_time_permit2_transfer';
  tokenAddress?: string;
  outputTokenAddress?: string;
  minOutputRaw?: string;
  minOutputIsNative?: boolean;
  inputIsNative?: boolean;
  subActions?: DecodedAction[];
  rawPreview?: string;
  decodedArgs?: DecodedArgEntry[];
  abiSource?: 'local' | 'sourcify_exact' | 'sourcify_partial' | 'fourbyte_unverified';
  contractName?: string;
  protocolName?: string;
  /** Source-chain deposit credit. Never a destination recipient. */
  depositor?: string;
  isPartialDecode?: boolean;
  commandCount?: number;
  inputCount?: number;
  commandOpcode?: string;
  recipientIsAccount?: boolean;
  parameterStatus?: 'decoded'|'unverified';
  outerEncoding?: 'canonical' | 'non_canonical';
  trailingBytes?: number;
  conditional?: boolean;
  recipientRole?: 'sender' | 'router' | 'explicit';
  amountSource?: 'open_delta' | 'contract_balance';
  tokenDecimals?: number;
  tokenSymbol?: string;
  decimalSource?: 'local_registry' | 'unknown';
  itemCount?: number;
  orderDetails?: {
    sellAmountRaw: string;
    feeAmountRaw: string;
    buyAmountRaw: string;
    partiallyFillable: boolean;
    quoteId: string;
  };
  unsupportedCommands?: string[];
  bytecodeBytes?: number;
  siweDetails?: {
    domain?: string;
    uri?: string;
    chainId?: number;
  };
  seaportDetails?: SeaportOrderDetails;
  cowOrderDetails?: CowOrderDetails;
  eip7702Details?: Eip7702Details;
  bridgeDetails?: {
    bridgeProtocol: string;
    sourceChainId?: number;
    destinationChainId?: number;
    destinationKnown: boolean;
    destinationTokenAddress?: string;
    destinationAmountRaw?: string;
  };
}

export interface OnChainContext {
  rpcEnabled: boolean;
  chainId?: number;
  tokenSymbol?: string;
  tokenDecimals?: number;
  currentAllowanceRaw?: string;
  allowanceToken?: string;
  allowanceOwner?: string;
  allowanceSpender?: string;
  spenderIsContract?: boolean | null;
  targetIsProxy?: boolean | null;
  proxyTargetAddress?: string;
  proxyKind?: ProxyKind | null;
  proxyImplementation?: string | null;
  beaconAddress?: string | null;
}

export interface InspectionRequest {
  requestId: string;
  createdAt: string;
  method: InterceptedMethod;
  params: unknown[];
  /** SHA-256 hex digest of the canonical frozen payload (TOCTOU protection) */
  payloadHash: string;
  /** Verified by Chrome background service worker via sender.origin */
  origin: string;
  /** Top-level tab origin when different from iframe origin */
  topLevelOrigin?: string;
  /** Wallet name from EIP-6963 metadata if available (e.g., MetaMask, Rabby) */
  walletName?: string;
  chainIdHex?: string;
  account?: string;
}

export interface GasEstimateInfo {
  status: 'dapp_supplied' | 'wallet_estimated' | 'not_applicable';
  gasLimit?: string;
  maxFeePerGasWei?: string;
  maxPriorityFeePerGasWei?: string;
  gasPriceWei?: string;
  maxPossibleFeeWei?: string;
  nativeSymbol: string;
}

export type CounterpartyReputationClass =
  | 'KNOWN_MALICIOUS'
  | 'RECOGNIZED_PROTOCOL_ROLE'
  | 'UNVERIFIED_EXTERNAL';

export type PermissionExposureClass =
  | 'NONE'
  | 'UNCONFIRMED_PARTIAL'
  | 'ONE_TIME_PERMIT'
  | 'CAPPED_TEMPORARY'
  | 'CAPPED_PERSISTENT'
  | 'BROAD_TIME_BOUNDED'
  | 'BROAD_PERSISTENT'
  | 'NFT_COLLECTION_WIDE'
  | 'ACCOUNT_DELEGATION';

export type AnalysisConfidenceClass =
  | 'DECODED_STATIC'
  | 'PARTIAL_DECODE'
  | 'UNVERIFIED_CALL';

export interface CounterpartyAssessment {
  classification: CounterpartyReputationClass;
  address?: string;
  name?: string;
  role?: string;
  verifiedSource?: string;
  chainScoped: boolean;
}

export interface ExposureAssessment {
  grants?: Array<Pick<DecodedAction, 'spender'|'tokenAddress'|'amountRaw'|'deadline'|'sigDeadline'|'allowanceScope'|'isUnlimited'>>;
  classification: PermissionExposureClass;
  isUnlimited: boolean;
  isTimeBounded: boolean;
  deadline?: string;
  sigDeadline?: string;
  hasPersistentApproval?: boolean;
  hasPermit2Allowance?: boolean;
  tokenAddress?: string;
  tokenSymbol?: string;
  amountRaw?: string;
}

export interface AnalysisConfidenceAssessment {
  classification: AnalysisConfidenceClass;
  unresolvedItems: string[];
}

export interface AssessmentSummary {
  counterparty: CounterpartyAssessment;
  exposure: ExposureAssessment;
  confidence: AnalysisConfidenceAssessment;
  simulationPerformed: false;
}

export interface InspectionResult {
  buildId?: string;
  blockedByNetworkPolicy?: boolean;
  policyMode?: 'mainnet' | 'sepolia_closed_beta' | 'dev';
  request: InspectionRequest;
  verdict: Verdict;
  headline: string;
  decoded: DecodedAction;
  assessment?: AssessmentSummary;
  findings: RiskFinding[];
  limitations: string[];
  onChain: OnChainContext;
  gasEstimate?: GasEstimateInfo;
  networkLog: NetworkLogEntry[];
  reputationVersion: string;
}

export interface ExtensionSettings {
  enabled: boolean;
  rpcEnrichmentEnabled: boolean;
  abiLookupEnabled: boolean;
  customRpcUrl: string;
  locale?: Locale;
  theme?: ThemePreference;
  betaAcknowledged?: boolean;
  mainnetOnboardingCompleted?: boolean;
}

export type UserDecision = 'ALLOW' | 'BLOCK';

export type ReviewResolution = 'explicit'|'closed'|'expired'|'interrupted'|'policy';

export interface HistoryRecord {
  resolution?: ReviewResolution;
  requestId: string;
  timestamp: string;
  origin: string;
  method: InterceptedMethod;
  verdict: Verdict;
  headline: string;
  decision: UserDecision;
  result: InspectionResult;
}

import { viewModel } from './inspectionFacts';
import { extractDisplayAccount } from './format';
import type {
  DecodedAction,
  InspectionResult,
  NetworkLogEntry,
  RiskFinding,
  UserDecision, ReviewResolution,
} from './types';

export interface SanitizedReport {
  schema: 'approval-lens-report/v1';
  generatedAt: string;
  buildId?: string;
  inspectedAt?: string;
  gasLimit?: string;
  reputationVersion: string;
  decision?: UserDecision;
  resolution?: ReviewResolution;
  verdict: InspectionResult['verdict'];
  headline: string;
  origin: string;
  topLevelOrigin?: string;
  walletName?: string;
  method: InspectionResult['request']['method'];
  chainIdHex?: string;
  payloadHash: string;
  decoded: InspectionResult['decoded'];
  assessment?: InspectionResult['assessment'];
  findings: InspectionResult['findings'];
  limitations: string[];
  onChain: InspectionResult['onChain'];
  networkLog: InspectionResult['networkLog'];
  redactionNotice: string;
}

const EVM_ADDRESS_GLOBAL_RE = /0x[0-9a-fA-F]{40}/g;
const URL_IN_TEXT_RE = /https?:\/\/[^\s"'<>]+/gi;

function redactAddress(addr?: string): string | undefined {
  if (!addr || !/^0x[0-9a-fA-F]{40}$/.test(addr)) return addr;
  return `${addr.slice(0, 6)}...${addr.slice(-4)} (redacted)`;
}

function sanitizeOrigin(urlOrOrigin: string): string {
  try {
    return new URL(urlOrOrigin).origin;
  } catch {
    return urlOrOrigin.split('?')[0].split('#')[0];
  }
}

function scrubUrlsAndSensitiveAddresses(
  text: string,
  sensitiveLowerAddrs: ReadonlySet<string>,
): string {
  const withoutUrlSecrets = text.replace(URL_IN_TEXT_RE, (rawUrl) => {
    try {
      return new URL(rawUrl).origin;
    } catch {
      return rawUrl.split('?')[0].split('#')[0];
    }
  });

  if (sensitiveLowerAddrs.size === 0) return withoutUrlSecrets;
  // A bytes32 tuple member can also contain an ABI-padded beneficiary.
  const scrubbed = withoutUrlSecrets.replace(/0x0{24}([a-f0-9]{40})(?![a-f0-9])/gi,
    (full,hex:string)=>sensitiveLowerAddrs.has('0x'+hex.toLowerCase())? '(redacted)' : full);
  return scrubbed.replace(EVM_ADDRESS_GLOBAL_RE, (matched) =>
    sensitiveLowerAddrs.has(matched.toLowerCase())
      ? `${matched.slice(0, 6)}...${matched.slice(-4)} (redacted)`
      : matched,
  );
}

function redactIfSensitiveAddress(
  addr: string | undefined,
  sensitiveLowerAddrs: ReadonlySet<string>,
): string | undefined {
  if (!addr) return addr;
  if (/^0x[0-9a-fA-F]{40}$/.test(addr) && sensitiveLowerAddrs.has(addr.toLowerCase())) {
    return redactAddress(addr);
  }
  return scrubUrlsAndSensitiveAddresses(addr, sensitiveLowerAddrs);
}

function sanitizeDecodedAction(
  decoded: DecodedAction,
  sensitiveLowerAddrs: ReadonlySet<string>,
  account?: string,
): DecodedAction {
  return {
    ...decoded,
    spender: redactIfSensitiveAddress(decoded.spender, sensitiveLowerAddrs),
    summary: scrubUrlsAndSensitiveAddresses(decoded.summary, sensitiveLowerAddrs),
    owner: decoded.owner
      ? redactAddress(decoded.owner)
      : undefined,
    recipientIsAccount: account && decoded.recipient?.toLowerCase()===account.toLowerCase() ? true : undefined,
    recipient: redactIfSensitiveAddress(decoded.recipient, sensitiveLowerAddrs),
    rawPreview: decoded.kind !== 'UNKNOWN_CALLDATA' && decoded.rawPreview
      ? scrubUrlsAndSensitiveAddresses(decoded.rawPreview, sensitiveLowerAddrs)
      : undefined,
    decodedArgs: decoded.decodedArgs?.map((arg) => ({
      ...arg,
      value: scrubUrlsAndSensitiveAddresses(arg.value, sensitiveLowerAddrs),
    })),
    siweDetails: decoded.siweDetails
      ? {
          ...decoded.siweDetails,
          uri: decoded.siweDetails.uri
            ? sanitizeOrigin(decoded.siweDetails.uri)
            : undefined,
        }
      : undefined,
    subActions: decoded.subActions?.map((sub) =>
      sanitizeDecodedAction(sub, sensitiveLowerAddrs, account),
    ),
    seaportDetails: decoded.seaportDetails
      ? {
          ...decoded.seaportDetails,
          recipients: decoded.seaportDetails.recipients.map(
            (r) => redactIfSensitiveAddress(r, sensitiveLowerAddrs) ?? r,
          ),
        }
      : undefined,
    cowOrderDetails: decoded.cowOrderDetails
      ? {
          ...decoded.cowOrderDetails,
          receiver: redactIfSensitiveAddress(
            decoded.cowOrderDetails.receiver,
            sensitiveLowerAddrs,
          ),
        }
      : undefined,
  };
}

function sanitizeFindings(
  findings: readonly RiskFinding[],
  sensitiveLowerAddrs: ReadonlySet<string>,
): RiskFinding[] {
  return findings.map((f) => ({
    ...f,
    title: scrubUrlsAndSensitiveAddresses(f.title, sensitiveLowerAddrs),
    explanation: scrubUrlsAndSensitiveAddresses(f.explanation, sensitiveLowerAddrs),
    details: f.details
      ? Object.fromEntries(
          Object.entries(f.details).map(([k, v]) => [
            k,
            typeof v === 'string'
              ? scrubUrlsAndSensitiveAddresses(v, sensitiveLowerAddrs)
              : v,
          ]),
        )
      : undefined,
  }));
}

function sanitizeNetworkLog(
  entries: readonly NetworkLogEntry[],
  sensitiveLowerAddrs: ReadonlySet<string>,
): NetworkLogEntry[] {
  return entries.map((entry) => ({
    ...entry,
    target: scrubUrlsAndSensitiveAddresses(entry.target, sensitiveLowerAddrs),
    purpose: scrubUrlsAndSensitiveAddresses(entry.purpose, sensitiveLowerAddrs),
    detail: entry.detail
      ? scrubUrlsAndSensitiveAddresses(entry.detail, sensitiveLowerAddrs)
      : undefined,
  }));
}

export function buildSanitizedReport(
  result: InspectionResult,
  decision?: UserDecision,
  resolution?: ReviewResolution,
): SanitizedReport {
  const sensitiveLowerAddrs = new Set<string>();
  const candidates = [
    result.request.account,
    result.decoded.owner,
    result.onChain.allowanceOwner,
    extractDisplayAccount(result.request, result.decoded),
  ];
  for (const addr of candidates) {
    if (addr && /^0x[0-9a-fA-F]{40}$/.test(addr)) {
      sensitiveLowerAddrs.add(addr.toLowerCase());
    }
  }

  // Bind before shortening addresses. Equal prefixes and suffixes do not prove identity.
  const verifiedRead = !result.request.account ||
    result.request.account.toLowerCase() === result.decoded.owner?.toLowerCase();
  const report:SanitizedReport = {
    schema: 'approval-lens-report/v1',
    generatedAt: new Date().toISOString(),
    buildId: result.buildId,
    inspectedAt: result.request.createdAt,
    gasLimit: result.gasEstimate?.gasLimit,
    reputationVersion: result.reputationVersion,
    decision,
    resolution,
    verdict: result.verdict,
    headline: scrubUrlsAndSensitiveAddresses(result.headline, sensitiveLowerAddrs),
    origin: sanitizeOrigin(result.request.origin),
    topLevelOrigin: result.request.topLevelOrigin
      ? sanitizeOrigin(result.request.topLevelOrigin)
      : undefined,
    walletName: result.request.walletName,
    method: result.request.method,
    chainIdHex: result.request.chainIdHex,
    payloadHash: result.request.payloadHash,
    decoded: sanitizeDecodedAction(result.decoded, sensitiveLowerAddrs, result.request.account),
    assessment: result.assessment && {
      ...result.assessment,
      counterparty: { ...result.assessment.counterparty,
        address: redactIfSensitiveAddress(result.assessment.counterparty.address, sensitiveLowerAddrs) },
    },
    findings: sanitizeFindings(result.findings, sensitiveLowerAddrs),
    limitations: result.limitations,
    onChain: {
      ...result.onChain,
      currentAllowanceRaw: verifiedRead ? viewModel(result,'en').currentRaw : undefined,
      allowanceOwner: result.onChain.allowanceOwner
        ? redactAddress(result.onChain.allowanceOwner)
        : undefined,
    },
    networkLog: sanitizeNetworkLog(result.networkLog, sensitiveLowerAddrs),
    redactionNotice:
      'Active wallet/owner address occurrences redacted across decoded fields and URL paths/queries/fragments stripped. Target contracts, spenders, amounts, and payload SHA-256 are retained for security triage — verify personal message previews before sharing externally.',
  };
  // Apply the same redaction to nested optional metadata and future string fields.
  // Keep the payload digest unchanged even if it happens to contain an address.
  const scrub = (value:unknown):unknown => {
    if (typeof value === 'string') return scrubUrlsAndSensitiveAddresses(value,sensitiveLowerAddrs);
    if (Array.isArray(value)) return value.map(scrub);
    if (value && typeof value==='object') return Object.fromEntries(
      Object.entries(value).map(([key,item])=>[key,scrub(item)]));
    return value;
  };
  return {...scrub(report) as SanitizedReport,payloadHash:report.payloadHash};
}

export { escapeHtml } from './htmlReport/escape';
export { renderHtmlReport } from './htmlReport/render';

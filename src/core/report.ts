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

const URL_IN_TEXT_RE = /https?:\/\/[^\s"'<>]+/gi;

// Compile once per export. Only validated 20-byte hex strings enter the expression.
// A message can contain an address without 0x, even next to other hex characters.
function sensitiveAddressPattern(result: InspectionResult): RegExp | undefined {
  const addresses = new Set<string>();
  const add = (value?: string) => {
    if (typeof value !== 'string') return;
    const hex = value.match(/^(?:0x)?([a-f0-9]{40})$/i)?.[1];
    if (hex) addresses.add(hex.toLowerCase());
  };
  const visit = (action: DecodedAction) => {
    add(action.owner);
    if (action.depositor && !/^0x0{40}$/i.test(action.depositor)) add(action.depositor);
    action.subActions?.forEach(visit);
  };
  add(result.request.account);
  add(result.onChain.allowanceOwner);
  add(extractDisplayAccount(result.request, result.decoded));
  visit(result.decoded);
  return addresses.size ? new RegExp('(?:0x)?(' + [...addresses].join('|') + ')', 'gi') : undefined;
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
  sensitive: RegExp | undefined,
): string {
  const withoutUrlSecrets = text.replace(URL_IN_TEXT_RE, (rawUrl) => {
    try {
      return new URL(rawUrl).origin;
    } catch {
      return rawUrl.split('?')[0].split('#')[0];
    }
  });

  if (!sensitive) return withoutUrlSecrets;
  return withoutUrlSecrets.replace(sensitive, (_, hex: string) =>
    `0x${hex.slice(0, 4)}...${hex.slice(-4)} (redacted)`,
  );
}

function redactIfSensitiveAddress(addr: string | undefined, sensitive: RegExp | undefined) {
  return addr && scrubUrlsAndSensitiveAddresses(addr, sensitive);
}

function sanitizeDecodedAction(
  decoded: DecodedAction,
  sensitive: RegExp | undefined,
  account?: string,
): DecodedAction {
  const freeText = decoded.kind === 'PERSONAL_SIGN' || decoded.kind === 'TYPED_DATA_GENERIC';
  const omitPreview = decoded.kind === 'UNKNOWN_CALLDATA' || (freeText && !sensitive);
  return {
    ...decoded,
    spender: redactIfSensitiveAddress(decoded.spender, sensitive),
    summary: scrubUrlsAndSensitiveAddresses(decoded.summary, sensitive),
    owner: redactIfSensitiveAddress(decoded.owner, sensitive),
    recipientIsAccount: account && decoded.recipient?.toLowerCase()===account.toLowerCase() ? true : undefined,
    recipient: redactIfSensitiveAddress(decoded.recipient, sensitive),
    rawPreview: !omitPreview && decoded.rawPreview
      ? scrubUrlsAndSensitiveAddresses(decoded.rawPreview, sensitive)
      : undefined,
    decodedArgs: decoded.decodedArgs?.map((arg) => ({
      ...arg,
      value: scrubUrlsAndSensitiveAddresses(arg.value, sensitive),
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
      sanitizeDecodedAction(sub, sensitive, account),
    ),
    seaportDetails: decoded.seaportDetails
      ? {
          ...decoded.seaportDetails,
          recipients: decoded.seaportDetails.recipients.map(
            (r) => redactIfSensitiveAddress(r, sensitive) ?? r,
          ),
        }
      : undefined,
    cowOrderDetails: decoded.cowOrderDetails
      ? {
          ...decoded.cowOrderDetails,
          receiver: redactIfSensitiveAddress(
            decoded.cowOrderDetails.receiver,
            sensitive,
          ),
        }
      : undefined,
  };
}

function sanitizeFindings(
  findings: readonly RiskFinding[],
  sensitive: RegExp | undefined,
): RiskFinding[] {
  return findings.map((f) => ({
    ...f,
    title: scrubUrlsAndSensitiveAddresses(f.title, sensitive),
    explanation: scrubUrlsAndSensitiveAddresses(f.explanation, sensitive),
    details: f.details
      ? Object.fromEntries(
          Object.entries(f.details).map(([k, v]) => [
            k,
            typeof v === 'string'
              ? scrubUrlsAndSensitiveAddresses(v, sensitive)
              : v,
          ]),
        )
      : undefined,
  }));
}

function sanitizeNetworkLog(
  entries: readonly NetworkLogEntry[],
  sensitive: RegExp | undefined,
): NetworkLogEntry[] {
  return entries.map((entry) => ({
    ...entry,
    target: scrubUrlsAndSensitiveAddresses(entry.target, sensitive),
    purpose: scrubUrlsAndSensitiveAddresses(entry.purpose, sensitive),
    detail: entry.detail
      ? scrubUrlsAndSensitiveAddresses(entry.detail, sensitive)
      : undefined,
  }));
}

export function buildSanitizedReport(
  result: InspectionResult,
  decision?: UserDecision,
  resolution?: ReviewResolution,
): SanitizedReport {
  const sensitive = sensitiveAddressPattern(result);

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
    headline: scrubUrlsAndSensitiveAddresses(result.headline, sensitive),
    origin: sanitizeOrigin(result.request.origin),
    topLevelOrigin: result.request.topLevelOrigin
      ? sanitizeOrigin(result.request.topLevelOrigin)
      : undefined,
    walletName: result.request.walletName,
    method: result.request.method,
    chainIdHex: result.request.chainIdHex,
    payloadHash: result.request.payloadHash,
    decoded: sanitizeDecodedAction(result.decoded, sensitive, result.request.account),
    assessment: result.assessment && {
      ...result.assessment,
      counterparty: { ...result.assessment.counterparty,
        address: redactIfSensitiveAddress(result.assessment.counterparty.address, sensitive) },
    },
    findings: sanitizeFindings(result.findings, sensitive),
    limitations: result.limitations,
    onChain: {
      ...result.onChain,
      currentAllowanceRaw: verifiedRead ? viewModel(result,'en').currentRaw : undefined,
      allowanceOwner: redactIfSensitiveAddress(result.onChain.allowanceOwner, sensitive),
    },
    networkLog: sanitizeNetworkLog(result.networkLog, sensitive),
    redactionNotice:
      'Active wallet/owner address occurrences redacted across decoded fields and URL paths/queries/fragments stripped. Target contracts, spenders, amounts, and payload SHA-256 are retained for security triage — verify personal message previews before sharing externally.',
  };
  // Apply the same redaction to nested optional metadata and future string fields.
  // Keep the payload digest unchanged even if it happens to contain an address.
  const scrub = (value:unknown):unknown => {
    if (typeof value === 'string') return scrubUrlsAndSensitiveAddresses(value,sensitive);
    if (Array.isArray(value)) return value.map(scrub);
    if (value && typeof value==='object') return Object.fromEntries(
      Object.entries(value).map(([key,item])=>[key,scrub(item)]));
    return value;
  };
  return {...scrub(report) as SanitizedReport,payloadHash:report.payloadHash};
}

export { escapeHtml } from './htmlReport/escape';
export { renderHtmlReport } from './htmlReport/render';

import { formatDeadline } from './format';
import {
  checkMaliciousAddress,
  isRecognizedProtocolSpender,
  lookupKnownContract,
  RECOGNIZED_DEFI_SPENDER_ROLES,
} from './reputation';
import type {
  AnalysisConfidenceClass,
  AssessmentSummary,
  CounterpartyAssessment,
  DecodedAction,
  ExposureAssessment,
  Locale,
  PermissionExposureClass,
  RiskFinding,
  Verdict,
} from './types';

const CALIBRATABLE_EXPOSURE_FINDING_IDS = new Set([
  'UNLIMITED_ERC20_APPROVAL',
  'MULTICALL_HIDDEN_UNLIMITED_APPROVAL',
  'PERMIT2_UNLIMITED',
  'PERMIT2_SIGNATURE',
]);

function flattenTree(root: DecodedAction): DecodedAction[] {
  const out: DecodedAction[] = [root];
  if (root.subActions) {
    for (const sub of root.subActions) {
      out.push(...flattenTree(sub));
    }
  }
  return out;
}

function isPermissionGrantAction(act: DecodedAction): boolean {
  if (act.kind === 'ERC20_APPROVE') {
    return act.amountRaw !== '0';
  }
  if (act.kind === 'ERC20_INCREASE_ALLOWANCE') {
    return act.amountRaw !== '0';
  }
  if (act.kind === 'NFT_SET_APPROVAL_FOR_ALL') {
    return act.approved === true;
  }
  if (act.kind === 'EIP2612_PERMIT') {
    return act.approved !== false && act.amountRaw !== '0';
  }
  return (
    act.kind === 'PERMIT2_SINGLE' ||
    act.kind === 'PERMIT2_BATCH' ||
    act.kind === 'PERMIT2_TRANSFER_FROM' ||
    act.kind === 'EIP7702_AUTHORIZATION'
  );
}

function hasValidNonZeroDeadline(deadline?: string): boolean {
  if (!deadline) return false;
  try {
    return BigInt(deadline) > 0n;
  } catch {
    return false;
  }
}

function hasFiniteAllowanceExpiration(deadline?: string): boolean {
  if (!deadline) return false;
  try {
    const val = BigInt(deadline);
    return val >= 0n && val < (1n << 48n) - 1n;
  } catch {
    return false;
  }
}

export function buildAssessmentSummary(params: {
  decoded: DecodedAction;
  findings: RiskFinding[];
  chainId?: number;
  rpcEnabled: boolean;
  tokenSymbol?: string;
}): AssessmentSummary {
  const { decoded, findings, chainId, rpcEnabled, tokenSymbol } = params;
  const actions = flattenTree(decoded);
  const permActions = actions.filter(isPermissionGrantAction);

  // 1. Counterparty Reputation
  let counterparty: CounterpartyAssessment = {
    classification: 'UNVERIFIED_EXTERNAL',
    chainScoped: false,
  };

  const hasMaliciousFinding = findings.some(
    (f) =>
      f.id === 'KNOWN_MALICIOUS_ORIGIN' ||
      f.id === 'KNOWN_MALICIOUS_ADDRESS' ||
      f.id === 'ZERO_ADDRESS_INTERACTION',
  );

  if (hasMaliciousFinding) {
    const primaryBad =
      actions.map((a) => a.spender ?? a.recipient ?? a.targetContract).find((a) => checkMaliciousAddress(a)) ??
      decoded.spender ??
      decoded.targetContract;
    const match = checkMaliciousAddress(primaryBad);
    counterparty = {
      classification: 'KNOWN_MALICIOUS',
      address: primaryBad,
      name: match?.label,
      chainScoped: false,
    };
  } else if (permActions.length > 0) {
    const spenders = permActions.map((a) => a.spender).filter((s): s is string => Boolean(s));
    const recognizedList = spenders.map((s) =>
      isRecognizedProtocolSpender(s, chainId, RECOGNIZED_DEFI_SPENDER_ROLES),
    );
    const allSpendersRecognized =
      spenders.length === permActions.length &&
      spenders.length > 0 &&
      recognizedList.every((m) => m !== null);

    // Pick highest-relevance counterparty (prefer non-Permit2 router if present in batch, otherwise first)
    const preferredMatch =
      recognizedList.find((m) => m && m.role !== 'permit2_escrow') ??
      recognizedList[0] ??
      lookupKnownContract(spenders[0], chainId);

    if (allSpendersRecognized && preferredMatch) {
      counterparty = {
        classification: 'RECOGNIZED_PROTOCOL_ROLE',
        address: preferredMatch.address,
        name: preferredMatch.name,
        role: preferredMatch.role,
        verifiedSource: preferredMatch.verifiedSource,
        chainScoped: true,
      };
    } else {
      const firstSpender = spenders[0] ?? decoded.spender ?? decoded.targetContract;
      const knownAny = firstSpender ? lookupKnownContract(firstSpender, chainId) : null;
      counterparty = {
        classification: 'UNVERIFIED_EXTERNAL',
        address: firstSpender,
        name: knownAny?.name,
        role: knownAny?.role,
        verifiedSource: knownAny?.verifiedSource,
        chainScoped: Boolean(knownAny && knownAny.chainIds?.includes(chainId ?? -1)),
      };
    }
  } else {
    const thirdPartyFinding = findings.find(
      (f) => f.id === 'THIRD_PARTY_RECIPIENT' || f.id === 'COW_THIRD_PARTY_RECEIVER',
    );
    const primaryAddr = thirdPartyFinding
      ? String(
          thirdPartyFinding.details?.recipient ??
            thirdPartyFinding.details?.receiver ??
            decoded.recipient ??
            decoded.targetContract ??
            '',
        )
      : decoded.kind === 'PROTOCOL_CALL'
        ? decoded.targetContract
        : decoded.spender ?? decoded.recipient ?? decoded.targetContract;
    const known = !thirdPartyFinding && primaryAddr ? lookupKnownContract(primaryAddr, chainId) : null;
    if (known?.role && known.verifiedSource && chainId !== undefined && known.chainIds?.includes(chainId)) {
      counterparty = {
        classification: 'RECOGNIZED_PROTOCOL_ROLE',
        address: known.address,
        name: known.name,
        role: known.role,
        verifiedSource: known.verifiedSource,
        chainScoped: true,
      };
    } else {
      counterparty = {
        classification: 'UNVERIFIED_EXTERNAL',
        address: primaryAddr,
        name: known?.name,
        chainScoped: false,
      };
    }
  }

  // 2. Permission Exposure
  // Important semantic invariant:
  // - EIP-2612 `deadline` only bounds when the signed permit can be submitted (`sigDeadline`),
  //   NOT the lifetime of the resulting ERC-20 allowance on-chain (which persists until consumed, changed, or revoked).
  // - Permit2 AllowanceTransfer (`PERMIT2_SINGLE`, `PERMIT2_BATCH`, on-chain `Permit2.approve`) has an actual
  //   on-chain allowance `expiration` (`deadline`), distinct from any off-chain `sigDeadline`.
  // - Permit2 SignatureTransfer (`PERMIT2_TRANSFER_FROM`) authorizes a one-time nonce-bound transfer (`ONE_TIME_PERMIT`),
  //   not an ongoing standing allowance.
  let exposureClass: PermissionExposureClass = 'NONE';
  let isUnlimited = false;
  let isTimeBounded = false;
  let deadline: string | undefined;
  let sigDeadline: string | undefined;
  let primaryExposureAction: DecodedAction | undefined;

  const authAction = actions.find((a) => a.kind === 'EIP7702_AUTHORIZATION');
  const nftAllAction = actions.find((a) => a.kind === 'NFT_SET_APPROVAL_FOR_ALL' && a.approved);
  const hasPersistentApproval = permActions.some(
    (a) =>
      (a.kind === 'ERC20_APPROVE' ||
        a.kind === 'ERC20_INCREASE_ALLOWANCE' ||
        a.kind === 'EIP2612_PERMIT') &&
      a.allowanceScope !== 'time_bounded_permit2',
  );
  const hasPermit2Allowance = permActions.some(
    (a) =>
      a.allowanceScope === 'time_bounded_permit2' ||
      a.kind === 'PERMIT2_SINGLE' ||
      a.kind === 'PERMIT2_BATCH',
  );

  const persistentUnlimited = permActions.find(
    (a) =>
      ((a.kind === 'ERC20_APPROVE' ||
        a.kind === 'ERC20_INCREASE_ALLOWANCE' ||
        a.kind === 'EIP2612_PERMIT') &&
        a.allowanceScope !== 'time_bounded_permit2' &&
        a.isUnlimited) ||
      ((a.allowanceScope === 'time_bounded_permit2' ||
        a.kind === 'PERMIT2_SINGLE' ||
        a.kind === 'PERMIT2_BATCH') &&
        a.isUnlimited &&
        !hasFiniteAllowanceExpiration(a.deadline)),
  );
  const timeBoundedPermit2Action = permActions.find(
    (a) =>
      (a.allowanceScope === 'time_bounded_permit2' ||
        a.kind === 'PERMIT2_SINGLE' ||
        a.kind === 'PERMIT2_BATCH') &&
      hasFiniteAllowanceExpiration(a.deadline),
  );
  const broadTimeBounded = permActions.find(
    (a) =>
      a.isUnlimited &&
      (a.allowanceScope === 'time_bounded_permit2' ||
        a.kind === 'PERMIT2_SINGLE' ||
        a.kind === 'PERMIT2_BATCH') &&
      hasFiniteAllowanceExpiration(a.deadline),
  );
  const oneTimeSignatureTransfer = permActions.find((a) => a.kind === 'PERMIT2_TRANSFER_FROM');
  const cappedTemporaryPermit2 = permActions.find(
    (a) =>
      !a.isUnlimited &&
      (a.allowanceScope === 'time_bounded_permit2' ||
        a.kind === 'PERMIT2_SINGLE' ||
        a.kind === 'PERMIT2_BATCH') &&
      hasFiniteAllowanceExpiration(a.deadline),
  );
  const cappedPersistent = permActions.find(
    (a) =>
      !a.isUnlimited &&
      (((a.kind === 'ERC20_APPROVE' ||
        a.kind === 'ERC20_INCREASE_ALLOWANCE' ||
        a.kind === 'EIP2612_PERMIT') &&
        a.allowanceScope !== 'time_bounded_permit2') ||
        ((a.allowanceScope === 'time_bounded_permit2' ||
          a.kind === 'PERMIT2_SINGLE' ||
          a.kind === 'PERMIT2_BATCH') &&
          !hasFiniteAllowanceExpiration(a.deadline))),
  );

  if (authAction) {
    exposureClass = 'ACCOUNT_DELEGATION';
    isUnlimited = true;
    primaryExposureAction = authAction;
  } else if (nftAllAction) {
    exposureClass = 'NFT_COLLECTION_WIDE';
    isUnlimited = true;
    primaryExposureAction = nftAllAction;
  } else if (persistentUnlimited) {
    exposureClass = 'BROAD_PERSISTENT';
    isUnlimited = true;
    isTimeBounded = false;
    // Preserve Permit2 allowance expiry alongside persistent ERC-20 grant ONLY when both exist in a batch
    if (timeBoundedPermit2Action?.deadline) {
      deadline = timeBoundedPermit2Action.deadline;
    }
    sigDeadline =
      persistentUnlimited.kind === 'EIP2612_PERMIT'
        ? (persistentUnlimited.sigDeadline ?? persistentUnlimited.deadline)
        : persistentUnlimited.sigDeadline;
    primaryExposureAction = persistentUnlimited;
  } else if (broadTimeBounded) {
    exposureClass = 'BROAD_TIME_BOUNDED';
    isUnlimited = true;
    isTimeBounded = true;
    deadline = broadTimeBounded.deadline;
    sigDeadline = broadTimeBounded.sigDeadline;
    primaryExposureAction = broadTimeBounded;
  } else if (oneTimeSignatureTransfer) {
    exposureClass = 'ONE_TIME_PERMIT';
    isUnlimited = Boolean(oneTimeSignatureTransfer.isUnlimited);
    isTimeBounded = false;
    sigDeadline = oneTimeSignatureTransfer.sigDeadline ?? oneTimeSignatureTransfer.deadline;
    primaryExposureAction = oneTimeSignatureTransfer;
  } else if (cappedTemporaryPermit2) {
    exposureClass = 'CAPPED_TEMPORARY';
    isUnlimited = false;
    isTimeBounded = true;
    deadline = cappedTemporaryPermit2.deadline;
    sigDeadline = cappedTemporaryPermit2.sigDeadline;
    primaryExposureAction = cappedTemporaryPermit2;
  } else if (cappedPersistent) {
    exposureClass = 'CAPPED_PERSISTENT';
    isUnlimited = false;
    isTimeBounded = false;
    sigDeadline =
      cappedPersistent.kind === 'EIP2612_PERMIT'
        ? (cappedPersistent.sigDeadline ?? cappedPersistent.deadline)
        : cappedPersistent.sigDeadline;
    primaryExposureAction = cappedPersistent;
  }

  const exposure: ExposureAssessment = {
    classification: exposureClass,
    isUnlimited,
    isTimeBounded,
    deadline,
    sigDeadline,
    hasPersistentApproval,
    hasPermit2Allowance,
    tokenAddress: primaryExposureAction?.tokenAddress ?? decoded.tokenAddress,
    tokenSymbol: decoded.functionName === 'Permit2.PermitBatchTransferFrom' ? undefined :
      lookupKnownContract(primaryExposureAction?.tokenAddress, chainId)?.symbol ?? tokenSymbol,
    amountRaw: primaryExposureAction?.amountRaw,
  };

  // 3. Analysis Confidence
  const unresolvedItems: string[] = [];
  const hasUnverifiedCall =
    decoded.kind === 'UNKNOWN_CALLDATA' ||
    decoded.kind === 'TYPED_DATA_GENERIC' ||
    actions.some(
      (a) =>
        a.kind === 'UNKNOWN_CALLDATA' ||
        a.kind === 'CONTRACT_DEPLOYMENT' ||
        a.abiSource === 'fourbyte_unverified',
    );
  const hasPartialDecode = actions.some(
    (a) =>
      a.isPartialDecode ||
      a.kind === 'SOURCIFY_DECODED' ||
      a.kind === 'COW_ORDER' ||
      a.kind === 'SEAPORT_ORDER' ||
      a.kind === 'BLUR_ORDER',
  );

  let confidenceClass: AnalysisConfidenceClass = 'DECODED_STATIC';
  if (hasUnverifiedCall) {
    confidenceClass = 'UNVERIFIED_CALL';
    unresolvedItems.push('One or more call payloads or schemas did not match a verified local ABI.');
  } else if (hasPartialDecode) {
    confidenceClass = 'PARTIAL_DECODE';
    const urExec = actions.find((a) => a.functionName?.startsWith('UniversalRouter.execute'));
    if (urExec) {
      if (urExec.unsupportedCommands && urExec.unsupportedCommands.length > 0) {
        unresolvedItems.push(
          `Universal Router decoded statically except unsupported/partial command(s): ${urExec.unsupportedCommands.join(', ')}.`,
        );
      } else {
        unresolvedItems.push(
          'Universal Router commands and declared minimum outputs were inspected statically; actual execution balance changes and pool liquidity are not simulated.',
        );
      }
    } else {
      unresolvedItems.push(
        'Contract method or order structure is only partially inspected statically; internal state effects remain unverified.',
      );
    }
  }

  // Never claim "No ongoing allowance" when execution includes unverified or partially decoded commands
  if (exposure.classification === 'NONE' && confidenceClass !== 'DECODED_STATIC') {
    exposure.classification = 'UNCONFIRMED_PARTIAL';
  }

  if (!rpcEnabled) {
    unresolvedItems.push(
      'On-chain RPC checks disabled: live allowance, spender bytecode, and proxy slots were not queried.',
    );
  }
  unresolvedItems.push('Full EVM execution simulation was not performed.');

  return {
    counterparty,
    exposure,
    confidence: {
      classification: confidenceClass,
      unresolvedItems,
    },
    simulationPerformed: false,
  };
}

/**
 * Determines whether a request with broad permission findings qualifies for the neutral
 * `PERMISSION_NOTICE` presentation instead of an alarming `HIGH_RISK` alert.
 *
 * Strict security invariants:
 * - Never calibrates malicious, CRITICAL, unanalyzed, wrong-chain, expired, proxy, third-party
 *   recipient, EOA-spender, NFT-collection-wide, or marketplace orders.
 * - Requires EVERY permission spender AND EVERY executed contract call to resolve to an
 *   independently verified, chain-scoped contract in local reputation data.
 */
export function qualifiesForPermissionNotice(params: {
  decoded: DecodedAction;
  findings: RiskFinding[];
  assessment: AssessmentSummary;
  chainId?: number;
}): boolean {
  const { decoded, findings, assessment, chainId } = params;

  if (chainId === undefined || !Number.isFinite(chainId)) {
    return false;
  }

  if (assessment.counterparty.classification !== 'RECOGNIZED_PROTOCOL_ROLE') {
    return false;
  }

  if (findings.some((f) => f.severity === 'CRITICAL')) {
    return false;
  }

  const actions = flattenTree(decoded);
  if (
    decoded.kind === 'UNKNOWN_CALLDATA' ||
    decoded.kind === 'TYPED_DATA_GENERIC' ||
    actions.some(
      (a) =>
        a.kind === 'UNKNOWN_CALLDATA' ||
        a.kind === 'CONTRACT_DEPLOYMENT' ||
        a.abiSource === 'fourbyte_unverified',
    )
  ) {
    return false;
  }

  // Keep standalone unlimited Permit2 SignatureTransfer conservative
  if (decoded.kind === 'PERMIT2_TRANSFER_FROM' && decoded.isUnlimited) {
    return false;
  }

  // Disallow any HIGH finding outside calibrated token/Permit2 exposure findings
  const highFindings = findings.filter((f) => f.severity === 'HIGH');
  if (highFindings.length === 0) {
    return false;
  }
  if (highFindings.some((f) => !CALIBRATABLE_EXPOSURE_FINDING_IDS.has(f.id))) {
    return false;
  }

  // Identity cannot compensate for unresolved execution effects or missing scope.
  if (assessment.confidence.classification !== 'DECODED_STATIC' ||
      findings.some((f) => f.severity === 'MEDIUM') ||
      actions.some((act) => act.unsupportedCommands?.length)) return false;

  // Every permission spender must hold an independently verified, chain-scoped DeFi spender role
  const permActions = actions.filter(isPermissionGrantAction);
  if (permActions.length === 0) {
    return false;
  }
  for (const act of permActions) {
    if (act.allowanceScope === 'time_bounded_permit2' || act.kind.startsWith('PERMIT2_')) {
      if (lookupKnownContract(act.targetContract ?? decoded.targetContract, chainId)?.role !== 'permit2_escrow') return false;
      if (act.kind !== 'PERMIT2_TRANSFER_FROM' && !hasValidNonZeroDeadline(act.deadline)) return false;
      if (act.kind !== 'ERC20_APPROVE' && !hasValidNonZeroDeadline(act.sigDeadline ?? decoded.sigDeadline)) return false;
    }
    if (act.kind === 'ERC20_APPROVE' && act.allowanceScope !== 'time_bounded_permit2' &&
        lookupKnownContract(act.tokenAddress, chainId)?.role !== 'canonical_token') return false;
    if (!isRecognizedProtocolSpender(act.spender, chainId, RECOGNIZED_DEFI_SPENDER_ROLES)) {
      return false;
    }
  }

  // Every contract call bundled in the batch must also target a chain-scoped verified contract
  for (const act of actions) {
    if (act.kind === 'PROTOCOL_CALL') {
      const targetMatch = lookupKnownContract(act.targetContract, chainId);
      if (
        !targetMatch ||
        !targetMatch.role ||
        !targetMatch.verifiedSource ||
        !targetMatch.chainIds?.includes(chainId)
      ) {
        return false;
      }
    }
  }

  return true;
}

export function formatDeadlineSummaryHint(deadline?: string, locale: Locale = 'en'): string | null {
  if (!hasValidNonZeroDeadline(deadline)) return null;
  return formatDeadline(deadline, locale);
}

export function pickCalibratedVerdict(params: {
  verdict: Verdict;
  decoded: DecodedAction;
  findings: RiskFinding[];
  assessment: AssessmentSummary;
  chainId?: number;
}): { verdict: Verdict; isPermissionNotice: boolean } {
  const { verdict, decoded, findings, assessment, chainId } = params;
  if (
    verdict === 'HIGH_RISK' &&
    qualifiesForPermissionNotice({ decoded, findings, assessment, chainId })
  ) {
    return { verdict: 'PERMISSION_NOTICE', isPermissionNotice: true };
  }
  return { verdict, isPermissionNotice: false };
}

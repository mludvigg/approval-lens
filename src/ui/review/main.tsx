import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { countExecutedExternalQueries } from '../../core/abiLookup';
import {
  buildPlainEnglishSummary,
  extractDisplayAccount,
  formatDeadline,
  formatNetworkName,
  formatTokenAmount,
  resolveFocalMeasure,
  sortFindingsBySeverity,
} from '../../core/format';
import {
  getLocalizedAckCopy,
  getLocalizedImpactHeadline,
  getLocalizedRequestHeader,
  getMessages,
  isSupportedLocale,
  localizeFinding,
  localizeLimitation,
} from '../../core/i18n';
import { checkMaliciousAddress, lookupKnownContract } from '../../core/reputation';
import { buildSanitizedReport, renderHtmlReport } from '../../core/report';
import type { ExtensionSettings, InspectionResult, UserDecision } from '../../core/types';
import { MAINNET_RELEASE, RESTRICTED_BETA } from '../../shared/protocol';
import {
  CheckIcon,
  CopyIcon,
  isThemePreference,
  LocaleSwitcher,
  LockPrivacyIcon,
  OpticalCrestWordmark,
  PlusMinusIcon,
  SeverityIcon,
  SlidersIcon,
  ThemePreferenceSwitcher,
  useLocale,
  useThemePreference,
  VerdictIcon,
} from '../brand';
import '../styles.css';

function downloadFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Split-Contrast Anti-Poisoning Address Display:
 * Emphasizes the leading 6 chars (0xBAd0) and trailing 4 chars (0Bad) in tabular monospace
 */
function SplitAddress({
  address,
  danger = false,
}: {
  address: string;
  danger?: boolean;
}) {
  if (!address || address.length < 12) {
    return <span className="addr-split">{address || '—'}</span>;
  }
  const edgeClass = danger ? 'addr-edge-danger' : 'addr-edge';
  return (
    <span className="addr-split" title={address}>
      <span className={edgeClass}>{address.slice(0, 6)}</span>
      <span className="addr-mid">…</span>
      <span className={edgeClass}>{address.slice(-4)}</span>
    </span>
  );
}

function CopyButton({ text, title }: { text: string; title: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard?.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1100);
  };

  return (
    <button
      type="button"
      className="copy-inline-btn"
      onClick={handleCopy}
      title={title}
      aria-label={title}
    >
      {copied ? <CheckIcon size={11} /> : <CopyIcon size={11} />}
    </button>
  );
}

function ReviewApp() {
  const { preference, setPreference, syncPreference } = useThemePreference();
  const [locale, setLocale, syncLocale] = useLocale();
  const msg = getMessages(locale);

  const [result, setResult] = useState<InspectionResult | null>(null);
  const [inspectionSettings, setInspectionSettings] = useState<ExtensionSettings | null>(null);
  const [interrupted, setInterrupted] = useState(false);
  const [onboardingChecked, setOnboardingChecked] = useState(false);
  const [acknowledgingBeta, setAcknowledgingBeta] = useState(false);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [acknowledgedDanger, setAcknowledgedDanger] = useState(false);
  const [showTechDrawer, setShowTechDrawer] = useState(false);
  const [prefsOpen, setPrefsOpen] = useState(false);

  const headerControlsRef = useRef<HTMLDivElement | null>(null);
  const requestId = new URLSearchParams(window.location.search).get('id') ?? '';

  useEffect(() => {
    const onPointerDown = (e: MouseEvent) => {
      if (
        prefsOpen &&
        headerControlsRef.current &&
        !headerControlsRef.current.contains(e.target as Node)
      ) {
        setPrefsOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && prefsOpen) {
        setPrefsOpen(false);
      }
    };
    document.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [prefsOpen]);

  useEffect(() => {
    if (!requestId) {
      setLoading(false);
      return;
    }
    // Keep MV3 background service worker alive while the user takes time (>30s) to read warnings,
    // and auto-reconnect if Chrome ever terminates and restarts the service worker mid-review.
    let disposed = false;
    let port: chrome.runtime.Port | null = null;
    let keepAliveTimer: ReturnType<typeof setInterval> | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const connectKeepAlive = () => {
      if (disposed) return;
      try {
        port = chrome.runtime.connect({ name: 'approval-lens-review-keepalive' });
        port.onMessage.addListener((incoming: unknown) => {
          if (
            incoming &&
            typeof incoming === 'object' &&
            (incoming as { type?: string; requestId?: string }).type ===
              'INSPECTION_INTERRUPTED' &&
            (incoming as { requestId?: string }).requestId === requestId
          ) {
            setInterrupted(true);
          }
        });
        port.onDisconnect.addListener(() => {
          port = null;
          if (!disposed) {
            reconnectTimer = setTimeout(connectKeepAlive, 300);
          }
        });
      } catch {
        // Non-fatal in unit/non-extension environments
      }
    };

    connectKeepAlive();
    keepAliveTimer = setInterval(() => {
      try {
        port?.postMessage({ type: 'PING' });
      } catch {
        // Port closed; onDisconnect handles reconnect
      }
    }, 15_000);

    chrome.runtime
      .sendMessage({ type: 'GET_PENDING_INSPECTION', requestId })
      .then(
        (
          resp:
            | {
                result?: InspectionResult | null;
                settings?: ExtensionSettings;
                interrupted?: boolean;
              }
            | undefined,
        ) => {
          setResult(resp?.result ?? null);
          if (resp?.interrupted) {
            setInterrupted(true);
          }
          if (resp?.settings) {
            setInspectionSettings(resp.settings);
            if (isThemePreference(resp.settings.theme)) {
              syncPreference(resp.settings.theme);
            }
            if (isSupportedLocale(resp.settings.locale)) {
              syncLocale(resp.settings.locale);
            }
          }
        },
      )
      .finally(() => setLoading(false));

    return () => {
      disposed = true;
      if (keepAliveTimer) clearInterval(keepAliveTimer);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      try {
        port?.disconnect();
      } catch {
        // Ignore
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [requestId]);

  const submitDecision = async (decision: UserDecision) => {
    if (!requestId || submitting) return;
    setSubmitting(true);
    const resp = (await chrome.runtime.sendMessage({
      type: 'SUBMIT_DECISION',
      requestId,
      decision,
    })) as { ok?: boolean } | undefined;
    if (decision === 'ALLOW' && resp?.ok === false) {
      setSubmitting(false);
      setResult(null);
      return;
    }
    setTimeout(() => {
      window.close();
    }, 60);
  };

  const confirmOnboarding = async () => {
    if (!onboardingChecked || acknowledgingBeta) return;
    setAcknowledgingBeta(true);
    try {
      if (RESTRICTED_BETA) {
        const resp = (await chrome.runtime.sendMessage({
          type: 'ACKNOWLEDGE_BETA',
          requestId: requestId || undefined,
        })) as { ok?: boolean; settings?: ExtensionSettings } | undefined;
        if (resp?.ok && resp.settings) {
          setInspectionSettings(resp.settings);
        }
      } else if (MAINNET_RELEASE) {
        const resp = (await chrome.runtime.sendMessage({
          type: 'UPDATE_SETTINGS',
          settings: { mainnetOnboardingCompleted: true },
        })) as { ok?: boolean; settings?: ExtensionSettings } | undefined;
        if (resp?.ok && resp.settings) {
          setInspectionSettings(resp.settings);
        }
      }
    } finally {
      setAcknowledgingBeta(false);
    }
  };

  const renderHeader = () => (
    <header className="header">
      <div className="brand-lockup" title="Approval Lens">
        <OpticalCrestWordmark scale={0.78} />
      </div>
      <div className="header-controls" ref={headerControlsRef}>
        <span className="header-context-label">{msg.requestReviewLabel}</span>
        <button
          type="button"
          className="icon-btn"
          onClick={() => setPrefsOpen((v) => !v)}
          title={msg.quickPrefsTitle}
          aria-label={msg.quickPrefsTitle}
          aria-expanded={prefsOpen}
        >
          <SlidersIcon size={14} />
        </button>

        {prefsOpen && (
          <div className="prefs-popover" role="dialog" aria-label={msg.quickPrefsTitle}>
            <div className="prefs-row">
              <span className="prefs-label">{msg.languageLabel}</span>
              <LocaleSwitcher locale={locale} onChange={setLocale} />
            </div>
            <div className="prefs-row">
              <span className="prefs-label">{msg.appearanceLabel}</span>
              <ThemePreferenceSwitcher
                preference={preference}
                onChange={setPreference}
                locale={locale}
              />
            </div>
          </div>
        )}
      </div>
    </header>
  );

  if (loading) {
    return (
      <main className="app-shell">
        <div className="inspection-sheet">
          {renderHeader()}
          <p className="muted" style={{ margin: '18px 0 0' }}>
            {msg.loadingInspection}
          </p>
        </div>
      </main>
    );
  }

  if (interrupted) {
    return (
      <main className="app-shell">
        <div className="inspection-sheet">
          {renderHeader()}
          <section className="decision-card" role="alert" style={{ marginTop: 16 }}>
            <h1 className="request-title-main" style={{ fontSize: 16 }}>
              {msg.interruptedTitle}
            </h1>
            <p className="muted" style={{ margin: 0 }}>
              {msg.interruptedDesc}
            </p>
            <div className="btn-row btn-row-single" style={{ marginTop: 6 }}>
              <button
                type="button"
                className="btn-block-calm"
                onClick={() => window.close()}
              >
                {msg.closeWindowBtn}
              </button>
            </div>
          </section>
        </div>
      </main>
    );
  }

  if (!result) {
    return (
      <main className="app-shell">
        <div className="inspection-sheet">
          {renderHeader()}
          <section className="decision-card" role="alert" style={{ marginTop: 16 }}>
            <h1 className="request-title-main" style={{ fontSize: 16 }}>
              {msg.expiredTitle}
            </h1>
            <p className="muted" style={{ margin: 0 }}>
              {msg.expiredDesc}
            </p>
            <div className="btn-row btn-row-single" style={{ marginTop: 6 }}>
              <button
                type="button"
                className="btn-block-calm"
                onClick={() => window.close()}
              >
                {msg.closeWindowBtn}
              </button>
            </div>
          </section>
        </div>
      </main>
    );
  }

  const requiresBetaOnboarding =
    RESTRICTED_BETA && !inspectionSettings?.betaAcknowledged;
  const requiresMainnetOnboarding =
    !RESTRICTED_BETA && MAINNET_RELEASE && !inspectionSettings?.mainnetOnboardingCompleted;
  if (requiresBetaOnboarding || requiresMainnetOnboarding) {
    return (
      <main className="app-shell">
        <div className="inspection-sheet">
          {renderHeader()}
          <section className="onboarding-card" style={{ marginTop: 14 }}>
            <span className="focal-eyebrow">
              {requiresBetaOnboarding ? msg.betaOnboardingEyebrow : msg.mainnetOnboardingEyebrow}
            </span>
            <h1 className="request-title-main" style={{ fontSize: 16, margin: 0 }}>
              {requiresBetaOnboarding ? msg.betaOnboardingTitle : msg.mainnetOnboardingTitle}
            </h1>
            <p className="onboarding-body">
              {requiresBetaOnboarding ? msg.betaOnboardingBody : msg.mainnetOnboardingBody}
            </p>
            <p className="onboarding-scope">
              {requiresBetaOnboarding
                ? msg.betaOnboardingScopeNote
                : msg.mainnetOnboardingScopeNote}
            </p>
            <label className="onboarding-ack-box">
              <input
                type="checkbox"
                checked={onboardingChecked}
                onChange={(e) => setOnboardingChecked(e.target.checked)}
              />
              <span>
                {requiresBetaOnboarding
                  ? msg.betaOnboardingCheckbox
                  : msg.mainnetOnboardingCheckbox}
              </span>
            </label>
            <div className="btn-row">
              <button
                type="button"
                className="btn-block-calm"
                disabled={submitting}
                onClick={() => submitDecision('BLOCK')}
              >
                {msg.blockRequestCalm}
              </button>
              <button
                type="button"
                className="btn-allow-brand"
                disabled={!onboardingChecked || acknowledgingBeta}
                onClick={confirmOnboarding}
              >
                {msg.betaOnboardingContinue}
              </button>
            </div>
          </section>
        </div>
      </main>
    );
  }

  const { request, decoded, limitations, onChain, networkLog, gasEstimate } = result;
  const sortedFindings = sortFindingsBySeverity(result.findings);
  const riskCount = sortedFindings.filter((f) => f.severity !== 'INFO').length;
  const isUnderstood = result.verdict === 'UNDERSTOOD';
  const isPolicyBlocked = Boolean(result.blockedByNetworkPolicy);
  const requiresDangerAck =
    !isPolicyBlocked &&
    (result.verdict === 'KNOWN_MALICIOUS' ||
      sortedFindings.some((f) => f.severity === 'CRITICAL'));

  const gasSummaryText = (() => {
    if (!gasEstimate || gasEstimate.status === 'not_applicable') return null;
    if (gasEstimate.status === 'wallet_estimated') return msg.gasWalletEstimated;
    if (gasEstimate.maxPossibleFeeWei) {
      return msg.gasMaxCapValue(
        formatTokenAmount(
          gasEstimate.maxPossibleFeeWei,
          18,
          gasEstimate.nativeSymbol,
          false,
          false,
          locale,
        ),
      );
    }
    if (gasEstimate.gasLimit) {
      return msg.gasLimitOnlyValue(gasEstimate.gasLimit);
    }
    return msg.gasWalletEstimated;
  })();

  const originHost = request.origin.replace(/^https?:\/\//, '');
  const reqHeader = getLocalizedRequestHeader(decoded, originHost, locale);
  const impactHeadline = getLocalizedImpactHeadline(result, riskCount, locale);
  const plainEnglishSummary = buildPlainEnglishSummary(result, locale);
  const ackCopy = getLocalizedAckCopy(result, locale);

  const networkName = formatNetworkName(request.chainIdHex, onChain.chainId);
  const displayAccount = extractDisplayAccount(request, decoded);
  const focal = resolveFocalMeasure(result, locale);

  const nativeValueHuman =
    decoded.nativeValueRaw && decoded.nativeValueRaw !== '0'
      ? formatTokenAmount(decoded.nativeValueRaw, 18, 'ETH', false, false, locale)
      : null;
  const formattedExpiry = decoded.deadline ? formatDeadline(decoded.deadline, locale) : null;
  const formattedSigExpiry = decoded.sigDeadline
    ? formatDeadline(decoded.sigDeadline, locale)
    : null;

  const knownCowBuy = decoded.cowOrderDetails
    ? lookupKnownContract(decoded.cowOrderDetails.buyToken, onChain.chainId)
    : undefined;
  const cowBuyHuman = decoded.cowOrderDetails
    ? formatTokenAmount(
        decoded.cowOrderDetails.buyAmountRaw,
        knownCowBuy?.decimals,
        knownCowBuy?.symbol,
        false,
        false,
        locale,
      )
    : null;

  const counterpartyAddr = focal.elevatedSpender ?? decoded.spender ?? decoded.recipient;
  const isSpenderRole = Boolean(focal.elevatedSpender ?? decoded.spender);
  const badCounterparty = checkMaliciousAddress(counterpartyAddr);
  const knownCounterparty = lookupKnownContract(counterpartyAddr, onChain.chainId);

  const contractAddr = focal.elevatedToken ?? decoded.tokenAddress ?? decoded.targetContract;
  const knownContract = lookupKnownContract(contractAddr, onChain.chainId);

  const sameTargetAndToken =
    Boolean(decoded.targetContract) &&
    Boolean(decoded.tokenAddress) &&
    decoded.targetContract!.toLowerCase() === decoded.tokenAddress!.toLowerCase();

  const sameCounterpartyAndContract =
    Boolean(counterpartyAddr) &&
    Boolean(contractAddr) &&
    counterpartyAddr!.toLowerCase() === contractAddr!.toLowerCase();

  const sameNativeTargetAndRecipient =
    decoded.kind === 'NATIVE_TRANSFER' &&
    Boolean(decoded.targetContract) &&
    Boolean(decoded.recipient) &&
    decoded.targetContract!.toLowerCase() === decoded.recipient!.toLowerCase();

  // Distinguish configured external lookup paths vs. queries actually executed in this inspection
  const rpcConfigured = inspectionSettings?.rpcEnrichmentEnabled ?? onChain.rpcEnabled;
  const abiConfigured =
    inspectionSettings?.abiLookupEnabled ??
    Boolean(decoded.abiSource && decoded.abiSource !== 'local');
  const executedQueryCount = countExecutedExternalQueries(networkLog);
  const privacyExecutedLine = msg.privacyExecutedSummary(
    executedQueryCount,
    rpcConfigured,
    abiConfigured,
  );
  const privacyConfiguredLine = msg.privacyConfigSummary(rpcConfigured, abiConfigured);

  const isPersistentOnChainApproval =
    (decoded.kind === 'ERC20_APPROVE' ||
      decoded.kind === 'ERC20_INCREASE_ALLOWANCE' ||
      decoded.kind === 'NFT_SET_APPROVAL_FOR_ALL') &&
    decoded.amountRaw !== '0' &&
    decoded.approved !== false;

  const handleExportJson = () => {
    const report = buildSanitizedReport(result);
    downloadFile(
      `approval-lens-${request.requestId.slice(0, 8)}.json`,
      JSON.stringify(report, null, 2),
      'application/json',
    );
  };

  const handleExportHtml = () => {
    const report = buildSanitizedReport(result);
    downloadFile(
      `approval-lens-${request.requestId.slice(0, 8)}.html`,
      renderHtmlReport(report),
      'text/html',
    );
  };

  const renderForensicKeyValueGrid = () => (
    <>
      <div className="kv-grid">
        <span className="kv-label">{msg.configuredPathsLabel}</span>
        <span className="kv-val">{privacyConfiguredLine}</span>

        <span className="kv-label">{msg.executedQueriesLabel}</span>
        <span className="kv-val">{privacyExecutedLine}</span>

        <span className="kv-label">{msg.kvVerifiedOrigin}</span>
        <span className="kv-val mono">{request.origin}</span>

        {request.topLevelOrigin && (
          <>
            <span className="kv-label">{msg.kvTopLevelPage}</span>
            <span className="kv-val mono">{request.topLevelOrigin}</span>
          </>
        )}

        <span className="kv-label">{msg.kvRpcMethod}</span>
        <span className="kv-val mono">{request.method}</span>

        <span className="kv-label">{msg.kvDecodedAbi}</span>
        <span className="kv-val mono">{decoded.functionName ?? decoded.kind}</span>

        {decoded.targetContract && !sameNativeTargetAndRecipient && (
          <>
            <span className="kv-label">
              {sameTargetAndToken ? msg.kvTokenAndTarget : msg.kvTargetContract}
            </span>
            <span className="kv-val mono">{decoded.targetContract}</span>
          </>
        )}

        {decoded.bytecodeBytes !== undefined && (
          <>
            <span className="kv-label">{msg.bytecodeSizeLabel}</span>
            <span className="kv-val mono">{decoded.bytecodeBytes} bytes</span>
          </>
        )}

        {gasSummaryText && (
          <>
            <span className="kv-label">{msg.gasFeeLabel}</span>
            <span className="kv-val">{gasSummaryText}</span>
          </>
        )}

        {decoded.tokenAddress && !sameTargetAndToken && (
          <>
            <span className="kv-label">{msg.kvTokenContract}</span>
            <span className="kv-val mono">{decoded.tokenAddress}</span>
          </>
        )}

        {decoded.spender && (
          <>
            <span className="kv-label">{msg.kvSpenderAddress}</span>
            <span className="kv-val mono">{decoded.spender}</span>
          </>
        )}

        {decoded.recipient && (
          <>
            <span className="kv-label">{msg.kvRecipientAddress}</span>
            <span className="kv-val mono">{decoded.recipient}</span>
          </>
        )}

        {decoded.amountRaw !== undefined && (
          <>
            <span className="kv-label">{msg.kvRawUnits}</span>
            <span className="kv-val mono">{decoded.amountRaw}</span>
          </>
        )}

        {decoded.deadline && (
          <>
            <span className="kv-label">{msg.kvRawDeadline}</span>
            <span className="kv-val mono">
              {decoded.deadline} ({formatDeadline(decoded.deadline, locale)})
            </span>
          </>
        )}

        <span className="kv-label">{msg.kvFrozenSha256}</span>
        <span className="kv-val mono">{request.payloadHash}</span>
      </div>

      {decoded.rawPreview && (
        <div>
          <div className="muted" style={{ fontSize: 11, marginBottom: 4 }}>
            {msg.payloadPreview}
          </div>
          <code className="raw-preview-box">{decoded.rawPreview}</code>
        </div>
      )}

      <div
        className="section-header-row"
        style={{
          paddingTop: 8,
          borderTop: '1px solid var(--divider)',
        }}
      >
        <span className="section-eyebrow" style={{ fontSize: 11.5 }}>
          {msg.networkAuditHeading(networkLog.length)}
        </span>
        <div style={{ display: 'flex', gap: 6 }}>
          <button type="button" className="btn-ghost" onClick={handleExportJson}>
            {msg.exportJson}
          </button>
          <button type="button" className="btn-ghost" onClick={handleExportHtml}>
            {msg.exportHtml}
          </button>
        </div>
      </div>

      <ul className="list-plain">
        {networkLog.map((entry, idx) => (
          <li key={idx}>
            <code>[{entry.status}]</code> <code>{entry.target}</code> — {entry.purpose}
            {entry.detail ? ` (${entry.detail})` : ''}
          </li>
        ))}
      </ul>

      <div
        style={{
          paddingTop: 8,
          borderTop: '1px solid var(--divider)',
        }}
      >
        <div className="section-eyebrow" style={{ fontSize: 11.5, marginBottom: 3 }}>
          {msg.notAnalyzedHeading}
        </div>
        <ul className="list-plain">
          {limitations.map((item, idx) => (
            <li key={idx}>{localizeLimitation(item, locale)}</li>
          ))}
        </ul>
      </div>
    </>
  );

  return (
    <main className="app-shell">
      <div className="inspection-sheet">
        {renderHeader()}

        {/* Level 1: Verified Request Context (Origin, Network, Wallet, Account) */}
        <section className="context-strip">
          <div className="context-primary-row">
            <span className="context-origin">{originHost}</span>
            <span className="context-net-wallet">
              <span>{networkName}</span>
              <span>·</span>
              <span>{request.walletName ?? 'EIP-1193'}</span>
            </span>
          </div>
          <div className="context-secondary-row">
            {displayAccount ? (
              <span>
                {msg.accountLabel} <SplitAddress address={displayAccount} />
              </span>
            ) : (
              <span className="mono">{request.method}</span>
            )}
            {request.topLevelOrigin && request.topLevelOrigin !== request.origin ? (
              <span className="context-frame-warn">
                iframe ⊂ {request.topLevelOrigin.replace(/^https?:\/\//, '')}
              </span>
            ) : displayAccount ? (
              <span className="mono">{request.method}</span>
            ) : null}
          </div>
        </section>

        {/* Responsive Optical Precision Grid: 1-Col Compact (<780px), 2-Col Expanded (>=780px) */}
        <div className="workspace-grid">
          <div className="workspace-col">
            {/* Level 2: Semantic Verdict Eyebrow + Concrete Intent + Consequence */}
            <section className={`intent-block verdict-${result.verdict}`}>
              <div className="impact-header">
                <VerdictIcon verdict={result.verdict} size={16} />
                <span>{impactHeadline}</span>
              </div>
              <h1 className="request-title-main">{reqHeader.title}</h1>
              <p className="impact-body">{plainEnglishSummary}</p>
            </section>

            {/* Level 3: Single Focal Measure Pod (Oat / Warm Taupe) */}
            <section className={`decision-card verdict-${result.verdict}`}>
              <div className="focal-measure-head">
                <span className="focal-eyebrow">{focal.label}</span>
                <div
                  className={`amount-badge ${
                    result.verdict === 'KNOWN_MALICIOUS' ? 'amount-badge-danger' : ''
                  }`}
                >
                  {focal.value}
                </div>
              </div>

              <div className="detail-ledger">
                {counterpartyAddr && (
                  <div className="detail-row">
                    <span className="detail-label">
                      {isSpenderRole ? msg.spenderLabel : msg.recipientLabel}
                    </span>
                    <span className="detail-val">
                      {badCounterparty ? (
                        <span className="inline-flag">{msg.maliciousDrainerFlag} ·</span>
                      ) : knownCounterparty ? (
                        <span>{knownCounterparty.name.split(' (')[0]} ·</span>
                      ) : isSpenderRole ? (
                        <span className="inline-unknown">{msg.unknownSpenderPrefix} ·</span>
                      ) : null}
                      <SplitAddress
                        address={counterpartyAddr}
                        danger={Boolean(badCounterparty)}
                      />
                      <CopyButton
                        text={counterpartyAddr}
                        title={msg.copyTitle(counterpartyAddr)}
                      />
                    </span>
                  </div>
                )}

                {contractAddr && !sameCounterpartyAndContract && (
                  <div className="detail-row">
                    <span className="detail-label">
                      {knownContract?.symbol || onChain.tokenSymbol
                        ? msg.tokenContractLabel
                        : msg.interactingWithLabel}
                    </span>
                    <span className="detail-val">
                      {knownContract && <span>{knownContract.name.split(' (')[0]} ·</span>}
                      <SplitAddress address={contractAddr} />
                      <CopyButton text={contractAddr} title={msg.copyTitle(contractAddr)} />
                    </span>
                  </div>
                )}

                {gasSummaryText && (
                  <div className="detail-row">
                    <span className="detail-label">{msg.gasFeeLabel}</span>
                    <span className="detail-val">{gasSummaryText}</span>
                  </div>
                )}

                {/* Distinguish Signature Validity Deadline from Persistent Permission Duration */}
                {decoded.kind === 'EIP2612_PERMIT' && formattedExpiry ? (
                  <>
                    <div className="detail-row">
                      <span className="detail-label">{msg.sigExpiryLabel}</span>
                      <span className="detail-val">{formattedExpiry}</span>
                    </div>
                    <div className="detail-row">
                      <span className="detail-label">{msg.durationLabel}</span>
                      <span className="detail-val">{msg.untilRevokedValue}</span>
                    </div>
                  </>
                ) : (decoded.kind === 'PERMIT2_SINGLE' || decoded.kind === 'PERMIT2_BATCH') &&
                  (formattedSigExpiry || formattedExpiry) ? (
                  <>
                    {formattedSigExpiry && (
                      <div className="detail-row">
                        <span className="detail-label">{msg.sigExpiryLabel}</span>
                        <span className="detail-val">{formattedSigExpiry}</span>
                      </div>
                    )}
                    {formattedExpiry && (
                      <div className="detail-row">
                        <span className="detail-label">{msg.durationLabel}</span>
                        <span className="detail-val">{formattedExpiry}</span>
                      </div>
                    )}
                  </>
                ) : formattedExpiry ? (
                  <div className="detail-row">
                    <span className="detail-label">{msg.deadlineLabel}</span>
                    <span className="detail-val">{formattedExpiry}</span>
                  </div>
                ) : isPersistentOnChainApproval ? (
                  <div className="detail-row">
                    <span className="detail-label">{msg.durationLabel}</span>
                    <span className="detail-val">{msg.untilRevokedValue}</span>
                  </div>
                ) : result.verdict === 'UNANALYZED' ? (
                  <div className="detail-row">
                    <span className="detail-label">{msg.durationLabel}</span>
                    <span className="detail-val">{msg.unknownDurationValue}</span>
                  </div>
                ) : null}

                {nativeValueHuman && decoded.kind !== 'NATIVE_TRANSFER' && (
                  <div className="detail-row">
                    <span className="detail-label">{msg.ethAttachedLabel}</span>
                    <span className="detail-val">{nativeValueHuman}</span>
                  </div>
                )}

                {decoded.cowOrderDetails && cowBuyHuman && (
                  <div className="detail-row">
                    <span className="detail-label">{msg.minReceivedLabel}</span>
                    <span className="detail-val">
                      {decoded.cowOrderDetails.zeroBuyAmount ? (
                        <span className="inline-flag">{msg.zeroOutputFlag}</span>
                      ) : (
                        <>
                          <span>{cowBuyHuman}</span>
                          <SplitAddress address={decoded.cowOrderDetails.buyToken} />
                        </>
                      )}
                    </span>
                  </div>
                )}

                {decoded.seaportDetails && (
                  <div className="detail-row">
                    <span className="detail-label">{msg.orderBalanceLabel}</span>
                    <span className="detail-val">
                      {decoded.seaportDetails.zeroConsiderationToOfferer ? (
                        <span className="inline-flag">
                          {msg.seaportZeroBadge(decoded.seaportDetails.offerCount)}
                        </span>
                      ) : (
                        <span>
                          {msg.seaportPaidBadge(
                            decoded.seaportDetails.offerCount,
                            decoded.seaportDetails.offererConsiderationCount,
                          )}
                        </span>
                      )}
                    </span>
                  </div>
                )}
              </div>
            </section>

            {/* Ordered Nested Batch Operations (when applicable) */}
            {decoded.subActions && decoded.subActions.length > 0 && (
              <section className="findings-section">
                <div className="section-header-row">
                  <h2 className="section-eyebrow">
                    {msg.nestedOpsHeading(decoded.subActions.length)}
                  </h2>
                </div>
                <div className="sub-calls-list">
                  {decoded.subActions.map((sub, idx) => (
                    <div className="sub-call" key={idx}>
                      <span className="sub-call-index">
                        {String(idx + 1).padStart(2, '0')}
                      </span>
                      <span>{sub.summary}</span>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Dynamically Decoded Arguments (Sourcify v2 / 4byte) */}
            {decoded.decodedArgs && decoded.decodedArgs.length > 0 && (
              <section className="findings-section">
                <div className="section-header-row">
                  <h2 className="section-eyebrow">
                    {msg.decodedParamsHeading(decoded.decodedArgs.length)}
                  </h2>
                </div>
                <div className="sub-calls-list">
                  {decoded.decodedArgs.map((arg, idx) => (
                    <div className="sub-call" key={idx}>
                      <span>
                        <strong>{arg.name}</strong>{' '}
                        <span className="muted">({arg.type})</span>:{' '}
                        <span className="mono">{arg.value}</span>
                      </span>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Level 4: Deduplicated Security Findings (CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO) */}
            <section className="findings-section">
              <div className="section-header-row">
                <h2 className="section-eyebrow">
                  {msg.securityEvidenceHeading(sortedFindings.length)}
                </h2>
              </div>

              {sortedFindings.length === 0 ? (
                <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                  {msg.noRiskRulesMatched}
                </p>
              ) : (
                <div className="findings-stack">
                  {sortedFindings.map((f, i) => {
                    const locFinding = localizeFinding(f, locale);
                    return (
                      <div className={`finding-row finding-${f.severity}`} key={`${f.id}-${i}`}>
                        <div className="finding-head">
                          <div className="finding-title-wrap">
                            <SeverityIcon severity={f.severity} size={15} />
                            <span className="finding-title">{locFinding.title}</span>
                          </div>
                          <span className="sev-label">{msg.severityLabels[f.severity]}</span>
                        </div>
                        <p className="finding-desc">{locFinding.explanation}</p>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Level 5: Always-Visible Analysis Scope + Progressive Technical Evidence */}
            <section className="scope-privacy-block">
              <p
                className="scope-disclosure-line"
                title={limitations.map((l) => localizeLimitation(l, locale)).join(' ')}
              >
                {msg.scopeSummaryLine}
              </p>

              <div className="tech-disclosure-bar">
                <span className="privacy-exec-note">
                  <LockPrivacyIcon size={12} />
                  <span>{privacyExecutedLine}</span>
                </span>
                <button
                  type="button"
                  className="text-link-btn compact-only"
                  onClick={() => setShowTechDrawer((prev) => !prev)}
                  aria-expanded={showTechDrawer}
                >
                  <span>{showTechDrawer ? msg.hideTechProof : msg.showTechProof}</span>
                  <PlusMinusIcon open={showTechDrawer} size={12} />
                </button>
              </div>

              <div className="compact-only">
                <div className={`drawer-grid ${showTechDrawer ? 'open' : ''}`}>
                  <div className="drawer-inner">
                    <div className="forensic-ledger" style={{ marginTop: 8 }}>
                      {renderForensicKeyValueGrid()}
                    </div>
                  </div>
                </div>
              </div>
            </section>
          </div>

          {/* RIGHT COLUMN (Expanded Mode >= 780px): Always-Open Forensic Evidence & Scope Ledger */}
          <div className="workspace-col expanded-only">
            <section className="forensic-ledger">
              <div className="forensic-header">
                <h2 className="forensic-title">{msg.technicalEvidenceHeading}</h2>
                <span className="mono" style={{ fontSize: 11, color: 'var(--brand-link)' }}>
                  {msg.sha256Frozen}
                </span>
              </div>
              {renderForensicKeyValueGrid()}
            </section>
          </div>
        </div>

        {/* Level 6: Finding-Accurate Critical Acknowledgment & Decision Footer */}
        <footer className="actions-bar">
          {isPolicyBlocked ? (
            <div className="policy-alert-banner" role="alert">
              {msg.sepoliaPolicyAlert}
            </div>
          ) : (
            requiresDangerAck && (
              <label className="ack-box">
                <input
                  type="checkbox"
                  checked={acknowledgedDanger}
                  onChange={(e) => setAcknowledgedDanger(e.target.checked)}
                />
                <span>{ackCopy}</span>
              </label>
            )
          )}
          <div className={`btn-row ${isPolicyBlocked ? 'btn-row-single' : ''}`}>
            <button
              type="button"
              className={isUnderstood && !isPolicyBlocked ? 'btn-block-calm' : 'btn-block-danger'}
              disabled={submitting}
              onClick={() => submitDecision('BLOCK')}
            >
              {isUnderstood && !isPolicyBlocked
                ? msg.blockRequestCalm
                : msg.blockRequestRecommended}
            </button>
            {!isPolicyBlocked && (
              <button
                type="button"
                className={isUnderstood ? 'btn-allow-brand' : 'btn-allow-cautious'}
                disabled={submitting || (requiresDangerAck && !acknowledgedDanger)}
                onClick={() => submitDecision('ALLOW')}
              >
                {msg.proceedToWallet}
              </button>
            )}
          </div>
        </footer>
      </div>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ReviewApp />
  </React.StrictMode>,
);

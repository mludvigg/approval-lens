import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { actionFacts, auditFacts, language, operationFacts } from '../../core/inspectionFacts';
import { reportModel } from '../../core/htmlReport/model';
import { getLocalizedRequestHeader } from '../../core/i18n';
import { buildPlainEnglishSummary, resolveFocalMeasure, formatCurrentOnChainAllowance } from '../../core/format';
import { getMessages, isSupportedLocale, localizeRpcError } from '../../core/i18n';
import { buildSanitizedReport } from '../../core/report';
import type { ExtensionSettings, HistoryRecord } from '../../core/types';
import { BUILD_ID, MAINNET_RELEASE, RESTRICTED_BETA } from '../../shared/protocol';
import {
  ChevronLeftIcon,
  ChevronRightIcon,
  isThemePreference,
  LocaleSwitcher,
  LockPrivacyIcon,
  OpticalCrestWordmark,
  StatusCheckIcon,
  StatusPauseIcon,
  ThemePreferenceSwitcher,
  useLocale,
  useThemePreference,
  VerdictIcon,
} from '../brand';
import '../styles.css';

type PendingReview = {requestId:string;origin:string;expiresAt:number};
type PopupView = 'home' | 'settings';

function downloadFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function PopupApp() {
  const { preference, setPreference, syncPreference } = useThemePreference();
  const [locale, setLocale, syncLocale] = useLocale();
  const msg = getMessages(locale);
  const l = language(locale);

  const [view, setView] = useState<PopupView>(() =>
    new URLSearchParams(window.location.search).get('view') === 'settings' ? 'settings' : 'home',
  );

  const [settings, setSettings] = useState<ExtensionSettings>({
    enabled: true,
    rpcEnrichmentEnabled: false,
    abiLookupEnabled: false,
    customRpcUrl: '',
    theme: 'light',
  });
  const [pending,setPending]=useState<PendingReview[]>([]);
  const [focusError,setFocusError]=useState(false);
  const [history, setHistory] = useState<HistoryRecord[]>([]);
  const [stateLoaded, setStateLoaded] = useState(!RESTRICTED_BETA && !MAINNET_RELEASE);
  const [onboardingChecked, setOnboardingChecked] = useState(false);
  const [acknowledgingBeta, setAcknowledgingBeta] = useState(false);
  const [rpcDraft, setRpcDraft] = useState('');
  const [savedNotice, setSavedNotice] = useState(false);
  const [rpcError, setRpcError] = useState<string | null>(null);

  useEffect(() => {
    chrome.runtime
      .sendMessage({ type: 'GET_STATE' })
      .then((resp: { settings?: ExtensionSettings; history?: HistoryRecord[]; pending?:PendingReview[] } | undefined) => {
        if (resp?.settings) {
          setSettings(resp.settings);
          setRpcDraft(resp.settings.customRpcUrl);
          if (isThemePreference(resp.settings.theme)) {
            syncPreference(resp.settings.theme);
          }
          if (isSupportedLocale(resp.settings.locale)) {
            syncLocale(resp.settings.locale);
          }
        }
        setPending(resp?.pending??[]);
        if (resp?.history) {
          setHistory(resp.history);
        }
      })
      .finally(() => setStateLoaded(true));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && view === 'settings') {
        setView('home');
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [view]);

  useEffect(()=>{
    const refresh=async()=>{
      const state=await chrome.runtime.sendMessage({type:'GET_STATE'});
      if(state?.history) setHistory(state.history);
      if(state?.pending) setPending(state.pending);
    };
    const listener=(changes:Record<string,unknown>,area:string)=>{
      if (area==='session' && Object.keys(changes).some(k=>k==='approvalLensHistory'||k.startsWith('pending:')))
        void refresh();
    };
    chrome.storage.onChanged.addListener(listener);
    const timer=pending.length?setTimeout(refresh,Math.max(10,Math.min(...pending.map(p=>p.expiresAt))-Date.now()+1)):undefined;
    return ()=>{clearTimeout(timer);chrome.storage.onChanged.removeListener(listener);};
  },[pending]);

  const updateSettings = async (patch: Partial<ExtensionSettings>) => {
    setRpcError(null);
    const resp = (await chrome.runtime.sendMessage({
      type: 'UPDATE_SETTINGS',
      settings: patch,
    })) as { ok?: boolean; settings?: ExtensionSettings; error?: string } | undefined;
    if (resp?.ok === false && resp.error) {
      setRpcError(resp.error);
      return;
    }
    if (resp?.settings) {
      setSettings(resp.settings);
      setRpcDraft(resp.settings.customRpcUrl);
      setSavedNotice(true);
      setTimeout(() => setSavedNotice(false), 1200);
    }
  };

  const clearHistory = async () => {
    await chrome.runtime.sendMessage({ type: 'CLEAR_HISTORY' });
    setHistory([]);
  };

  const confirmOnboarding = async () => {
    if (!onboardingChecked || acknowledgingBeta) return;
    setAcknowledgingBeta(true);
    try {
      if (RESTRICTED_BETA) {
        const resp = (await chrome.runtime.sendMessage({
          type: 'ACKNOWLEDGE_BETA',
        })) as { ok?: boolean; settings?: ExtensionSettings } | undefined;
        if (resp?.ok && resp.settings) {
          setSettings(resp.settings);
        }
      } else if (MAINNET_RELEASE) {
        await updateSettings({ mainnetOnboardingCompleted: true });
      }
    } finally {
      setAcknowledgingBeta(false);
    }
  };

  const requiresBetaOnboarding = RESTRICTED_BETA && stateLoaded && !settings.betaAcknowledged;
  const requiresMainnetOnboarding =
    !RESTRICTED_BETA && MAINNET_RELEASE && stateLoaded && !settings.mainnetOnboardingCompleted;
  const requiresOnboarding = requiresBetaOnboarding || requiresMainnetOnboarding;
  const activeProtectionTitle = RESTRICTED_BETA
    ? msg.sepoliaProtectionEnabledTitle
    : MAINNET_RELEASE
      ? msg.mainnetProtectionEnabledTitle
      : msg.protectionEnabledTitle;
  const baseFooterNoteText = RESTRICTED_BETA
    ? msg.closedBetaNote
    : MAINNET_RELEASE
      ? msg.mainnetFooterNote
      : 'v0.6.0-rc.1 · Dev Build';
  const footerNoteText = `${baseFooterNoteText} · #${BUILD_ID}`;

  const hasExternalPaths = settings.rpcEnrichmentEnabled || settings.abiLookupEnabled;
  const themeSummaryLabel =
    preference === 'system'
      ? msg.themeSystem
      : preference === 'dark'
        ? msg.themeDark
        : msg.themeLight;

  return (
    <main className="popup-shell">
      <header className="header">
        <div className="brand-lockup" title="Approval Lens">
          <OpticalCrestWordmark scale={0.78} />
        </div>
        <div className="header-controls">
          {requiresOnboarding ? null : view === 'home' ? (
            <button
              type="button"
              className="nav-link-btn"
              onClick={() => setView('settings')}
              aria-label={msg.settingsNav}
            >
              <span>{msg.settingsNav}</span>
              <ChevronRightIcon size={13} />
            </button>
          ) : (
            <button
              type="button"
              className="nav-link-btn"
              onClick={() => setView('home')}
              aria-label={msg.backNav}
            >
              <ChevronLeftIcon size={13} />
              <span>{msg.backNav}</span>
            </button>
          )}
        </div>
      </header>

      {!stateLoaded ? null : requiresOnboarding ? (
        <div className="popup-view-home">
          <section className="onboarding-card">
            <span className="focal-eyebrow">
              {requiresBetaOnboarding ? msg.betaOnboardingEyebrow : msg.mainnetOnboardingEyebrow}
            </span>
            <h1 className="request-title-main" style={{ fontSize: 15.5, margin: 0 }}>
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
            <div className="btn-row btn-row-single">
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
          <footer className="popup-footer">
            <span>{footerNoteText}</span>
            <span>
              {themeSummaryLabel} · {locale === 'pt-BR' ? 'PT' : locale === 'es' ? 'ES' : 'EN'}
            </span>
          </footer>
        </div>
      ) : view === 'home' ? (
        <div className="popup-view-home">
          {/* 1. Operational Protection Status */}
          <section className="protection-status-row">
            <div className="protection-status-main">
              <span className={`protection-icon ${settings.enabled ? '' : 'paused'}`}>
                {settings.enabled ? <StatusCheckIcon size={17} /> : <StatusPauseIcon size={17} />}
              </span>
              <div>
                <div className="protection-title">
                  {settings.enabled ? activeProtectionTitle : msg.protectionPausedTitle}
                </div>
                <div className="protection-sub">
                  {settings.enabled ? msg.protectionEnabledSub : msg.protectionPausedSub}
                </div>
              </div>
            </div>
            {!settings.enabled && (
              <button
                type="button"
                className="btn-ghost"
                onClick={() => updateSettings({ enabled: true })}
              >
                {msg.reenableBtn}
              </button>
            )}
          </section>

          {/* 2. Effective Privacy Mode Pod (Single Focal Highlight) */}
          <section className={`status-banner ${settings.enabled ? '' : 'paused'}`}>
            <div className="privacy-pod-head">
              <span className="focal-eyebrow">{msg.privacyModeLabel}</span>
            </div>
            <div className="privacy-pod-title">
              <LockPrivacyIcon size={13} />
              <span>
                {hasExternalPaths ? msg.privacyExternalTitle : msg.privacyLocalOnlyTitle}
              </span>
            </div>
            <div className="privacy-pod-sub">
              {msg.privacyConfigSummary(
                settings.rpcEnrichmentEnabled,
                settings.abiLookupEnabled,
              )}
            </div>
          </section>

          {pending.map(({requestId,origin})=><section className="pending-review" key={requestId}>
            <strong>{l('Pending review','Revisão pendente','Revisión pendiente')}</strong>
            <div>{origin}</div>
            <button type="button" className="btn-ghost" onClick={async()=>{
              const response=await chrome.runtime.sendMessage({type:'FOCUS_REVIEW',requestId});
              setFocusError(!response?.ok);
            }}>{l('Show review window','Mostrar janela de revisão','Mostrar ventana de revisión')}</button>
            {focusError && <span role="status">{l('Review unavailable','Revisão indisponível','Revisión no disponible')}</span>}
          </section>)}
          {/* 3. Session Activity */}
          <section className="activity-section">
            <div className="activity-header">
              <div className="activity-title-group">
                <h2 className="activity-heading">{msg.sessionActivityHeading}</h2>
                <span className="activity-count">{msg.reviewedCountLabel(history.length)}</span>
              </div>
              {history.length > 0 && (
                <button type="button" className="btn-ghost" onClick={clearHistory}>
                  {msg.clearBtn}
                </button>
              )}
            </div>

            <p className="history-note muted">{l(
              'Activity clears when the browser session ends. Settings are saved separately. Decisions only describe the extension’s action.',
              'A atividade é apagada ao encerrar a sessão do navegador. As preferências ficam salvas separadamente. As decisões indicam apenas a ação da extensão.',
              'La actividad se borra al terminar la sesión del navegador. Los ajustes se guardan por separado. Las decisiones solo indican la acción de la extensión.')}</p>
            {history.length === 0 ? (
              <p className="muted" style={{ margin: '4px 0 6px', fontSize: 11.5 }}>
                {msg.historyEmpty}
              </p>
            ) : (
              <div className="history-list">
                {history.slice(0, 8).map((item) => {
                  const report = buildSanitizedReport(item.result, item.decision,item.resolution);
                  const m = reportModel(report,locale);
                  const title = getLocalizedRequestHeader(report.decoded,report.origin,locale,m.chain).title;
                  const focal = resolveFocalMeasure(item.result,locale);
                  const current = formatCurrentOnChainAllowance(item.result,locale);
                  const details = actionFacts(m,locale);
                  return (
                    <div
                      className={`history-item verdict-${item.verdict}`}
                      key={item.requestId}
                    >
                      <div className="history-top">
                        <span className="history-verdict">
                          <VerdictIcon verdict={item.verdict} size={13} />
                          <span>{msg.verdictLabels[item.verdict]}</span>
                        </span>
                        <span
                          className={`history-decision ${
                            item.decision === 'BLOCK' ? 'blocked' : 'allowed'
                          }`}
                        >
                          {m.t(item.resolution && item.resolution!=='explicit'?item.resolution:item.decision)}
                        </span>
                      </div>
                      <div className="history-summary">{title} · {focal.value}</div>
                      <div className="history-origin">{m.network} · {m.date(item.timestamp)}</div>
                      <details className="history-details">
                        <summary>{l('Details','Detalhes','Detalles')}</summary>
                        {report.inspectedAt && <p>{m.t('inspectedAt')} · {report.inspectedAt}</p>}
                        {report.gasLimit && <p>{m.t('gasLimit')} · {report.gasLimit}</p>}
                        {current && <p>{msg.currentAllowanceLabel} · {current}</p>}
                        {!details.length && !report.decoded.subActions?.length && <p>{buildPlainEnglishSummary(item.result,locale)}</p>}
                        {report.decoded.spender && <p>{msg.spenderLabel} · {m.name(report.decoded.spender)} · {report.decoded.spender}</p>}
                        {[...details,...operationFacts(m,locale),auditFacts(report.networkLog,locale)].map((line,i)=>
                          <p key={i}>{line}</p>)}
                      </details>
                      <div className="history-meta-row">
                        <span className="history-origin">
                          {report.origin.replace(/^https?:\/\//, '')} · {item.method}
                        </span>
                        <span className="history-actions">
                          <button
                            type="button"
                            className="btn-ghost"
                            onClick={() =>
                              downloadFile(
                                `approval-lens-${item.requestId.slice(0, 8)}.json`,
                                JSON.stringify(report, null, 2),
                                'application/json',
                              )
                            }
                          >
                            {msg.exportJson}
                          </button>
                          <button
                            type="button"
                            className="btn-ghost"
                            onClick={async () => {
                              const { renderHtmlReport } = await import('../../core/htmlReport/render');
                              downloadFile(
                                `approval-lens-${item.requestId.slice(0, 8)}.html`,
                                renderHtmlReport(report, locale),
                                'text/html',
                              );
                            }}
                          >
                            {msg.exportHtml}
                          </button>
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <footer className="popup-footer">
            <span>{footerNoteText}</span>
            <span>
              {themeSummaryLabel} · {locale === 'pt-BR' ? 'PT' : locale.toUpperCase()}
            </span>
          </footer>
        </div>
      ) : (
        <div className="popup-view-settings">
          <h1 className="section-eyebrow">{msg.controlsTitle}</h1>

          <div className="settings-group">
            <div className="settings-pref-row">
              <span className="settings-pref-label">{msg.appearanceLabel}</span>
              <ThemePreferenceSwitcher
                preference={preference}
                onChange={setPreference}
                locale={locale}
              />
            </div>

            <div className="settings-pref-row">
              <span className="settings-pref-label">{msg.languageLabel}</span>
              <LocaleSwitcher locale={locale} onChange={setLocale} />
            </div>

            <label className="toggle-row">
              <span>
                <span className="toggle-title">{msg.toggleInterceptTitle}</span>
                <div className="toggle-desc">{msg.toggleInterceptDesc}</div>
              </span>
              <input
                type="checkbox"
                checked={settings.enabled}
                onChange={(e) => updateSettings({ enabled: e.target.checked })}
              />
            </label>

            <label className="toggle-row">
              <span>
                <span className="toggle-title">{msg.toggleRpcTitle}</span>
                <div className="toggle-desc">{msg.toggleRpcDesc}</div>
              </span>
              <input
                type="checkbox"
                checked={settings.rpcEnrichmentEnabled}
                onChange={(e) =>
                  updateSettings({ rpcEnrichmentEnabled: e.target.checked })
                }
              />
            </label>

            {settings.rpcEnrichmentEnabled && (
              <div className="rpc-config-box">
                <div className="toggle-desc" style={{ marginTop: 0 }}>
                  {msg.customRpcHint}
                </div>
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    className="input-text"
                    type="url"
                    placeholder={
                      RESTRICTED_BETA
                        ? 'https://ethereum-sepolia-rpc.publicnode.com'
                        : 'https://ethereum-rpc.publicnode.com'
                    }
                    value={rpcDraft}
                    onChange={(e) => setRpcDraft(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn-ghost"
                    onClick={() => updateSettings({ customRpcUrl: rpcDraft.trim() })}
                  >
                    {msg.saveBtn}
                  </button>
                </div>
              </div>
            )}

            <label className="toggle-row">
              <span>
                <span className="toggle-title">{msg.toggleSourcifyTitle}</span>
                <div className="toggle-desc">{msg.toggleSourcifyDesc}</div>
              </span>
              <input
                type="checkbox"
                checked={settings.abiLookupEnabled}
                onChange={(e) =>
                  updateSettings({ abiLookupEnabled: e.target.checked })
                }
              />
            </label>
          </div>

          {rpcError && (
            <div className="settings-feedback error" role="alert">
              {localizeRpcError(rpcError, locale)}
            </div>
          )}
          {savedNotice && (
            <div className="settings-feedback saved">{msg.settingsUpdated}</div>
          )}
        </div>
      )}
    </main>
  );
}

createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <PopupApp />
  </React.StrictMode>,
);

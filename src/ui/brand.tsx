import { useEffect, useState } from 'react';
import {
  detectDefaultLocale,
  getMessages,
  isSupportedLocale,
  SUPPORTED_LOCALES,
} from '../core/i18n';
import type {
  ExtensionSettings,
  Locale,
  Severity,
  ThemePreference,
  Verdict,
} from '../core/types';

export type ThemeMode = 'dark' | 'light';

const THEME_PREF_STORAGE_KEY = 'approval_lens_theme_pref';
const LOCALE_STORAGE_KEY = 'approval_lens_locale';
const SETTINGS_STORAGE_KEY = 'approvalLensSettings';

export function isThemePreference(val: unknown): val is ThemePreference {
  return val === 'light' || val === 'dark' || val === 'system';
}

function resolveSystemTheme(): ThemeMode {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

function readInitialThemePreference(): ThemePreference {
  try {
    const saved = localStorage.getItem(THEME_PREF_STORAGE_KEY);
    if (isThemePreference(saved)) return saved;
  } catch {
    // Fallback to Warm Oat Light default
  }
  return 'light';
}

function resolveEffectiveTheme(pref: ThemePreference): ThemeMode {
  return pref === 'system' ? resolveSystemTheme() : pref;
}

// Apply initial data-theme synchronously before first React paint to prevent theme flash
if (typeof document !== 'undefined') {
  const initialPref = readInitialThemePreference();
  document.documentElement.setAttribute('data-theme', resolveEffectiveTheme(initialPref));
}

export function useLocale(): [Locale, (next: Locale) => void, (next: Locale) => void] {
  const [locale, setLocaleState] = useState<Locale>(() => {
    try {
      const saved = localStorage.getItem(LOCALE_STORAGE_KEY);
      if (isSupportedLocale(saved)) return saved;
    } catch {
      // Fallback
    }
    return detectDefaultLocale(typeof navigator !== 'undefined' ? navigator.language : 'en');
  });

  useEffect(() => {
    document.documentElement.lang = locale;
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      // Ignore storage errors
    }
  }, [locale]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === LOCALE_STORAGE_KEY && isSupportedLocale(e.newValue)) {
        setLocaleState(e.newValue);
      }
    };
    window.addEventListener('storage', onStorage);

    const onChromeStorage = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName === 'local' && changes[SETTINGS_STORAGE_KEY]?.newValue) {
        const nextSettings = changes[SETTINGS_STORAGE_KEY].newValue as Partial<ExtensionSettings>;
        if (isSupportedLocale(nextSettings.locale)) {
          setLocaleState(nextSettings.locale);
        }
      }
    };
    try {
      chrome?.storage?.onChanged?.addListener(onChromeStorage);
    } catch {
      // Ignore outside extension runtime
    }

    return () => {
      window.removeEventListener('storage', onStorage);
      try {
        chrome?.storage?.onChanged?.removeListener(onChromeStorage);
      } catch {
        // Ignore
      }
    };
  }, []);

  const setLocale = (next: Locale) => {
    setLocaleState(next);
    try {
      chrome?.runtime?.sendMessage?.({
        type: 'UPDATE_SETTINGS',
        settings: { locale: next },
      });
    } catch {
      // Ignore outside extension context
    }
  };

  // Third tuple entry syncs from stored settings without writing back to chrome.storage
  return [locale, setLocale, setLocaleState];
}

export function LocaleSwitcher({
  locale,
  onChange,
}: {
  locale: Locale;
  onChange: (next: Locale) => void;
}) {
  return (
    <div className="segmented-control" role="group" aria-label="Language">
      {SUPPORTED_LOCALES.map((opt) => (
        <button
          key={opt.code}
          type="button"
          className={`segmented-btn ${locale === opt.code ? 'active' : ''}`}
          onClick={() => onChange(opt.code)}
          title={opt.label}
          aria-pressed={locale === opt.code}
        >
          {opt.shortLabel}
        </button>
      ))}
    </div>
  );
}

export function useThemePreference(): {
  preference: ThemePreference;
  resolvedTheme: ThemeMode;
  setPreference: (next: ThemePreference) => void;
  syncPreference: (next: ThemePreference) => void;
  toggleTheme: () => void;
} {
  const [preference, setPreferenceState] = useState<ThemePreference>(readInitialThemePreference);
  const [systemTheme, setSystemTheme] = useState<ThemeMode>(resolveSystemTheme);

  const resolvedTheme: ThemeMode = preference === 'system' ? systemTheme : preference;

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mql = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (ev: MediaQueryListEvent) => {
      setSystemTheme(ev.matches ? 'dark' : 'light');
    };
    mql.addEventListener('change', onChange);
    return () => mql.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', resolvedTheme);
    try {
      localStorage.setItem(THEME_PREF_STORAGE_KEY, preference);
    } catch {
      // Ignore storage errors
    }
  }, [preference, resolvedTheme]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === THEME_PREF_STORAGE_KEY && isThemePreference(e.newValue)) {
        setPreferenceState(e.newValue);
      }
    };
    window.addEventListener('storage', onStorage);

    const onChromeStorage = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName === 'local' && changes[SETTINGS_STORAGE_KEY]?.newValue) {
        const nextSettings = changes[SETTINGS_STORAGE_KEY].newValue as Partial<ExtensionSettings>;
        if (isThemePreference(nextSettings.theme)) {
          setPreferenceState(nextSettings.theme);
        }
      }
    };
    try {
      chrome?.storage?.onChanged?.addListener(onChromeStorage);
    } catch {
      // Ignore outside extension runtime
    }

    return () => {
      window.removeEventListener('storage', onStorage);
      try {
        chrome?.storage?.onChanged?.removeListener(onChromeStorage);
      } catch {
        // Ignore
      }
    };
  }, []);

  const setPreference = (next: ThemePreference) => {
    setPreferenceState(next);
    try {
      chrome?.runtime?.sendMessage?.({
        type: 'UPDATE_SETTINGS',
        settings: { theme: next },
      });
    } catch {
      // Ignore outside extension context
    }
  };

  const toggleTheme = () => {
    setPreference(resolvedTheme === 'dark' ? 'light' : 'dark');
  };

  return {
    preference,
    resolvedTheme,
    setPreference,
    syncPreference: setPreferenceState,
    toggleTheme,
  };
}

export function useTheme(): [ThemeMode, () => void] {
  const { resolvedTheme, toggleTheme } = useThemePreference();
  return [resolvedTheme, toggleTheme];
}

export function ThemePreferenceSwitcher({
  preference,
  onChange,
  locale = 'en',
}: {
  preference: ThemePreference;
  onChange: (next: ThemePreference) => void;
  locale?: Locale;
}) {
  const msg = getMessages(locale);
  const options: ReadonlyArray<{ value: ThemePreference; label: string }> = [
    { value: 'light', label: msg.themeLight },
    { value: 'dark', label: msg.themeDark },
    { value: 'system', label: msg.themeSystem },
  ];

  return (
    <div className="segmented-control" role="group" aria-label={msg.appearanceLabel}>
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          className={`segmented-btn ${preference === opt.value ? 'active' : ''}`}
          onClick={() => onChange(opt.value)}
          aria-pressed={preference === opt.value}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

/**
 * A1. Standalone Toolbar & Compact Brandmark — Optical O
 * Circular optical aperture ring with upper concave reflection arc derived
 * directly from the custom 'O' of the original APPROVAL LENS wordmark.
 */
export function OpticalOBrandmark({
  size = 20,
  monochrome = false,
}: {
  size?: number;
  monochrome?: boolean;
}) {
  const ringStroke = size <= 16 ? 2.2 : 1.9;
  const arcStroke = size <= 16 ? 1.8 : 1.55;
  const strokeColor = monochrome ? 'currentColor' : 'var(--brand-graphic, var(--brand))';

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="brandmark-svg"
    >
      <circle cx="12" cy="12" r="8.2" stroke={strokeColor} strokeWidth={ringStroke} />
      <path
        d="M8.8 9.2C10.5 7.7 13.5 7.7 15.2 9.2"
        stroke={strokeColor}
        strokeWidth={arcStroke}
        strokeLinecap="round"
      />
    </svg>
  );
}

/**
 * A2. Legacy Optical Crest Symbol (retained for backward compatibility)
 */
export function OpticalCrestBrandmark({
  size = 24,
  monochrome = false,
}: {
  size?: number;
  monochrome?: boolean;
}) {
  return <OpticalOBrandmark size={size} monochrome={monochrome} />;
}

/**
 * B. Standalone Custom Wordmark — APPROVAL LENS (Preserved Shipped Geometry)
 * Custom 'A' features the concave optical lens-arc crossbar and 'O' mirrors the inner aperture ring.
 */
export function OpticalCrestWordmark({
  scale = 0.82,
  monochrome = false,
}: {
  scale?: number;
  monochrome?: boolean;
}) {
  const w = Math.round(188 * scale);
  const h = Math.round(24 * scale);
  const ink = monochrome ? 'currentColor' : 'var(--text)';
  const accent = monochrome ? 'currentColor' : 'var(--brand-graphic, var(--brand))';

  return (
    <svg
      width={w}
      height={h}
      viewBox="0 0 188 24"
      fill="none"
      aria-label="Approval Lens"
      className="wordmark-svg"
    >
      {/* Custom 'A' with concave optical lens-arc crossbar */}
      <path
        d="M3 19L9 5L15 19"
        stroke={ink}
        strokeWidth="2.1"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M5.5 14C7.8 15.6 10.2 15.6 12.5 14"
        stroke={accent}
        strokeWidth="2"
        strokeLinecap="round"
      />
      <text
        x="17.5"
        y="18.5"
        fill={ink}
        fontFamily="-apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif"
        fontWeight="700"
        fontSize="14.5"
        letterSpacing="1.2"
      >
        PPR
      </text>
      {/* Custom Optical Aperture 'O' */}
      <circle cx="62.5" cy="13.2" r="5.3" stroke={accent} strokeWidth="2" />
      <path
        d="M60.5 11.4C61.6 10.4 63.4 10.4 64.5 11.4"
        stroke={accent}
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <text
        x="71"
        y="18.5"
        fill={ink}
        fontFamily="-apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif"
        fontWeight="700"
        fontSize="14.5"
        letterSpacing="1.2"
      >
        VAL
      </text>
      <text
        x="112"
        y="18.5"
        fill={accent}
        fontFamily="-apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif"
        fontWeight="600"
        fontSize="14.5"
        letterSpacing="2.4"
      >
        LENS
      </text>
    </svg>
  );
}

/**
 * C. Header Wordmark Signature — Standalone Original Wordmark (DESIGN.md §2.1)
 */
export function OpticalCrestCombo({
  wordScale = 0.78,
}: {
  markSize?: number;
  wordScale?: number;
}) {
  return (
    <div className="brand-lockup" title="Approval Lens">
      <OpticalCrestWordmark scale={wordScale} />
    </div>
  );
}

/* ============================================================================
 * Monoline (1.5px - 1.7px stroke) Vector Icon System
 * ========================================================================== */

export function VerdictIcon({ verdict, size = 16 }: { verdict: Verdict; size?: number }) {
  switch (verdict) {
    case 'KNOWN_MALICIOUS':
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.65"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2" />
          <line x1="12" y1="8" x2="12" y2="12.5" />
          <line x1="12" y1="16" x2="12.01" y2="16" />
        </svg>
      );
    case 'HIGH_RISK':
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.65"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
          <line x1="12" y1="9" x2="12" y2="13" />
          <line x1="12" y1="17" x2="12.01" y2="17" />
        </svg>
      );
    case 'PERMISSION_NOTICE':
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.65"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <circle cx="12" cy="12" r="9.5" />
          <line x1="12" y1="16" x2="12" y2="11.5" />
          <line x1="12" y1="8.2" x2="12.01" y2="8.2" />
        </svg>
      );
    case 'REVIEW_NEEDED':
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.65"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="M12 2L22 12L12 22L2 12L12 2Z" />
          <line x1="12" y1="8.5" x2="12" y2="12.5" />
          <line x1="12" y1="15.5" x2="12.01" y2="15.5" />
        </svg>
      );
    case 'UNANALYZED':
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.65"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <circle cx="12" cy="12" r="9.5" />
          <path d="M9.6 9.4a2.4 2.4 0 0 1 4.5 1.2c0 1.6-2.1 2-2.1 3.2" />
          <line x1="12" y1="17" x2="12.01" y2="17" />
        </svg>
      );
    case 'UNDERSTOOD':
    default:
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.65"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <circle cx="12" cy="12" r="9.5" />
          <path d="M8.5 12.3l2.3 2.3 4.8-4.8" />
        </svg>
      );
  }
}

export function SeverityIcon({ severity, size = 15 }: { severity: Severity; size?: number }) {
  switch (severity) {
    case 'CRITICAL':
      return <VerdictIcon verdict="KNOWN_MALICIOUS" size={size} />;
    case 'HIGH':
      return <VerdictIcon verdict="HIGH_RISK" size={size} />;
    case 'MEDIUM':
    case 'LOW':
      return <VerdictIcon verdict="REVIEW_NEEDED" size={size} />;
    case 'INFO':
    default:
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <circle cx="12" cy="12" r="9.5" />
          <line x1="12" y1="11" x2="12" y2="16" />
          <line x1="12" y1="8" x2="12.01" y2="8" />
        </svg>
      );
  }
}

export function StatusCheckIcon({ size = 16 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9.5" />
      <path d="M8.5 12.3l2.3 2.3 4.8-4.8" />
    </svg>
  );
}

export function StatusPauseIcon({ size = 16 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9.5" />
      <line x1="10" y1="9" x2="10" y2="15" />
      <line x1="14" y1="9" x2="14" y2="15" />
    </svg>
  );
}

export function SlidersIcon({ size = 14 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <line x1="4" y1="7" x2="20" y2="7" />
      <line x1="4" y1="17" x2="20" y2="17" />
      <circle cx="9" cy="7" r="2.2" fill="var(--surface)" />
      <circle cx="15" cy="17" r="2.2" fill="var(--surface)" />
    </svg>
  );
}

export function ChevronRightIcon({ size = 13 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <polyline points="9 6 15 12 9 18" />
    </svg>
  );
}

export function ChevronLeftIcon({ size = 13 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <polyline points="15 18 9 12 15 6" />
    </svg>
  );
}

export function PlusMinusIcon({ open, size = 13 }: { open: boolean; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <line x1="5" y1="12" x2="19" y2="12" />
      {!open && <line x1="12" y1="5" x2="12" y2="19" />}
    </svg>
  );
}

export function LockPrivacyIcon({ size = 13 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </svg>
  );
}

export function CopyIcon({ size = 12 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="9" y="9" width="12" height="12" rx="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </svg>
  );
}

export function CheckIcon({ size = 12 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <polyline points="20 6 9 17 4 12" />
    </svg>
  );
}

export function ChevronIcon({
  open,
  size = 14,
}: {
  open: boolean;
  size?: number;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={{
        transform: open ? 'rotate(180deg)' : 'rotate(0deg)',
        transition: 'transform 160ms var(--ease-out)',
      }}
    >
      <polyline points="6 9 12 15 18 9" />
    </svg>
  );
}

export function ThemeToggleIcon({ theme, size = 14 }: { theme: ThemeMode; size?: number }) {
  if (theme === 'dark') {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="4.5" />
        <line x1="12" y1="2" x2="12" y2="4" />
        <line x1="12" y1="20" x2="12" y2="22" />
        <line x1="4.93" y1="4.93" x2="6.34" y2="6.34" />
        <line x1="17.66" y1="17.66" x2="19.07" y2="19.07" />
        <line x1="2" y1="12" x2="4" y2="12" />
        <line x1="20" y1="12" x2="22" y2="12" />
        <line x1="4.93" y1="19.07" x2="6.34" y2="17.66" />
        <line x1="17.66" y1="6.34" x2="19.07" y2="4.93" />
      </svg>
    );
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
    </svg>
  );
}

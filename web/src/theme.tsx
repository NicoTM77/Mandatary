import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from 'react';

/** The appearance that is actually applied. */
export type Theme = 'light' | 'dark';

/** What the person chose: follow the operating system, or force one appearance. */
export type ThemePreference = 'system' | 'light' | 'dark';

interface ThemeValue {
  /** The applied appearance (what `data-theme` on <html> says). */
  theme: Theme;
  /** The saved choice. `system` follows the operating system / browser. */
  preference: ThemePreference;
  /** Applies a choice and remembers it in this browser. */
  setPreference: (preference: ThemePreference) => void;
  /** Steps System → Light → Dark → System. */
  cyclePreference: () => void;
}

const ThemeContext = createContext<ThemeValue | null>(null);

const DARK_QUERY = '(prefers-color-scheme: dark)';

/**
 * The one browser-local, non-secret key of the UI. Its value is exactly `system`, `light` or `dark`; anything else is
 * ignored. It carries no identity, session or credential. `public/assets/theme-init.js` reads the same key and
 * values before first paint (a test pins the two copies together).
 */
export const THEME_STORAGE_KEY = 'mandatary-theme';

const ORDER: readonly ThemePreference[] = ['system', 'light', 'dark'];

export function isThemePreference(value: unknown): value is ThemePreference {
  return value === 'system' || value === 'light' || value === 'dark';
}

/** System → Light → Dark → System. */
export function nextPreference(current: ThemePreference): ThemePreference {
  return ORDER[(ORDER.indexOf(current) + 1) % ORDER.length] ?? 'system';
}

function systemPrefersDark(): boolean {
  return typeof globalThis.matchMedia === 'function' && globalThis.matchMedia(DARK_QUERY).matches;
}

/** Reads the saved choice. Missing, invalid or unreadable storage (blocked, private mode) is `system`. */
export function readStoredPreference(): ThemePreference {
  try {
    const value = globalThis.localStorage?.getItem(THEME_STORAGE_KEY);
    return isThemePreference(value) ? value : 'system';
  } catch {
    return 'system';
  }
}

/** Best effort: a browser that refuses storage still switches the current page. */
function storePreference(preference: ThemePreference): void {
  try {
    globalThis.localStorage?.setItem(THEME_STORAGE_KEY, preference);
  } catch {
    // Storage is unavailable or full: the choice then lasts for this page view only.
  }
}

/**
 * Theme contract (P1.16.1, D-THEME-1, amended by the pre-Phase-2 correction pass): three states.
 *
 * - `system` (the default when nothing valid is saved) follows `prefers-color-scheme` live;
 * - `light` and `dark` are explicit overrides that ignore later system changes.
 *
 * The CHOICE (not the resolved appearance) is saved in `localStorage` under `mandatary-theme`, so it survives a
 * full page navigation (the sidebar links are real document loads), a reload and a browser restart. It is the only
 * thing this application stores in the browser: no identity, session, token or secret ever goes there. A failing
 * storage never breaks rendering or the switch on the current page.
 *
 * The applied theme is set as data-theme on <html> so scrollbars, form controls and overscroll follow it
 * (color-scheme is declared per theme in style.css). `public/assets/theme-init.js` applies the same result before
 * the first paint, so a saved or system dark theme does not flash light.
 *
 * `initial` (tests, the gallery) replaces the storage read and is never written by mounting.
 */
export function ThemeProvider({ children, initial }: { children: ReactNode; initial?: ThemePreference }) {
  const [system, setSystem] = useState<Theme>(() => (systemPrefersDark() ? 'dark' : 'light'));
  const [preference, setPreferenceState] = useState<ThemePreference>(() => initial ?? readStoredPreference());
  const theme: Theme = preference === 'system' ? system : preference;

  useEffect(() => {
    if (typeof globalThis.matchMedia !== 'function') return;
    const query = globalThis.matchMedia(DARK_QUERY);
    const onChange = (event: MediaQueryListEvent) => setSystem(event.matches ? 'dark' : 'light');
    query.addEventListener('change', onChange);
    return () => query.removeEventListener('change', onChange);
  }, []);

  // Another tab changed the choice: follow it, so two open tabs never disagree after the next click.
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === THEME_STORAGE_KEY || event.key === null) setPreferenceState(readStoredPreference());
    };
    globalThis.addEventListener('storage', onStorage);
    return () => globalThis.removeEventListener('storage', onStorage);
  }, []);

  // A layout effect, so data-theme is set before the browser paints the first committed frame: the page and the
  // brand mark (whose colours are theme tokens) are never painted once in the light default on a dark system.
  useLayoutEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme;
    return () => {
      delete root.dataset.theme;
    };
  }, [theme]);

  const setPreference = useCallback((next: ThemePreference) => {
    storePreference(next);
    setPreferenceState(next);
  }, []);
  const cyclePreference = useCallback(() => setPreference(nextPreference(preference)), [preference, setPreference]);
  const value = useMemo(() => ({ theme, preference, setPreference, cyclePreference }), [theme, preference, setPreference, cyclePreference]);
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeValue {
  const value = useContext(ThemeContext);
  if (!value) throw new Error('useTheme must be used inside ThemeProvider');
  return value;
}

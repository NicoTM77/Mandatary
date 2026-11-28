import { cleanup, render } from '@testing-library/react';
import { readFileSync } from 'node:fs';
import { createContext, runInContext } from 'node:vm';
import { afterEach, expect, test } from 'vitest';
import { ICON_PATHS } from './ui/BrandMark';
import { ThemeProvider } from './theme';

/**
 * The document shell (index.html and the files it names under /assets). Pre-Phase-2 correction pass: the blocking
 * theme script that stops a wrong-theme flash, and the browser-tab icon. Read from the source tree the build copies
 * verbatim (public/ and brand/), so a drift between the approved artwork and the tab icon fails here.
 */
// The paths are the fixed literals below (this repository's own files), never input.
/* eslint-disable security/detect-non-literal-fs-filename */
const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
const bytes = (path: string) => readFileSync(new URL(path, import.meta.url));
/* eslint-enable security/detect-non-literal-fs-filename */

afterEach(() => {
  cleanup();
  localStorage.clear();
  document.documentElement.removeAttribute('data-theme');
});

// ───────────────────────── theme-init.js (first paint) ─────────────────────────

const INIT = read('../public/assets/theme-init.js');

/** Runs the real script against a stub browser and returns what it set on <html>. */
function appliedByInit(saved: string | null | 'throws', systemDark: boolean | 'no-matchmedia'): string | undefined {
  const root: { dataset: Record<string, string> } = { dataset: {} };
  const sandbox = {
    document: { documentElement: root },
    localStorage:
      saved === 'throws'
        ? {
            getItem() {
              throw new Error('blocked');
            },
          }
        : { getItem: (key: string) => (key === 'mandatary-theme' ? saved : null) },
    ...(systemDark === 'no-matchmedia' ? {} : { matchMedia: (query: string) => ({ matches: query === '(prefers-color-scheme: dark)' && systemDark }) }),
  };
  // `globalThis` inside a vm context is the sandbox itself, which is how the script reaches storage and matchMedia.
  const context = createContext(sandbox);
  runInContext(INIT, context);
  return root.dataset.theme;
}

test('the first-paint script applies exactly what the provider applies, for every saved value and system preference', () => {
  const saved: Array<string | null | 'throws'> = [null, 'system', 'light', 'dark', 'blue', '', 'DARK', 'throws'];
  for (const value of saved) {
    for (const dark of [true, false, 'no-matchmedia'] as const) {
      const expected = appliedByInit(value, dark);
      // The provider, reading the same storage and the same system preference.
      cleanup();
      document.documentElement.removeAttribute('data-theme');
      localStorage.clear();
      if (value !== null && value !== 'throws') localStorage.setItem('mandatary-theme', value);
      Object.defineProperty(globalThis, 'matchMedia', {
        configurable: true,
        writable: true,
        value:
          dark === 'no-matchmedia'
            ? undefined
            : () => ({ matches: dark, addEventListener: () => undefined, removeEventListener: () => undefined }),
      });
      // A throwing storage is covered by ui.test.tsx; here only the readable cases are compared with the provider.
      if (value !== 'throws') {
        render(<ThemeProvider>{null}</ThemeProvider>);
        expect(document.documentElement.dataset.theme, `saved=${String(value)} dark=${String(dark)}`).toBe(expected);
      } else {
        expect(expected).toBe(dark === true ? 'dark' : 'light');
      }
    }
  }
  Reflect.deleteProperty(globalThis, 'matchMedia');
});

test('the first-paint script only reads: it never writes storage, cookies or anything else', () => {
  expect(INIT).not.toMatch(/setItem|removeItem|cookie|fetch|XMLHttpRequest|eval|innerHTML|location|\.write\(/);
  expect(INIT).toContain("'mandatary-theme'");
});

test('index.html loads the theme script synchronously before the application, from the same origin', () => {
  const html = read('../index.html');
  const init = html.indexOf('<script src="/assets/theme-init.js"></script>');
  const app = html.indexOf('<script type="module" src="/src/main.tsx">');
  expect(init).toBeGreaterThan(-1);
  expect(app).toBeGreaterThan(init);
  // No inline script (CSP script-src 'self') and no remote reference of any kind.
  expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/);
  expect(html).not.toMatch(/https?:\/\//);
});

// ───────────────────────── browser-tab icon ─────────────────────────

test('index.html names the tab icons under /assets (absolute, same-origin) for every document route', () => {
  const html = read('../index.html');
  expect(html).toContain('<link rel="icon" type="image/svg+xml" sizes="any" href="/assets/favicon.svg" />');
  expect(html).toContain('<link rel="icon" type="image/png" sizes="32x32" href="/assets/favicon-32.png" />');
  expect(html).toContain('<link rel="apple-touch-icon" sizes="180x180" href="/assets/apple-touch-icon.png" />');
});

function pathsOf(svg: string): string[] {
  return Array.from(svg.matchAll(/<path\b[^>]*\bd="([^"]+)"/g), (match) => match[1] as string);
}

test('the tab icon is the approved gateway icon with unchanged geometry and colours, on a Midnight square, with no stylesheet', () => {
  const favicon = read('../public/assets/favicon.svg');
  const approved = read('../brand/mandatary-icon.svg');
  expect(pathsOf(favicon)).toEqual(pathsOf(approved));
  expect(pathsOf(favicon)).toEqual([ICON_PATHS.gateway, ICON_PATHS.pillarLeft, ICON_PATHS.pillarRight, ICON_PATHS.m]);
  // The approved dark-surface colours, unchanged (the same fills as brand/mandatary-icon.svg), on the Midnight brand colour so it reads on any tab strip.
  const fills = (svg: string) => Array.from(svg.matchAll(/<path\b[^>]*\bfill="([^"]+)"/g), (match) => match[1]);
  expect(fills(favicon)).toEqual(fills(approved));
  expect(favicon).toContain('<rect width="512" height="512" rx="112" fill="#101B2A"/>');
  // A stylesheet inside an SVG image is refused by the product CSP (style-src 'self') in WebKit and logged as a console error: there is none.
  expect(favicon).not.toMatch(/<style|style=|@media/i);
  // Inert: no script, event handler, link, image, foreignObject or external reference.
  expect(favicon).not.toMatch(/<script|<foreignObject|<image|<a\b|<use\b|\son[a-z]+=|href=|url\(|https?:\/\/(?!www\.w3\.org)/i);
});

test('the raster fallbacks are real PNGs of the stated size', () => {
  const png = (path: string) => {
    const data = bytes(path);
    expect(data.subarray(0, 8).toString('hex')).toBe('89504e470d0a1a0a');
    return { width: data.readUInt32BE(16), height: data.readUInt32BE(20), length: data.length };
  };
  expect(png('../public/assets/favicon-32.png')).toMatchObject({ width: 32, height: 32 });
  expect(png('../public/assets/apple-touch-icon.png')).toMatchObject({ width: 180, height: 180 });
});

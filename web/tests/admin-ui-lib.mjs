import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHmac } from 'node:crypto';
import https from 'node:https';
import process from 'node:process';
import { URL } from 'node:url';
import jsQR from 'jsqr';
import { engineName } from './engine.mjs';
import { auditAccessibility } from './a11y-audit.mjs';

/* global fetch, document, localStorage, sessionStorage, location, atob, Blob, createImageBitmap, Image, MutationObserver, window, getComputedStyle */

// Helpers for the admin UI browser tests (P1.16.3). Test-only. Everything here talks to the loopback
// synthetic TLS fixture started by internal/auth/admin_ui_browser_test.go; nothing reaches the network,
// and no helper prints a secret (failures name the surface, never the value).

export function appOrigin(value) {
  const url = new URL(value);
  assert.equal(url.protocol, 'https:');
  assert.equal(url.hostname, 'example.invalid');
  assert.notEqual(url.port, '');
  assert.equal(url.pathname, '/');
  assert.equal(url.search, '');
  assert.equal(url.hash, '');
  return url;
}

export function controlBase(value) {
  const url = new URL(value);
  assert.equal(url.protocol, 'http:');
  assert.equal(url.hostname, '127.0.0.1');
  return url;
}

const DOCUMENTS = new Set(['/', '/setup', '/login', '/security', '/recovery', '/agents', '/policy', '/policy/users', '/policy/groups', '/policy/agents', '/backup', '/restore', '/restore/review']);
const API_GET = new Set([
  '/api/v1/session',
  '/api/v1/setup/session',
  '/api/v1/account/security',
  '/api/v1/recovery/state',
  '/api/v1/admin/agents',
  // Policy administration (P1.17): the four management pages' lists.
  '/api/v1/admin/policy/users',
  '/api/v1/admin/policy/groups',
  '/api/v1/admin/policy/agents',
  '/api/v1/admin/policy/rules',
  // Recovery (P1.18): the restored-records manifest.
  '/api/v1/admin/restore/manifest',
]);
// Policy administration commands (P1.17), by method. Identifiers are server-issued path segments; nothing else is open.
const ID = '[A-Za-z0-9._-]+';
const POLICY_COMMANDS = new Map([
  [
    'POST',
    [
      /^\/api\/v1\/admin\/(users|groups|agents)$/,
      new RegExp(`^/api/v1/admin/(users|groups|agents)/${ID}/(disable|enable)$`),
      /^\/api\/v1\/admin\/policy\/rules(\/preview)?$/,
      new RegExp(`^/api/v1/admin/policy/rules/${ID}/(enable|disable)$`),
    ],
  ],
  ['PUT', [new RegExp(`^/api/v1/admin/groups/${ID}/members/(user|agent)/${ID}$`), new RegExp(`^/api/v1/admin/agents/${ID}/owner$`), new RegExp(`^/api/v1/admin/policy/rules/${ID}$`)]],
  ['DELETE', [new RegExp(`^/api/v1/admin/groups/${ID}$`), new RegExp(`^/api/v1/admin/groups/${ID}/members/(user|agent)/${ID}$`), new RegExp(`^/api/v1/admin/policy/rules/${ID}$`)]],
]);
function allowsPolicyCommand(method, pathname) {
  return (POLICY_COMMANDS.get(method) ?? []).some((pattern) => pattern.test(pathname));
}
// Account-security, step-up, recovery and agent-credential routes (P1.16.4).
const API_POST_SECURITY = new Set([
  '/api/v1/stepup/password',
  '/api/v1/stepup/totp',
  '/api/v1/stepup/webauthn/begin',
  '/api/v1/stepup/webauthn/finish',
  '/api/v1/login/webauthn/begin',
  '/api/v1/login/webauthn/finish',
  '/api/v1/account/totp',
  '/api/v1/account/totp/confirm',
  '/api/v1/account/totp/remove',
  '/api/v1/account/recovery-codes',
  '/api/v1/account/webauthn/register/begin',
  '/api/v1/account/webauthn/register/finish',
  '/api/v1/account/webauthn/remove',
  '/api/v1/account/authenticators/rename',
  '/api/v1/account/addresses',
  '/api/v1/account/addresses/proof',
  '/api/v1/account/addresses/confirm',
  '/api/v1/account/addresses/remove',
  '/api/v1/recovery',
  '/api/v1/recovery/totp',
  '/api/v1/recovery/totp/confirm',
  '/api/v1/recovery/webauthn/begin',
  '/api/v1/recovery/webauthn/finish',
]);
// Agent credentials: issue, rotate and revoke on a server-issued agent (and credential) identifier.
const SEGMENT = /^[A-Za-z0-9._-]+$/;
function allowsAgentPost(pathname) {
  const parts = pathname.split('/'); // '', api, v1, admin, agents, {agent}, credentials, ...rest
  if (parts.length < 7 || parts.slice(0, 5).join('/') !== '/api/v1/admin/agents') return false;
  const [agent, kind, ...rest] = parts.slice(5);
  if (!SEGMENT.test(agent) || kind !== 'credentials') return false;
  if (rest.length === 0) return true;
  if (rest.length === 1) return rest[0] === 'rotate';
  return rest.length === 2 && SEGMENT.test(rest[0]) && rest[1] === 'revoke';
}
const API_POST = new Set([
  '/api/v1/setup/exchange',
  '/api/v1/setup/account',
  '/api/v1/setup/addresses/proof',
  '/api/v1/setup/addresses/confirm',
  '/api/v1/setup/totp',
  '/api/v1/setup/totp/confirm',
  '/api/v1/setup/complete',
  '/api/v1/login',
  '/api/v1/login/totp',
  '/api/v1/login/no-mfa',
  '/api/v1/logout',
  // Recovery (P1.18): export, restore and the named, per-record approvals.
  '/api/v1/admin/backup/export',
  '/api/v1/admin/restore',
  '/api/v1/admin/restore/approvals',
]);

/** The only browser egress: the exact fixture origin, known documents/assets and the known API paths, no query string. */
export function allowsAppRequest(origin, value, method) {
  const url = new URL(value);
  if (url.origin !== origin.origin || url.username || url.password || url.search || url.hash) return false;
  if (method === 'GET') return DOCUMENTS.has(url.pathname) || API_GET.has(url.pathname) || /^\/assets\/[A-Za-z0-9._-]+$/.test(url.pathname);
  return (method === 'POST' && (API_POST.has(url.pathname) || API_POST_SECURITY.has(url.pathname) || allowsAgentPost(url.pathname))) || allowsPolicyCommand(method, url.pathname);
}

// ───────────────────────── control channel (fixture host actions) ─────────────────────────

export function control(base) {
  const call = async (method, path, body) => {
    const response = await fetch(new URL(path, base), { method, body: body === undefined ? undefined : JSON.stringify(body), headers: body === undefined ? {} : { 'Content-Type': 'application/json' } });
    assert.equal(response.status, 200, `control ${method} ${path}`);
    return response.json();
  };
  return {
    /** Host terminal: `mandatary setup reveal`. */
    revealToken: async () => (await call('POST', '/reveal')).token,
    /** The newest address proof delivered to the loopback SMTP receiver. */
    lastProof: async () => (await call('GET', '/proof')).proof,
    /** Moves the SERVER clock forward (the browser's own clock is untouched). */
    advance: (seconds) => call('POST', '/advance', { seconds }),
    /** The server's periodic cleanup tick (cmd/mandatary runs it every 30 s). */
    maintain: () => call('POST', '/maintain'),
    now: async () => (await call('GET', '/now')).unix,
    seed: async () => (await call('GET', '/seed')).seed,
    policy: (mfa) => call('POST', '/policy', { mfa }),
    /** Whether any of these values appears in the server log. */
    leaked: async (canaries) => (await call('POST', '/check-logs', { canaries })).leaked,
    /** Whether any of these values rests in the raw database/WAL/shm bytes. */
    storeLeaked: async (canaries) => (await call('POST', '/check-store', { canaries })).leaked,
    /** The newest address proof mailed to one recipient. */
    proofTo: async (to) => (await call('POST', '/proof', { to })).proof,
    /** Delivers the durable security-notice outbox to the loopback receiver; resolves with the count sent. */
    dispatch: async () => (await call('POST', '/dispatch')).dispatched,
    /** Messages held by the loopback receiver and their recipients. */
    mailbox: () => call('GET', '/mailbox'),
    /** The administrator role is switched off (the account becomes an ordinary person). */
    demote: () => call('POST', '/demote'),
    /** The mail relay disappears: later notices cannot be delivered. */
    breakMail: () => call('POST', '/break-mail'),
    /** An agent presents this token to the shared verifier: accepted now? */
    agentAccepts: async (token) => (await call('POST', '/agent-accepts', { token })).accepted,
    /** P1.18 fixture host actions (internal/auth/recovery_ui_browser_test.go): a seeded world, a change made after a backup, the modeled host recovery, the installation's state, a real database fault, an ordinary signed-in person. */
    world: () => call('POST', '/world'),
    localChange: () => call('POST', '/local-change'),
    state: () => call('GET', '/state'),
    /** Runs the REAL host recovery; returns the NEW administrator's synthetic credentials { username, password, seed }. */
    ceremony: () => call('POST', '/ceremony'),
    fault: (on) => call('POST', '/fault', { on }),
    ordinary: async () => (await call('POST', '/ordinary')).cookie,
  };
}

// ───────────────────────── TOTP (RFC 6238, SHA-256, 6 digits, 30 s) ─────────────────────────

function base32Decode(text) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const char of text.replace(/[\s=]/g, '').toUpperCase()) {
    const index = alphabet.indexOf(char);
    assert.notEqual(index, -1, 'seed is not base32');
    bits += index.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let at = 0; at + 8 <= bits.length; at += 8) bytes.push(Number.parseInt(bits.slice(at, at + 8), 2));
  return Buffer.from(bytes);
}

export function totpCode(seed, unixSeconds) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(unixSeconds / 30)));
  const digest = createHmac('sha256', base32Decode(seed)).update(counter).digest();
  const offset = digest.at(-1) & 0x0f;
  const value = ((digest.at(offset) & 0x7f) << 24) | (digest.at(offset + 1) << 16) | (digest.at(offset + 2) << 8) | digest.at(offset + 3);
  return String(value % 1_000_000).padStart(6, '0');
}

// ───────────────────────── direct HTTP (a hostile client: any headers, any cookie) ─────────────────────────

// The raw client verifies the fixture server's TLS certificate: it trusts exactly the fixture's own public
// certificate (handed over by the Go test) and checks it against the name that certificate carries. The Host
// header and Origin still name the synthetic origin; certificate validation is never switched off.
const FIXTURE_CERT_NAME = 'example.com'; // a SAN of net/http/httptest's built-in certificate
function fixtureCA() {
  const pem = process.env.MANDATARY_FIXTURE_CA_PEM;
  assert.ok(pem && pem.includes('BEGIN CERTIFICATE'), 'MANDATARY_FIXTURE_CA_PEM (the fixture certificate) is required');
  return pem;
}

/**
 * Raw request to the fixture with full control over headers. Defaults mimic a same-origin browser fetch;
 * pass `headers` to break exactly one thing. Returns status, lower-cased headers and the parsed body.
 */
export function rawRequest(origin, { method, path, body, headers = {}, cookie, csrf, contentType = 'application/json', omit = [] }) {
  const send = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
  const merged = new Map([
    ['host', origin.host],
    ['origin', origin.origin],
    ['accept', 'application/json'],
  ]);
  if (method !== 'GET') merged.set('content-type', contentType);
  if (cookie) merged.set('cookie', cookie);
  if (csrf) merged.set('x-csrf-token', csrf);
  for (const [name, value] of Object.entries(headers)) merged.set(name.toLowerCase(), value);
  for (const name of omit) merged.delete(name.toLowerCase());
  if (send !== undefined) merged.set('content-length', String(Buffer.byteLength(send)));
  return new Promise((resolve, reject) => {
    const request = https.request(
      { host: '127.0.0.1', port: Number(origin.port), method, path, headers: Object.fromEntries(merged), ca: fixtureCA(), servername: FIXTURE_CERT_NAME },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // plain-text 404/405
          }
          resolve({ status: response.statusCode, headers: response.headers, json, setCookie: response.headers['set-cookie'] ?? [] });
        });
      },
    );
    request.on('error', reject);
    request.setTimeout(15_000, () => request.destroy(new Error('request timed out')));
    if (send !== undefined) request.write(send);
    request.end();
  });
}

export function cookieHeader(cookies, name) {
  const found = cookies.find((cookie) => cookie.name === name);
  assert.ok(found, `cookie ${name} present`);
  return { header: `${name}=${found.value}`, value: found.value };
}

// ───────────────────────── leakage scanning ─────────────────────────

export const THEME_KEY = 'mandatary-theme';

/** Surfaces where a secret must never appear: the DOM (text and attributes, also with whitespace removed), URL, title, storage. */
export async function scanSurfaces(page, secrets, label) {
  const surfaces = await page.evaluate(() => {
    const text = document.body.textContent ?? '';
    return {
      html: document.documentElement.outerHTML,
      compact: text.replace(/\s/g, ''),
      fields: Array.from(document.querySelectorAll('input')).map((input) => input.value),
      url: location.href,
      title: document.title,
      local: JSON.stringify({ ...localStorage }),
      session: JSON.stringify({ ...sessionStorage }),
      cookie: document.cookie,
    };
  });
  const flat = [surfaces.html, surfaces.compact, surfaces.url, surfaces.title, surfaces.local, surfaces.session, surfaces.cookie, ...surfaces.fields];
  for (const secret of secrets) {
    assert.ok(secret && secret.length >= 8, 'canary must be long enough to be meaningful');
    for (const [index, surface] of flat.entries()) assert.ok(!surface.includes(secret), `${label}: a secret reached surface #${index}`);
  }
  // The ONE thing the UI may keep in this browser is the theme choice (finding 3): a bare word under one key, never anything else.
  const stored = JSON.parse(surfaces.local);
  assert.deepEqual(
    Object.keys(stored).filter((key) => key !== THEME_KEY),
    [],
    `${label}: localStorage holds something other than the theme choice`,
  );
  for (const [key, value] of Object.entries(stored)) assert.match(`${key}=${value}`, /^mandatary-theme=(system|light|dark)$/, `${label}: the stored theme choice is not a known word`);
  assert.equal(surfaces.session, '{}', `${label}: sessionStorage written`);
  assert.equal(surfaces.cookie, '', `${label}: a script-readable cookie exists`);
  // Every scanned page state is also audited for the serious/critical structural accessibility rules.
  await auditAccessibility(page, label);
}

// ───────────────────────── enrollment QR code (finding 1) ─────────────────────────

/**
 * Reads the enrollment QR code the way a phone does and returns the decoded text, or null when nothing scannable is there. Two reads must agree:
 *
 *  1. the DRAWN SYMBOL: the live element's own geometry (its path of dark runs on its white tile) is rasterised here and decoded, after checking
 *     that the engine really paints it: it is visible, at a scannable size, not covered or clipped (a hit test at its centre reaches it) and its
 *     computed fills are black on white in the current theme (no theme token can recolour a scan target);
 *  2. the PIXELS the engine painted, where the engine allows it: an element screenshot decoded inside the page. WebKit's screenshot injects its own
 *     stylesheet, which the product CSP (style-src 'self') refuses and logs; the CSP is not relaxed for that, so WebKit relies on (1) alone.
 */
export async function scanEnrollmentQr(page) {
  const code = page.getByRole('img', { name: /QR code for your authenticator key/ });
  await code.waitFor();
  await code.scrollIntoViewIfNeeded();
  const symbol = await code.evaluate((svg) => {
    const rect = svg.getBoundingClientRect();
    const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
    const style = getComputedStyle(svg);
    return {
      viewBox: svg.getAttribute('viewBox'),
      path: svg.querySelector('path')?.getAttribute('d') ?? '',
      width: rect.width,
      height: rect.height,
      reachable: hit === svg || svg.contains(hit),
      shown: style.visibility === 'visible' && style.display !== 'none' && Number(style.opacity) === 1,
      tile: getComputedStyle(svg.querySelector('rect')).fill,
      modules: getComputedStyle(svg.querySelector('path')).fill,
    };
  });
  assert.ok(symbol.width >= 150 && symbol.height >= 150, 'the QR code is drawn at a scannable size');
  assert.ok(symbol.shown && symbol.reachable, 'the QR code is visible and not covered or clipped');
  assert.equal(symbol.tile, 'rgb(255, 255, 255)', 'white tile in every theme');
  assert.equal(symbol.modules, 'rgb(0, 0, 0)', 'black modules in every theme');
  const size = Number(symbol.viewBox?.split(' ')[2]);
  assert.ok(Number.isInteger(size) && size > 0, 'the symbol has a module grid');
  const scale = 8;
  const side = size * scale;
  const pixels = new Uint8ClampedArray(side * side * 4).fill(255);
  for (const run of symbol.path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
    const [x, y, width] = [Number(run[1]), Number(run[2]), Number(run[3])];
    for (let py = y * scale; py < (y + 1) * scale; py++) for (let px = x * scale; px < (x + width) * scale; px++) pixels.fill(0, (py * side + px) * 4, (py * side + px) * 4 + 3);
  }
  const drawn = jsQR(pixels, side, side)?.data ?? null;
  if (engineName === 'webkit') return drawn;

  const png = (await code.screenshot()).toString('base64');
  const raster = await page.evaluate(async (base64) => {
    const bytes = Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
    const bitmap = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
    const canvas = document.createElement('canvas');
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const context = canvas.getContext('2d');
    context.drawImage(bitmap, 0, 0);
    return { width: bitmap.width, height: bitmap.height, data: Array.from(context.getImageData(0, 0, bitmap.width, bitmap.height).data) };
  }, png);
  const painted = jsQR(Uint8ClampedArray.from(raster.data), raster.width, raster.height)?.data ?? null;
  assert.equal(painted, drawn, 'the painted pixels decode to the same text as the drawn symbol');
  return painted;
}

/**
 * Checks that a scanned provisioning URI and the written-out setup key are the SAME pending enrollment: one secret, the approved issuer,
 * the account that is being set up, and the parameters the page states beside the key. Returns the parsed parameters (never log the secret).
 */
export function assertQrMatchesManualKey(scanned, manualKey, account) {
  assert.ok(scanned, 'the enrollment QR code is scannable');
  const uri = new URL(scanned);
  assert.equal(uri.protocol, 'otpauth:');
  assert.equal(uri.host, 'totp');
  assert.equal(decodeURIComponent(uri.pathname), `/Mandatary:${account}`, 'issuer and account label');
  assert.equal(uri.searchParams.get('issuer'), 'Mandatary');
  assert.equal(uri.searchParams.get('secret'), manualKey, 'the QR code carries the very key shown for manual entry');
  assert.equal(uri.searchParams.get('algorithm'), 'SHA256');
  assert.equal(uri.searchParams.get('digits'), '6');
  assert.equal(uri.searchParams.get('period'), '30');
  assert.equal([...uri.searchParams.keys()].sort().join(','), 'algorithm,digits,issuer,period,secret', 'no other parameter');
  return { algorithm: uri.searchParams.get('algorithm'), digits: 6, period: 30 };
}

// ───────────────────────── tab icon and theme persistence (findings 3 and 5) ─────────────────────────

/** The icon links the document declares, and a direct fetch of each: right bytes, right type, never application HTML. */
export async function assertTabIcon(page, origin, label) {
  const links = await page.evaluate(() => Array.from(document.querySelectorAll('link[rel~="icon"], link[rel="apple-touch-icon"]')).map((link) => ({ rel: link.rel, href: link.getAttribute('href'), type: link.type, sizes: link.getAttribute('sizes') })));
  assert.ok(links.length >= 3, `${label}: the document declares its tab icons`);
  const svg = links.find((link) => link.type === 'image/svg+xml');
  assert.ok(svg && svg.href === '/assets/favicon.svg', `${label}: the vector icon is linked`);
  for (const link of links) {
    assert.ok(link.href?.startsWith('/assets/'), `${label}: icons are served from this origin`);
    const response = await rawRequest(origin, { method: 'GET', path: link.href });
    assert.equal(response.status, 200, `${label}: ${link.href}`);
    const type = response.headers['content-type'] ?? '';
    assert.match(type, /^image\/(svg\+xml|png)/, `${label}: ${link.href} content type`);
    assert.doesNotMatch(type, /html/, `${label}: ${link.href} is not application HTML`);
  }
  // The icon the browser really loaded for the tab is the one declared (the engine decoded it: its natural size is known).
  const loaded = await page.evaluate(async (href) => {
    const image = new Image();
    image.src = href;
    await image.decode();
    return { width: image.naturalWidth, height: image.naturalHeight };
  }, svg.href);
  assert.ok(loaded.width > 0 && loaded.height > 0, `${label}: the engine decoded the tab icon`);
  const missing = await rawRequest(origin, { method: 'GET', path: '/assets/no-such-icon.svg' });
  assert.equal(missing.status, 404, `${label}: a missing icon is a 404, not the application document`);
  assert.doesNotMatch(missing.headers['content-type'] ?? '', /html/, `${label}: a missing icon is not HTML`);
}

/** What the person sees and the browser keeps for the theme: the resolved appearance, the stored choice and the button's accessible name. */
export async function themeState(page) {
  return page.evaluate((key) => ({ resolved: document.documentElement.dataset.theme, stored: localStorage.getItem(key), button: document.querySelector('button[title^="Theme: "]')?.getAttribute('title') ?? null }), THEME_KEY);
}

/**
 * Finding 3, in a real browser: System -> Light -> Dark -> System; the choice survives sidebar navigation, a reload and a (simulated) browser
 * restart; System follows the operating system's preference changes and an explicit choice does not; the saved choice is applied before the
 * first paint (no frame ever shows the other theme). `navigate` moves to another page of the signed-in app through the sidebar.
 * `reopen` returns a page of a NEW browser context carrying only what the browser keeps across a restart (its storage), signed out.
 */
export async function themePersistenceFlow(page, { scheme, navigate, reopen, screenshot }) {
  const other = scheme === 'light' ? 'dark' : 'light';
  const names = { system: 'Theme: System. Select to switch to Light.', light: 'Theme: Light. Select to switch to Dark.', dark: 'Theme: Dark. Select to switch to System.' };
  const button = () => page.getByRole('button', { name: /^Theme: / });
  const expectState = async (resolved, stored, name, label) => {
    await page.waitForFunction((want) => document.documentElement.dataset.theme === want, resolved, { timeout: 5000 });
    // The saved theme is applied before the application mounts; wait for the button too (a slower engine mounts later than it paints).
    await button().waitFor({ timeout: 10000 });
    const state = await themeState(page);
    assert.deepEqual({ resolved: state.resolved, stored: state.stored, button: state.button }, { resolved, stored, button: name }, label);
    assert.equal(await button().getAttribute('title'), name, `${label}: tooltip`);
    assert.equal(await button().innerText().then((text) => text.split('\n')[0]), `Theme: ${name.slice(7, name.indexOf('.'))}`, `${label}: visible mode`);
  };

  // Default: no saved choice means System, which follows the browser's colour scheme.
  await expectState(scheme, null, names.system, 'default is System');
  // System -> Light -> Dark -> System, and the stored value is the CHOICE, not the resolved appearance.
  await button().click();
  await expectState('light', 'light', names.light, 'after the first click');
  await screenshot?.(page, 'theme-light');
  // Navigating through the sidebar must not reset it (the reported defect: system dark -> light -> Agent tokens -> back to dark).
  await navigate(page);
  await expectState('light', 'light', names.light, 'after sidebar navigation');
  // Reload keeps it, and the very first thing painted is the saved theme (a recorder started before any page script saw no other value).
  await page.context().addInitScript(() => {
    window.__themeSeen = [];
    const record = () => window.__themeSeen.push(document.documentElement.dataset.theme ?? '(none)');
    // Observed from the document itself: at this moment (before any page script) there is no <html> element yet.
    new MutationObserver(record).observe(document, { subtree: true, attributes: true, attributeFilter: ['data-theme'] });
  });
  await page.reload();
  await expectState('light', 'light', names.light, 'after reload');
  const seen = await page.evaluate(() => window.__themeSeen);
  assert.ok(seen.length > 0 && seen.every((value) => value === 'light'), `no frame showed another theme before or after the first paint; saw ${JSON.stringify(seen)}`);
  await button().click();
  await expectState('dark', 'dark', names.dark, 'after the second click');
  await navigate(page);
  await expectState('dark', 'dark', names.dark, 'dark after sidebar navigation');
  await screenshot?.(page, 'theme-dark');
  await button().click();
  await expectState(scheme, 'system', names.system, 'back to System');

  // System follows the operating system; an explicit choice does not.
  await page.emulateMedia({ colorScheme: other });
  await expectState(other, 'system', names.system, 'System follows an OS change');
  await page.emulateMedia({ colorScheme: scheme });
  await expectState(scheme, 'system', names.system, 'System follows the OS back');
  await button().click(); // Light
  await page.emulateMedia({ colorScheme: 'dark' });
  await expectState('light', 'light', names.light, 'explicit Light ignores the OS');
  await page.emulateMedia({ colorScheme: 'light' });
  await button().click(); // Dark
  await expectState('dark', 'dark', names.dark, 'explicit Dark ignores the OS');
  await page.emulateMedia({ colorScheme: scheme });

  // A browser restart (new context, same storage) keeps the explicit choice on the sign-in page too, before any script of the app runs.
  const fresh = await reopen();
  await fresh.goto(new URL('/login', page.url()).href);
  await fresh.waitForFunction(() => document.querySelector('button[title^="Theme: "]') !== null);
  const restarted = await themeState(fresh);
  assert.deepEqual({ resolved: restarted.resolved, stored: restarted.stored }, { resolved: 'dark', stored: 'dark' }, 'the choice survives a browser restart');
  await fresh.context().close();

  // Invalid or unreadable storage falls back to System without breaking the page.
  await page.evaluate((key) => localStorage.setItem(key, 'sepia'), THEME_KEY);
  await page.reload();
  await expectState(scheme, 'sepia', names.system, 'an unknown saved value is treated as System'); // the value is left alone until the person chooses
  await button().click();
  await expectState('light', 'light', names.light, 'a choice replaces an invalid value');
  await page.evaluate((key) => localStorage.removeItem(key), THEME_KEY);
  await page.reload();
  await expectState(scheme, null, names.system, 'a cleared choice is System again');
}

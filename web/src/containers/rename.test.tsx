import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { AccountApi } from '../api/account';
import { ThemeProvider, type Theme } from '../theme';
import { FakeServer, SESSION_CSRF, empty, json, requireCsrf, type Recorded } from './fakeServer';
import { SecurityContainer } from './SecurityContainer';

// Pre-Phase-2 correction, finding 2: naming and renaming registered authenticators (internal/auth/authenticator_label.go,
// security_http.go). The FakeServer reproduces the adapter's paths, statuses and JSON; the real service is exercised by the Go tests
// and the browser suite. A name is display text only, so these tests also pin that it is rendered as text and that nothing else is sent.

const themes: Theme[] = ['light', 'dark'];
const NEW_CSRF = 'synthetic-successor-csrf-0002';
const RENAME = '/api/v1/account/authenticators/rename';

beforeEach(() => {
  for (const level of ['log', 'info', 'warn', 'error', 'debug'] as const) vi.spyOn(console, level).mockImplementation(() => undefined);
});
afterEach(() => {
  cleanup();
  localStorage.clear();
});

function sessionJson(overrides: Record<string, unknown> = {}) {
  return {
    username: 'someone',
    administrator: true,
    assurance: 'aal2',
    methods: ['password', 'totp'],
    phishing_resistant: false,
    required_assurance: 2,
    usable_assurance: 2,
    authenticated_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    csrf_token: SESSION_CSRF,
    step_up_required: false,
    step_up_methods: ['totp'],
    totp_factors: [{ id: 'totp-1', added_at: 1_700_000_000, label: 'My phone' }],
    ...overrides,
  };
}

interface Row {
  id: string;
  added_at: number;
  label: string;
  status?: string;
}

function inventoryJson(totp: Row[], keys: Row[]) {
  return {
    totp: totp.map((row) => ({ status: 'active', ...row })),
    keys,
    max_keys: 16,
    webauthn_available: true,
    recovery_codes: { remaining: 3 },
    addresses: [{ id: 'addr-1', address: 'first@example.invalid', confirmed: true }],
    max_addresses: 10,
    notices: { pending: 0, failed: 0, bounced: 0, quarantined: 0, protective: 0, unknown: false },
  };
}

/** A fake of the account whose rename endpoint behaves like the real one: it stores a name and the inventory reads it back. */
function world(options: { csrf?: () => string; totp?: Row[]; keys?: Row[]; rename?: (request: Recorded, store: Map<string, string>) => ReturnType<typeof json> | null } = {}) {
  const store = new Map<string, string>();
  const totp = options.totp ?? [{ id: 'totp-1', added_at: 1_700_000_000, label: '' }];
  const keys = options.keys ?? [{ id: 'key-1', added_at: 1_700_000_100, label: '' }];
  const named = (rows: Row[]) => rows.map((row) => ({ ...row, label: store.get(row.id) ?? row.label }));
  const server = new FakeServer()
    .route('GET', '/api/v1/session', () => json(200, sessionJson()))
    .route('GET', '/api/v1/account/security', () => json(200, inventoryJson(named(totp), named(keys))))
    .route('POST', RENAME, (request) =>
      requireCsrf(request, options.csrf?.() ?? SESSION_CSRF, () => {
        const custom = options.rename?.(request, store);
        if (custom) return custom;
        const body = request.body as { authenticator_id: string; label: string };
        store.set(body.authenticator_id, body.label);
        return json(200, { label: body.label });
      }),
    );
  return { server, store, navigate: vi.fn<(path: string) => void>(), api: new AccountApi(server.fetcher) };
}

type World = ReturnType<typeof world>;
const mountSecurity = (w: World, theme: Theme = 'light') =>
  render(
    <ThemeProvider initial={theme}>
      <SecurityContainer api={w.api} navigate={w.navigate} />
    </ThemeProvider>,
  );

const row = (name: string | RegExp) => screen.getByText(name).closest('li') as HTMLElement;
const renameButton = (label: string) => screen.getByRole('button', { name: `Rename ${label}` });
const editor = () => screen.getByRole('form', { name: 'Rename' });
const nameField = () => within(editor()).getByLabelText('Name') as HTMLInputElement;
const typeName = (value: string) => fireEvent.change(nameField(), { target: { value } });
const save = () => fireEvent.submit(editor());

describe.each(themes)('renaming registered authenticators (%s theme)', (theme) => {
  test('an unnamed authenticator keeps its positional default; a saved name replaces it everywhere on the page', async () => {
    const w = world();
    mountSecurity(w, theme);
    expect(await screen.findByText('Authenticator app 1')).toBeTruthy();
    expect(screen.getByText('Security key 1')).toBeTruthy();

    fireEvent.click(renameButton('Authenticator app 1'));
    // The editor starts from the name shown, is focused, and says what a rename does and does not do.
    expect(nameField().value).toBe('Authenticator app 1');
    expect(document.activeElement).toBe(nameField());
    expect(screen.getByText(/doesn’t rename anything inside your authenticator app or on the key itself/)).toBeTruthy();
    typeName('  Work phone  ');
    save();
    expect(await screen.findByText('Work phone')).toBeTruthy();
    expect(screen.queryByText('Authenticator app 1')).toBeNull();
    expect(screen.queryByRole('form', { name: 'Rename' })).toBeNull();
    // Only the label travelled, trimmed, with the CSRF header; the credential id is a path-free body member.
    const call = w.server.calls('POST', RENAME)[0];
    expect(call?.body).toEqual({ authenticator_id: 'totp-1', label: 'Work phone' });
    expect(call?.headers['x-csrf-token']).toBe(SESSION_CSRF);
    // The action names the row it acts on, by its saved name.
    expect(screen.getByRole('button', { name: 'Rename Work phone' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Remove Work phone' })).toBeTruthy();

    // A security key is renamed the same way.
    fireEvent.click(renameButton('Security key 1'));
    typeName('Desk key');
    save();
    expect(await screen.findByText('Desk key')).toBeTruthy();
    expect(w.server.calls('POST', RENAME)[1]?.body).toEqual({ authenticator_id: 'key-1', label: 'Desk key' });
  });

  test('cancel and Escape leave the saved name exactly as it was and send nothing', async () => {
    const w = world({ totp: [{ id: 'totp-1', added_at: 1_700_000_000, label: 'My phone' }] });
    mountSecurity(w, theme);
    await screen.findByText('My phone');
    fireEvent.click(renameButton('My phone'));
    typeName('Something else');
    fireEvent.click(within(editor()).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('form', { name: 'Rename' })).toBeNull();
    expect(screen.getByText('My phone')).toBeTruthy();
    // Focus returns to the row's Rename button for keyboard users.
    expect(document.activeElement).toBe(renameButton('My phone'));
    fireEvent.click(renameButton('My phone'));
    expect(nameField().value).toBe('My phone'); // the discarded draft is gone
    typeName('Another');
    fireEvent.keyDown(nameField(), { key: 'Escape' });
    expect(screen.queryByRole('form', { name: 'Rename' })).toBeNull();
    expect(screen.getByText('My phone')).toBeTruthy();
    expect(w.server.calls('POST', RENAME)).toHaveLength(0);
  });

  test('a name that cannot be stored is refused inline, before and after the server; nothing changes', async () => {
    const w = world({ totp: [{ id: 'totp-1', added_at: 1_700_000_000, label: 'My phone' }], keys: [], rename: (request) => ((request.body as { label: string }).label === 'server says no' ? json(422, { error: 'invalid_label' }) : null) });
    mountSecurity(w, theme);
    await screen.findByText('My phone');
    fireEvent.click(renameButton('My phone'));
    for (const [bad, message] of [
      ['   ', 'Enter a name.'],
      ['x'.repeat(81), 'Use at most 80 characters.'],
      ['bell\u0007char', /Remove line breaks/],
      ['bidi\u202etrick', /Remove line breaks/],
    ] as const) {
      typeName(bad);
      save();
      expect(within(editor()).getByText(message)).toBeTruthy();
      expect(nameField().getAttribute('aria-invalid')).toBe('true');
    }
    expect(w.server.calls('POST', RENAME)).toHaveLength(0); // the page never sends what it can see is refused
    // The server's verdict wins when it disagrees: a fixed message, nothing echoed, the editor stays open with the draft.
    typeName('server says no');
    save();
    expect(await within(editor()).findByText(/That name can’t be used/)).toBeTruthy();
    expect(nameField().value).toBe('server says no');
    expect(document.body.textContent).not.toContain('invalid_label');
    // Editing clears the stale message; a good name then saves.
    typeName('Good name');
    save();
    expect(await screen.findByText('Good name')).toBeTruthy();
  });

  test('a name is only ever text: markup in it is shown literally and injects nothing', async () => {
    const hostile = '<img src=x onerror=alert(1)> & <b>bold</b>';
    const w = world({ totp: [{ id: 'totp-1', added_at: 1_700_000_000, label: hostile }], keys: [] });
    mountSecurity(w, theme);
    expect(await screen.findByText(hostile)).toBeTruthy();
    expect(document.querySelector('img[src="x"]')).toBeNull();
    expect(document.querySelector('b')).toBeNull();
    expect(screen.getByRole('button', { name: `Rename ${hostile}` })).toBeTruthy();
  });

  test('a rename that needs a recent verification opens the step-up panel and keeps the draft; the saved name is not changed meanwhile', async () => {
    let fresh = false;
    const w = world({ keys: [], csrf: () => (fresh ? NEW_CSRF : SESSION_CSRF), rename: () => (fresh ? null : json(403, { error: 'step_up_required' })) });
    w.server
      .route('POST', '/api/v1/stepup/totp', (request) =>
        requireCsrf(request, SESSION_CSRF, () => {
          fresh = true;
          return empty();
        }),
      )
      .route('GET', '/api/v1/session', () => json(200, sessionJson({ csrf_token: fresh ? NEW_CSRF : SESSION_CSRF })));
    mountSecurity(w, theme);
    await screen.findByText('Authenticator app 1');
    fireEvent.click(renameButton('Authenticator app 1'));
    typeName('Phone');
    save();
    await screen.findByText('Confirm it’s you to rename a sign-in method');
    expect(w.server.calls('POST', RENAME)).toHaveLength(1); // not replayed behind the person's back
    expect(w.store.size).toBe(0);
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'synthetic-security-password-canary' } });
    fireEvent.change(screen.getByLabelText('6-digit code'), { target: { value: '123456' } });
    fireEvent.submit(screen.getByLabelText('Password').closest('form') as HTMLFormElement);
    await screen.findByText('You’re verified');
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    // The editor and the draft survived the verification; one more Save finishes the rename with the successor session.
    expect(nameField().value).toBe('Phone');
    save();
    expect(await screen.findByText('Phone')).toBeTruthy();
    expect(w.server.calls('POST', RENAME)[1]?.headers['x-csrf-token']).toBe(NEW_CSRF);
  });

  test('a refusal (not yours, gone) says so without detail and keeps the old name; a lost session goes to sign-in', async () => {
    const w = world({ keys: [], rename: () => json(403, { error: 'denied' }) });
    mountSecurity(w, theme);
    await screen.findByText('Authenticator app 1');
    fireEvent.click(renameButton('Authenticator app 1'));
    typeName('Phone');
    save();
    expect(await within(editor()).findByText(/The name wasn’t saved/)).toBeTruthy();
    fireEvent.click(within(editor()).getByRole('button', { name: 'Cancel' }));
    expect(screen.getByText('Authenticator app 1')).toBeTruthy();

    const ended = world({ keys: [], rename: () => json(401, { error: 'unauthenticated' }) });
    cleanup();
    mountSecurity(ended, theme);
    await screen.findByText('Authenticator app 1');
    fireEvent.click(renameButton('Authenticator app 1'));
    typeName('Phone');
    save();
    await vi.waitFor(() => expect(ended.navigate).toHaveBeenCalledWith('/login'));
  });

  test('a name can be given when adding a security key or an authenticator app, and is refused inline when unusable', async () => {
    const w = world({ keys: [] });
    w.server.route('POST', '/api/v1/account/totp', (request) =>
      requireCsrf(request, SESSION_CSRF, () => json(201, { authenticator_id: 'totp-2', secret: 'SYNTHETICSEEDCANARYABCDEFGH', algorithm: 'SHA256', digits: 6, period: 30 })),
    );
    mountSecurity(w, theme);
    await screen.findByText('Authenticator app 1');
    const field = screen.getByLabelText('Name for the next authenticator app (optional)') as HTMLInputElement;
    fireEvent.change(field, { target: { value: 'a\u0000b' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add authenticator app' }));
    expect(screen.getByText(/Remove line breaks, special spaces and control characters/)).toBeTruthy();
    expect(w.server.calls('POST', '/api/v1/account/totp')).toHaveLength(0);
    fireEvent.change(field, { target: { value: ' Tablet ' } });
    expect(screen.queryByText(/Remove line breaks/)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Add authenticator app' }));
    await screen.findByText('Your authenticator key');
    expect(w.server.calls('POST', '/api/v1/account/totp')[0]?.body).toEqual({ label: 'Tablet' });
    expect((screen.getByLabelText('Name for the next authenticator app (optional)') as HTMLInputElement).value).toBe(''); // consumed
  });

  test('adding without a name sends the exact request it always did', async () => {
    const w = world({ keys: [] });
    w.server.route('POST', '/api/v1/account/totp', (request) =>
      requireCsrf(request, SESSION_CSRF, () => json(201, { authenticator_id: 'totp-2', secret: 'SYNTHETICSEEDCANARYABCDEFGH', algorithm: 'SHA256', digits: 6, period: 30 })),
    );
    mountSecurity(w, theme);
    await screen.findByText('Authenticator app 1');
    fireEvent.click(screen.getByRole('button', { name: 'Add authenticator app' }));
    await screen.findByText('Your authenticator key');
    expect(w.server.calls('POST', '/api/v1/account/totp')[0]?.body).toEqual({});
  });

  test('the sign-in method list stays readable with an 80-character name and offers rename and remove as separate controls', async () => {
    const long = 'W'.repeat(80);
    const w = world({ totp: [{ id: 'totp-1', added_at: 1_700_000_000, label: long }], keys: [] });
    mountSecurity(w, theme);
    await screen.findByText(long);
    const item = row(long);
    expect(within(item).getByRole('button', { name: `Rename ${long}` })).toBeTruthy();
    expect(within(item).getByRole('button', { name: `Remove ${long}` })).toBeTruthy();
    expect(item.querySelector('p')?.className).toContain('break-words');
  });
});

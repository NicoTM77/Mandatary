import { useEffect, useId, useRef, useState } from 'react';
import { Alert, Badge, Button, CodeField, Icon, Panel, PasswordField, SecretReveal, TextField, useAutoFocus } from '../ui';
import type { RecoveryCodesProps, RenameState, RestrictedRecoveryProps, SignInMethodsProps, WebAuthnRegisterProps } from './contract';
import { Command, RejectionAlert, commonRejection, useRequiredForm, type Rejection } from './shared';
import { TotpEnrollment } from './setup';
import { removalConsequence, removalWarning } from './removal';

/**
 * Shown when a recovery session that existed has ended. Fixed and neutral: the ten minutes passed or the server discarded it, a saved code that
 * was already accepted can't be used again, and the next step is another saved code or the host recovery. It never says whether any particular
 * code was valid or spent (P1.18.4 P116-L2).
 */
const RECOVERY_SESSION_ENDED: Rejection = {
  title: 'Your recovery session ended',
  body: 'The ten-minute recovery session is over, so nothing was changed by it. A saved code that was already accepted can’t be used again. Start again with another saved code, or ask whoever runs this server to use the host recovery.',
};

// ───────────────────────── sign-in methods list ─────────────────────────

function RemoveConfirm({ label, busy, warning, check, onCancel, onConfirm }: { label: string; busy: boolean; warning: { title: string; body: string } | null; check: 'checking' | 'fresh' | 'failed'; onCancel: () => void; onConfirm: () => void }) {
  return (
    <div role="group" aria-label={`Confirm removing ${label}`} aria-busy={check === 'checking'} className="mt-3 rounded-control border border-danger bg-danger-soft p-3.5">
      <p className="font-medium text-danger">Remove {label}?</p>
      {check === 'checking' ? (
        <p role="status" className="mt-1 text-sm">
          Checking which other sign-in methods you have…
        </p>
      ) : (
        <>
          <p className="mt-1 text-sm">You won’t be able to use it to sign in. We’ll email your other notification addresses.</p>
          {check === 'failed' ? (
            <p className="mt-2 text-sm font-medium text-danger">
              Mandatary couldn’t re-check your other sign-in methods just now. Treat this as your last working second factor: without it you can get back in only with a saved recovery code, and everyone signed in as you is signed out.
            </p>
          ) : null}
          {warning ? (
            <div className="mt-2 flex items-start gap-2 text-sm text-danger">
              <Icon name="alert" className="mt-0.5 size-4 shrink-0" />
              <p>
                <span className="font-semibold">{warning.title}.</span> {warning.body}
              </p>
            </div>
          ) : null}
        </>
      )}
      <div className="mt-3 flex flex-wrap gap-2">
        <Button variant="danger" busy={busy} busyLabel="Removing…" disabled={check === 'checking'} onClick={onConfirm}>
          Remove {label}
        </Button>
        <Button variant="secondary" onClick={onCancel} disabled={busy}>
          Keep it
        </Button>
      </div>
    </div>
  );
}

/** The longest saved name (characters); the server enforces the same bound and every other rule. */
export const MAX_NAME = 80;

/** Inline hints only: the server validates again and its verdict wins. Returns a message, or undefined when the text looks storable. */
export function nameProblem(text: string): string | undefined {
  const trimmed = text.trim();
  if (trimmed === '') return 'Enter a name.';
  if ([...trimmed].length > MAX_NAME) return `Use at most ${MAX_NAME} characters.`;
  // Same families the server refuses: control, separator, format (zero-width, direction) and private-use characters.
  // eslint-disable-next-line no-control-regex -- the point of the check
  if (/[\u0000-\u001f\u007f-\u009f\u00a0\u1680\u180e\u2000-\u200f\u2028-\u202f\u205f-\u2064\u2066-\u206f\u3000\ue000-\uf8ff\ufeff\ufff9-\ufffb]/u.test(trimmed)) return 'Remove line breaks, special spaces and control characters.';
  return undefined;
}

function renameRejection(state: Extract<RenameState, { kind: 'rejected' }>): string {
  switch (state.reason) {
    case 'invalid_label':
      return 'That name can’t be used. Use 1 to 80 letters, numbers, spaces or punctuation, without line breaks or control characters.';
    case 'denied':
      return 'The name wasn’t saved. Verify again and save once more, or reload the page: this method may have been removed.';
    case 'rate_limited':
      return 'Too many attempts. Wait a moment and try again.';
    case 'unavailable':
      return 'Mandatary couldn’t save the name just now. Nothing was changed. Try again in a moment.';
    default:
      return 'The name wasn’t saved. Nothing was changed.';
  }
}

/**
 * Inline rename of one registration: a text field, Save and Cancel. Cancel (or Escape) leaves the saved name exactly as it was; Save sends the
 * trimmed text once. It renames the label shown in Mandatary only: the key or app itself, and what your authenticator app calls it, are not touched.
 * The draft is local to this editor, so a step-up in between (the page asks you to verify again) does not lose it.
 */
function RenameEditor({ current, state, onSave, onCancel }: { current: string; state?: RenameState; onSave: (label: string) => void; onCancel: () => void }) {
  const [draft, setDraft] = useState(current);
  const [problem, setProblem] = useState<string | undefined>(undefined);
  const input = useRef<HTMLInputElement>(null);
  const autoFocus = useAutoFocus();
  const saving = state?.kind === 'saving';
  useEffect(() => {
    if (autoFocus) {
      input.current?.focus();
      input.current?.select();
    }
  }, [autoFocus]);
  const serverProblem = state?.kind === 'rejected' ? renameRejection(state) : undefined;
  return (
    <form
      aria-label="Rename"
      noValidate
      className="mt-3 rounded-control border border-line-strong bg-sunken p-3.5"
      onSubmit={(event) => {
        event.preventDefault();
        if (saving) return;
        const found = nameProblem(draft);
        setProblem(found);
        if (!found) onSave(draft.trim());
        else input.current?.focus();
      }}
      onKeyDown={(event) => {
        if (event.key === 'Escape' && !saving) {
          event.stopPropagation();
          onCancel();
        }
      }}
    >
      <TextField
        ref={input}
        name="name"
        label="Name"
        value={draft}
        onChange={(event) => {
          setDraft(event.target.value);
          setProblem(undefined);
        }}
        error={problem ?? serverProblem}
        hint="Shown only in Mandatary: on this page and when you choose which app to sign in with. It doesn’t rename anything inside your authenticator app or on the key itself."
        autoComplete="off"
        spellCheck={false}
        readOnly={saving}
        className="max-w-md"
      />
      <div className="mt-3 flex flex-wrap gap-2">
        <Button type="submit" busy={saving} busyLabel="Saving…">
          Save name
        </Button>
        <Button variant="secondary" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

/** Keeps focus where a keyboard user left it: back on the row's Rename button once its editor closes. */
function RenameButton({ label, editing, onClick }: { label: string; editing: boolean; onClick: () => void }) {
  const ref = useRef<HTMLButtonElement>(null);
  const was = useRef(editing);
  const autoFocus = useAutoFocus();
  useEffect(() => {
    if (was.current && !editing && autoFocus) ref.current?.focus();
    was.current = editing;
  }, [editing, autoFocus]);
  return (
    <Button ref={ref} variant="secondary" icon="edit" onClick={onClick} aria-label={`Rename ${label}`} aria-expanded={editing}>
      Rename
    </Button>
  );
}

export function SignInMethods({ totp, keys, maxKeys, keysSupported = true, confirmingRemoval, removing = false, recoveryRemaining = 0, removalCheck = 'fresh', renaming, naming, onStartRename, onCancelRename, onSaveRename, onAddTotp, onAddKey, onAskRemove, onCancelRemove, onConfirmRemove }: SignInMethodsProps) {
  const prefix = useId();
  const totpHeading = `${prefix}-totp`;
  const keysHeading = `${prefix}-keys`;
  // The consequence is computed from the inventory this page shows, which the container re-reads when a removal is asked for. Only this account's rows.
  const warningFor = (kind: 'totp' | 'webauthn', id: string) => (removalCheck === 'fresh' ? removalWarning(removalConsequence(totp, keys, { kind, id }), recoveryRemaining) : null);
  return (
    <Panel title="Sign-in methods" description="Your password plus one of these proves it’s you. Adding or removing a method needs a recent verification.">
      <section aria-labelledby={totpHeading}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id={totpHeading} className="font-semibold">
            Authenticator apps
          </h3>
          <Button variant="secondary" icon="plus" onClick={onAddTotp}>
            Add authenticator app
          </Button>
        </div>
        {naming ? (
          <TextField
            name="new-authenticator-name"
            label="Name for the next authenticator app (optional)"
            value={naming.totp}
            onChange={(event) => naming.onTotp(event.target.value)}
            error={naming.totpError}
            hint="For example “Phone”. You can rename it later."
            autoComplete="off"
            spellCheck={false}
            className="mt-3 max-w-md"
          />
        ) : null}
        {totp.length === 0 ? (
          <p className="mt-2 text-sm text-muted">No authenticator app yet.</p>
        ) : (
          <ul className="mt-2 divide-y divide-line">
            {totp.map((row) => (
              <li key={row.id} className="py-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="break-words font-medium">{row.label}</p>
                    <p className="text-sm text-muted">Added {row.addedOn}</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {row.status === 'disabled' ? <Badge tone="danger" icon="alert">Disabled after too many failed codes</Badge> : <Badge tone="success" icon="check">Active</Badge>}
                    {onStartRename ? <RenameButton label={row.label} editing={renaming?.kind === 'totp' && renaming.id === row.id} onClick={() => onStartRename('totp', row.id)} /> : null}
                    <Button variant="danger" onClick={() => onAskRemove('totp', row.id)} aria-label={`Remove ${row.label}`}>
                      Remove
                    </Button>
                  </div>
                </div>
                {renaming?.kind === 'totp' && renaming.id === row.id && onSaveRename && onCancelRename ? (
                  <RenameEditor current={row.label} state={renaming.state} onSave={(label) => onSaveRename('totp', row.id, label)} onCancel={onCancelRename} />
                ) : null}
                {confirmingRemoval?.kind === 'totp' && confirmingRemoval.id === row.id ? <RemoveConfirm label={row.label} busy={removing} warning={warningFor('totp', row.id)} check={removalCheck} onCancel={onCancelRemove} onConfirm={onConfirmRemove} /> : null}
              </li>
            ))}
          </ul>
        )}
      </section>
      <section aria-labelledby={keysHeading} className="border-t border-line pt-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id={keysHeading} className="font-semibold">
            Security keys and passkeys
          </h3>
          <Button variant="secondary" icon="plus" onClick={onAddKey} disabled={!keysSupported || keys.length >= maxKeys}>
            Add security key
          </Button>
        </div>
        {!keysSupported ? <p className="mt-2 text-sm text-muted">Security keys aren’t available on this installation: its public address can’t be used as a security-key identity.</p> : null}
        {keysSupported && keys.length >= maxKeys ? <p className="mt-2 text-sm text-muted">You’ve reached the limit of {maxKeys} keys. Remove one to add another.</p> : null}
        {naming && keysSupported ? (
          <TextField
            name="new-key-name"
            label="Name for the next security key (optional)"
            value={naming.key}
            onChange={(event) => naming.onKey(event.target.value)}
            error={naming.keyError}
            hint="For example “Desk key”. You can rename it later."
            autoComplete="off"
            spellCheck={false}
            className="mt-3 max-w-md"
          />
        ) : null}
        {keys.length === 0 ? (
          <p className="mt-2 text-sm text-muted">No security keys yet. Keys resist phishing and are the strongest option.</p>
        ) : (
          <ul className="mt-2 divide-y divide-line">
            {keys.map((row) => (
              <li key={row.id} className="py-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="break-words font-medium">{row.name}</p>
                    <p className="text-sm text-muted">Added {row.addedOn}</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {onStartRename ? <RenameButton label={row.name} editing={renaming?.kind === 'webauthn' && renaming.id === row.id} onClick={() => onStartRename('webauthn', row.id)} /> : null}
                    <Button variant="danger" onClick={() => onAskRemove('webauthn', row.id)} aria-label={`Remove ${row.name}`}>
                      Remove
                    </Button>
                  </div>
                </div>
                {renaming?.kind === 'webauthn' && renaming.id === row.id && onSaveRename && onCancelRename ? (
                  <RenameEditor current={row.name} state={renaming.state} onSave={(label) => onSaveRename('webauthn', row.id, label)} onCancel={onCancelRename} />
                ) : null}
                {confirmingRemoval?.kind === 'webauthn' && confirmingRemoval.id === row.id ? <RemoveConfirm label={row.name} busy={removing} warning={warningFor('webauthn', row.id)} check={removalCheck} onCancel={onCancelRemove} onConfirm={onConfirmRemove} /> : null}
              </li>
            ))}
          </ul>
        )}
      </section>
    </Panel>
  );
}

// ───────────────────────── WebAuthn registration ─────────────────────────

function registerRejection(reason: 'webauthn_cancelled' | 'webauthn_unsupported' | 'insecure_context' | 'limit_reached' | 'denied' | 'rate_limited' | 'unavailable' | 'invalid_request'): Rejection {
  switch (reason) {
    case 'webauthn_cancelled':
      return { title: 'The security key request ended', body: 'It was cancelled or timed out. Nothing was added. Try again and follow your browser’s prompt.' };
    case 'webauthn_unsupported':
      return { title: 'This browser can’t register security keys', body: 'Try a current version of Chrome, Edge, Firefox or Safari.' };
    case 'insecure_context':
      return { title: 'Security keys need a secure connection', body: 'Open Mandatary over HTTPS at its configured address, then try again.' };
    case 'limit_reached':
      return { title: 'You’ve reached the key limit', body: 'Remove a key you no longer use, then add this one.' };
    case 'denied':
      return { title: 'The key wasn’t added', body: 'The registration could not be verified, or you need to verify again first. Try again.' };
    default:
      return commonRejection(reason);
  }
}

export function WebAuthnRegister({ state, onSubmit }: WebAuthnRegisterProps) {
  const waiting = state.kind === 'waiting';
  if (state.kind === 'registered') {
    return (
      <Panel title="Security key added">
        <Alert tone="success" role="status" title="Your security key is ready to use">
          We emailed your notification addresses to say a sign-in method was added. For your security, signing in with it needs your PIN, fingerprint or face.
        </Alert>
      </Panel>
    );
  }
  return (
    <Panel title="Add a security key" description="A hardware key or a passkey that asks for your PIN, fingerprint or face.">
      <div className="space-y-4">
        {state.kind === 'rejected' ? <RejectionAlert rejection={registerRejection(state.reason)} active /> : null}
        {waiting ? (
          <Alert tone="info" role="status" title="Waiting for your security key…">
            Follow your browser’s prompt. You have 5 minutes.
          </Alert>
        ) : null}
        <Button icon="usb" busy={waiting} busyLabel="Waiting for key…" onClick={onSubmit}>
          Register security key
        </Button>
      </div>
    </Panel>
  );
}

// ───────────────────────── saved recovery codes ─────────────────────────

export function RecoveryCodes({ state, onIssue, onAskRegenerate, onCancelRegenerate, onConfirmRegenerate, onHidden, synthetic }: RecoveryCodesProps) {
  if (state.kind === 'reveal') {
    return (
      <SecretReveal
        heading="Your recovery codes"
        synthetic={synthetic}
        items={state.codes}
        intro="Each code works once and can restore access if you lose your authenticator or key. Keep them offline, apart from your devices — a password manager vault is fine; a screenshot is not."
        acknowledge={{ confirmLabel: 'I have stored these codes somewhere safe.', doneLabel: 'Hide the codes', onDone: onHidden }}
      />
    );
  }
  return (
    <Panel title="Recovery codes" description="Ten single-use codes for the day you lose your authenticator or security key.">
      {state.kind === 'rejected' ? <RejectionAlert rejection={state.reason === 'denied' ? { title: 'Codes weren’t created', body: 'You need to verify again first, or the session ended. Verify and try again.' } : commonRejection(state.reason)} active /> : null}
      {state.kind === 'none' || state.kind === 'working' ? (
        <>
          <Alert tone="warning" role="none" title="No recovery codes yet">
            Without them, losing your only second factor means the host operator has to reset your account.
          </Alert>
          <Button icon="list" busy={state.kind === 'working'} busyLabel="Creating codes…" onClick={onIssue}>
            Create recovery codes
          </Button>
        </>
      ) : null}
      {state.kind === 'issued' || state.kind === 'rejected' ? (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p>
            <span className="font-semibold tabular-nums">{state.kind === 'issued' ? state.remaining : '—'}</span> of 10 codes unused.
          </p>
          <Button variant="secondary" onClick={onAskRegenerate}>
            Replace all codes
          </Button>
        </div>
      ) : null}
      {state.kind === 'confirming_regenerate' ? (
        <div role="group" aria-label="Confirm replacing recovery codes" className="rounded-control border border-danger bg-danger-soft p-3.5">
          <p className="font-medium text-danger">Replace all recovery codes?</p>
          <p className="mt-1 text-sm">The {state.remaining} unused codes stop working immediately. You’ll get ten new ones, shown once.</p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button variant="danger" onClick={onConfirmRegenerate}>
              Replace codes
            </Button>
            <Button variant="secondary" onClick={onCancelRegenerate}>
              Keep current codes
            </Button>
          </div>
        </div>
      ) : null}
    </Panel>
  );
}

// ───────────────────────── restricted recovery (saved code) ─────────────────────────

export function RestrictedRecovery({ state, onSubmit, onBeginTotp, onConfirmTotp, onRegisterKey, onReplacementHidden, signInHref }: RestrictedRecoveryProps) {
  const busy = state.kind === 'submitting';
  const form = useRequiredForm(
    [
      ['username', 'your username'],
      ['password', 'your password'],
      ['code', 'one of your recovery codes'],
    ],
    (data) => onSubmit({ username: String(data.get('username')).trim(), password: String(data.get('password')), code: String(data.get('code')).trim() }),
    { rejected: state.kind === 'rejected', clearOnReject: ['password', 'code'], untrimmed: ['password'] },
  );

  if (state.kind === 'completed') {
    return (
      <Panel title="Recovery complete">
        <Alert tone="success" role="status" title="Your new authenticator is active">
          The old second factors were removed and your other notification addresses were told. Sign in with your password and the new authenticator.
        </Alert>
        <a href={signInHref} className="inline-flex min-h-11 w-full items-center justify-center rounded-control bg-accent px-4 font-medium text-accent-fg hover:bg-accent-hover">
          Go to sign in
        </a>
      </Panel>
    );
  }
  if (state.kind === 'capability') {
    const methods = state.methods ?? ['totp'];
    return (
      <div className="space-y-5">
        <Alert tone="info" role="status" title={`Recovery code accepted · ${state.minutesLeft} ${state.minutesLeft === 1 ? 'minute' : 'minutes'} left`}>
          Add a new {methods.includes('totp') ? 'authenticator app' : 'security key'} to finish. This does not sign you in; you’ll sign in normally afterwards.
        </Alert>
        {state.replacementCode !== undefined ? (
          <SecretReveal
            heading="Your replacement recovery code"
            items={[state.replacementCode]}
            intro="The code you just used is gone. This one replaces it. Keep it offline, apart from your devices. It works once and is shown only now."
            acknowledge={{ confirmLabel: 'I have stored this code somewhere safe.', doneLabel: 'Hide the code', onDone: onReplacementHidden ?? (() => undefined) }}
          />
        ) : null}
        {methods.includes('totp') ? <TotpEnrollment state={state.totp} algorithmLabel="SHA-256" digits={6} periodSeconds={30} onBegin={onBeginTotp} onConfirm={onConfirmTotp} /> : null}
        {methods.includes('webauthn') && onRegisterKey ? <WebAuthnRegister state={state.key ?? { kind: 'idle' }} onSubmit={onRegisterKey} /> : null}
      </div>
    );
  }
  return (
    <Panel title="Recover with a saved code" description="For when you can’t use your authenticator app or security key. You need your password and one unused recovery code.">
      <form {...form.formProps} aria-label="Recover access" className="space-y-4">
        {state.kind === 'rejected' ? <RejectionAlert rejection={state.reason === 'denied' ? { title: 'Recovery failed', body: 'The username, password or code is incorrect, or the code was already used. Check them and try again.' } : commonRejection(state.reason)} active /> : null}
        {state.kind === 'expired' ? <RejectionAlert rejection={RECOVERY_SESSION_ENDED} active /> : null}
        <TextField name="username" label="Username" autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} required error={form.errorFor('username')} readOnly={busy} />
        <PasswordField name="password" label="Password" autoComplete="current-password" required error={form.errorFor('password')} readOnly={busy} />
        <CodeField kind="saved-code" name="code" label="Recovery code" required error={form.errorFor('code')} readOnly={busy} />
        <Button type="submit" busy={busy} busyLabel="Checking…" className="w-full">
          Continue
        </Button>
      </form>
    </Panel>
  );
}

/** Static instructions when every factor and every code is gone. No form: this path is host-local by design. */
export function HostRecoveryHelp() {
  return (
    <Panel title="Lost every second factor and every code?" description="No email or web link can restore access. That is deliberate.">
      <p className="flex gap-2.5 text-sm">
        <Icon name="lock" className="mt-0.5 size-5 text-muted" />
        <span>
          Someone with access to the Mandatary host can start an emergency reset. It ends this account’s sessions, retires its old second factors and issues a 30-minute setup token. On the host run{' '}
          <Command>mandatary recovery reset-mfa --user NAME --acknowledge-all-factors-lost-risk</Command>, then <Command>mandatary recovery reveal --user NAME</Command>.
        </span>
      </p>
    </Panel>
  );
}

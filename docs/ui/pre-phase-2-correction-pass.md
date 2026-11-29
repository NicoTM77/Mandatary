# Pre–Phase 2 correction pass

Five findings reported by the owner after testing Mandatary, fixed before Phase 2 starts. The findings are reported behaviour,
not independent defects: each section says what was **observed** (the report), what was **confirmed** in the merged source before
changing it, what changed, and which test proves it. Nothing here changes a roadmap phase boundary, the agent API, MCP discovery,
container visibility or operation privileges.

| # | Finding | Confirmed cause (merged source `c05a6b4`) | Main code | Real-browser evidence |
| --- | --- | --- | --- | --- |
| 1 | No QR beside the setup key | `begin` answered `{authenticator_id, secret, algorithm, digits, period}`; no provisioning URI existed anywhere and no renderer was bundled (decision D-QR-1) | `internal/auth/totp_uri.go`, `web/src/ui/QrCode.tsx`, `screens/setup.tsx` | `admin-ui-browser.mjs` `setup-login`, `security-ui-browser.mjs` `security-flows` |
| 2 | Authenticators cannot be renamed | no rename route; TOTP had no label column; every key was stored under the constant `Security key` | `internal/auth/authenticator_label.go`, `migrations/00015_totp_labels.sql`, `screens/factors.tsx` | `security-flows`, `key-flows`, `denial-matrix` |
| 3 | Theme resets on navigation | the choice lived only in `ThemeProvider` state, rebuilt on every full page load, and was applied after first paint | `web/src/theme.tsx`, `ui/ThemeToggle.tsx`, `public/assets/theme-init.js` | `themePersistenceFlow` in `security-flows` and `setup-login` |
| 4 | Non-Compose container leaves guardrails empty | the picker copied only `composeProject`/`composeService`, and reset nothing else it had set | `web/src/screens/policy/ruleEditor.tsx` | `rules.test.tsx`, `TestSelectorExactImageReferenceFromPickerMatchesOnlyThatReference` |
| 5 | No tab icon | `index.html` declared no icon; nothing bundled | `web/public/assets/favicon*.{svg,png}`, `web/index.html` | `assertTabIcon` on setup, login and signed-in pages |

## 1. Enrollment QR code beside the manual key (D-QR-2)

* The server builds the **key URI** of the pending enrollment in `totp_uri.go` and returns it as `uri` next to `secret` in the same reveal-once
  response of the three begin paths (first-admin setup, account security, restricted recovery). It is
  `otpauth://totp/Mandatary:<username>?algorithm=…&digits=…&issuer=Mandatary&period=…&secret=…`: the issuer, the account being enrolled and the
  algorithm, digits and period of the existing verifier. The secret is the same base32 text as `secret`; there is no second secret.
* The browser draws it locally with the bundled `uqr` 0.1.3 renderer (MIT, no dependencies, no network, no DOM access; encode only). The
  URI never leaves the page: no external QR service, no image request, no `data:` URL (the CSP is unchanged), the encoded text is never placed
  in an attribute, label or text node (the figure's accessible name says what the code is for). It is black on a white tile with the standard
  four-module quiet zone in **both** themes, because scanners expect dark-on-light.
* Manual entry stays: the same panel still shows the written-out key, its copy button and "Can’t scan? Enter this key instead". When the
  server sends no URI (an older server) or the client refuses it (`isKeyUri`: `otpauth://totp/…`, printable ASCII, ≤ 512 characters), the
  panel is exactly the previous manual-key panel.
* One shared component (`TotpEnrollment`) serves setup, account security and recovery, so the three paths cannot drift. The seed and URI
  live only in the state that shows them and leave the page when it is left (`seed_shown`/`confirming`/`rejected` carry them; `proven` does not).
  Activation still needs a correct code: a wrong code leaves the same QR for a retry and cannot finish the step.
* Dependency review: `uqr` is MIT, 0.1.3, zero dependencies, pinned in `package.json`/`package-lock.json`; it only runs `encode()` on a string we pass.
  `jsqr` 1.4.0 (Apache-2.0, zero dependencies) is a **dev-only** dependency: it decodes the rendered symbol in the unit and browser tests. It is not in the bundle.
* Evidence: `QrCode.test.tsx` and the container tests decode the rendered symbol and compare it with the exact URI. The browser tests decode the
  symbol the engine **draws** in light and dark, on Chromium, Firefox and WebKit, desktop and 390×844: the live element's geometry is rasterised and decoded after checking that it is visible, uncovered, at a scannable size
  and black on white by computed style; on Chromium and Firefox an element screenshot of the painted pixels is decoded too and must give the same text (WebKit's screenshot injects a stylesheet that the product CSP refuses and logs, and the CSP is not relaxed for a test). They then require
  secret = the written key, issuer `Mandatary`, the enrolled account and `algorithm,digits,issuer,period,secret` as the only parameters; a wrong code
  leaves the same code and cannot finish setup; after the right code the QR is gone from the DOM, storage, console and server log.
  Go: `TestProvisioningURIIsTheKeyURIOfTheSameEnrollment` and `TestProvisioningURIHonoursTheAlgorithmAndCannotBeInjected` (`totp_uri_test.go`: shape, escaping, injection, same secret in `secret` and `uri`), and
  `assertEnrollmentQR` in the setup, account-security and recovery HTTP tests (all three begin paths).

## 2. Naming and renaming authenticators

See [authenticator-lifecycle.md](../authenticator-lifecycle.md#display-labels-pre-phase-2-correction-pass-finding-2) for the service contract. Summary:

* `POST /api/v1/account/authenticators/rename {authenticator_id, label}` → `{label}`; naming at enrolment is an optional `label` on TOTP `begin` and
  WebAuthn `register/finish`. Labels are 1-80 characters of letters, marks, numbers, punctuation, symbols and spaces; control, separator,
  zero-width/bidirectional-format, private-use and unassigned code points are refused (422 `invalid_label`), not stripped.
* Only a display label is written (`totp_labels` for TOTP; `webauthn_credentials.label` for keys). The tests compare the whole `authenticators` row and
  the sealed key record byte for byte before and after a rename, across a repository restart, and the renamed TOTP app still verifies once (and
  refuses the replay); the renamed key still signs in (Chromium virtual authenticator). A rename does not touch what the third-party app or the key calls itself.
* Authorization: same class as every factor change (`OpAuthenticatorChange`): signed-in session with fresh maximum-assurance evidence, CSRF, origin; a
  password-only or stale session gets `step_up_required`; a foreign, unknown, pending, revoked or password authenticator is the one public denial and writes nothing.
  The denial matrix runs the route through the same 13 forged-request cases as every other mutation.
* UI: inline Rename → text field → Save name / Cancel (Escape cancels, focus returns to the Rename button), draft kept across a step-up, the saved name
  is shown on the account page, in the sign-in app chooser, the step-up chooser and every Rename/Remove button name, and is rendered as text
  (tests use `<img onerror>`/`<phone>` names). Unnamed registrations keep their positional default. Cancel and a refused name change nothing.

## 3. Three-state browser-persisted theme (D-THEME-2)

* Button cycle System → Light → Dark → System; visible text "Theme: System", accessible name/tooltip "Theme: System. Select to switch to Light."
* The CHOICE is stored (`mandatary-theme` = `system`/`light`/`dark`) in `localStorage` only. Missing, invalid or unreadable (`QuotaExceededError`/`SecurityError`
  on read or write) means System and never breaks rendering or the current-page switch. System follows `prefers-color-scheme` changes live; Light/Dark ignore them; a change in another tab arrives through the `storage` event.
* `public/assets/theme-init.js` is a same-origin script (`script-src 'self'` unchanged, no inline script or style) that sets `data-theme` before first
  paint, using the same rule as `theme.tsx`. The browser tests install a document-level observer before any page script on a reload and require that no frame ever showed the other theme.
* Root cause of the report: the provider kept the override in React state and nothing outlived a full page load, so every navigation that reloads the document (the sidebar links are real links) fell back to System.
* Evidence: unit tests (cycle, OS-follow, cross-tab, invalid/unavailable storage, keyboard) and `themePersistenceFlow` in real browsers: default System, the reported path
  (system dark → Light → sidebar to Agent tokens and back → still Light), reload, Dark, System, OS change in each mode, a new context carrying only storage (browser restart),
  an invalid stored value and a cleared one. The storage-leak scan now allows exactly the one theme key and word set and nothing else.

## 4. Non-Compose container image default in the rule editor

* "Start from a running container" fills the name and the identity checks from the **existing administrative inventory** the editor already loads
  (no new endpoint and no change to agent API/MCP discovery). A Compose container fills Compose project and service exactly as before; any other
  container fills **Image pattern** with its current image reference as Docker reports it (`registry.example.invalid/sample/db:16`).
* Choosing another container **replaces** the name and every identity field (Compose project/service, image pattern, container and digest pins), so a Compose label or earlier image cannot carry over
  (Compose → non-Compose → Compose is a unit test). A `role="status"` line under the picker says what was filled and whether it replaced earlier values; a hand edit of those fields ends that description.
  Everything stays visible and editable before save.
* Exact-reference semantics (also stated in the editor): the pattern is that exact reference, **no wildcard** and **no digest**. A container started from a different image or a different tag of the same
  repository will not match until the rule is updated, and a mutable tag such as `:latest` can be re-pointed to another image, so it is **not** a digest pin (the digest guardrail is separate and not added by the picker).
* Server-side validation and matching are unchanged. `TestSelectorExactImageReferenceFromPickerMatchesOnlyThatReference` runs the unchanged matcher: the same reference matches; another tag, a longer tag, the untagged
  repository, another registry or repository and a digest form fail closed; a re-pointed tag still matches the tag pattern while a digest pin refuses it.

## 5. Browser-tab icon

* The approved Mandatary mark (`brand/mandatary-icon.svg`, the same `BrandMark` path data and colours) is bundled as `/assets/favicon.svg`, `/assets/favicon-32.png`
  and `/assets/apple-touch-icon.png`, centred at 72% on a Midnight rounded square (the one small-size adaptation) so the white M reads on light and dark tab strips alike. The SVG carries no stylesheet: an inline `<style>` in an SVG image is refused
  by the product CSP (`style-src 'self'`) in WebKit, which logs a console error. `index.html` links them with relative same-origin paths, so setup, login, recovery, admin and every reload carry them; nothing is fetched from another origin.
* Served by the existing embedded static handler with `image/svg+xml`/`image/png`, `nosniff`, `no-store`. A missing icon (`/favicon.ico`, `/assets/favicon-16.png`, traversal forms) is a plain 404 and never the application document (`TestMissingIconsAreNotFoundAndNeverApplicationHTML`).
  `TestEveryDocumentRouteLinksPackagedIconsAndThemeScript` checks every document route.
* Evidence: `assertTabIcon` loads each declared icon over the product TLS fixture, asserts type and non-HTML, decodes the vector icon in the engine, and checks a missing icon is a 404, on the setup, login and signed-in pages in both colour schemes.
  What a person sees in a real tab strip (Chrome, Firefox, Safari) cannot be asserted from Playwright's headless engines; that visual check remains for the owner's own browsers (see limitations).

## Evidence summary (real runs at the PR head)

| Check | Result |
| --- | --- |
| `go test ./...` (full) | pass (`internal/auth` 221 s) |
| `go test -race` of `internal/auth`, `store`, `authz`, `backup`, `web` | pass (`internal/auth` 856 s) |
| `golangci-lint run ./...`, `gosec ./...`, `govulncheck ./...`, `make generate-check`, `node --test scripts/*.test.mjs` (67) | 0 issues / clean / no vulnerabilities / no diff / 67 pass |
| `tsc --noEmit`, `eslint . --max-warnings 0`, `vitest run` (39 files) | clean / clean / 834 pass |
| `npm audit`, production build (`web/dist` carries the icons and theme script) | 0 vulnerabilities / builds |
| `TestAdminUIBrowser`, `TestSecurityUIBrowser`, `TestRecoveryUIBrowser` on real services, light and dark | pass on Chromium 156, Firefox 157 and WebKit 27.2 (Playwright-managed builds), each at the desktop viewport and at 390×844 |
| `TestWebAuthnBrowserVirtualAuthenticator` and the key flows (naming at enrolment, rename, sign-in with the renamed key) | pass on Chromium (virtual authenticator; only Chromium offers one) |

## Limitations and residual risk

* Playwright's Chromium, Firefox and WebKit are not branded Chrome, Edge or Safari, and a headless engine has no tab strip: the icon's pixels in a real tab, the OS "dark tab strip" appearance, real authenticator apps scanning the code and real password managers were not exercised.
* `uqr` renders the symbol with error correction level M; a very long account name only increases the symbol size (the URI is bounded at 512 characters by the client check).
* A rename needs a recent verification like every authenticator change; the label of a removed authenticator disappears with it (`ON DELETE CASCADE`); a logical backup does NOT carry `totp_labels` (the archive lists no such table, `backup-restore.md`) and a restored security key gets the label `restored`; restored authenticators stay quarantined until the person re-verifies, so a person names them again after recovery.
* The server still never stores or logs the URI: it exists only in the begin response, exactly like the secret.

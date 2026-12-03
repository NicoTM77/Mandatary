package auth

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Pre-Phase-2 correction, finding 2: renaming registered authenticators. A label is display text only: these tests
// pin what it may contain, who may change it (the signed-in owner, fresh strong session, CSRF, origin), that it
// is persisted across a restart, and above all that renaming changes NOTHING about the credential (row, secret,
// public key, counter, replay state, assurance) and that the account still authenticates afterwards.

func TestAuthenticatorLabelValidation(t *testing.T) {
	t.Parallel()
	valid := map[string]string{
		"Phone":                    "Phone",
		"  Work laptop #2  ":       "Work laptop #2",
		"Ünïcode ключ 密钥":          "Ünïcode ключ 密钥",
		"key 🔑":                    "key 🔑",
		"<b>bold</b> & \"quoted\"": "<b>bold</b> & \"quoted\"", // text, not markup: it is rendered as text and never interpreted
		strings.Repeat("a", 80):    strings.Repeat("a", 80),
		strings.Repeat("é", 80):    strings.Repeat("é", 80), // 80 characters, 160 bytes
		"a  b":                     "a  b",
		"\u00a0Padded\u2003":       "Padded", // Unicode spaces at the ends are trimmed
	}
	for raw, want := range valid {
		got, err := CleanAuthenticatorLabel(raw)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", raw, got, err, want)
		}
	}
	invalid := map[string]string{
		"empty":                "",
		"spaces only":          "   ",
		"unicode spaces only":  "\u00a0\u2003",
		"81 characters":        strings.Repeat("a", 81),
		"81 multibyte":         strings.Repeat("é", 81),
		"NUL":                  "a\x00b",
		"newline":              "a\nb",
		"carriage return":      "a\rb",
		"tab":                  "a\tb",
		"escape":               "a\x1bb",
		"DEL":                  "a\x7fb",
		"C1 control":           "a\u0085b",
		"no-break space":       "a\u00a0b",
		"line separator":       "a\u2028b",
		"paragraph separator":  "a\u2029b",
		"zero-width space":     "a\u200bb",
		"zero-width joiner":    "a\u200db",
		"bidi override":        "a\u202eb",
		"bidi isolate":         "\u2066a\u2069",
		"left-to-right mark":   "a\u200eb",
		"byte-order mark":      "\ufeffa",
		"private use":          "a\ue000b",
		"noncharacter":         "a\ufffeb",
		"unassigned":           "a\U000e0fffb",
		"invalid UTF-8":        "a\xffb",
		"truncated UTF-8":      "a\xe2\x82",
		"tag character":        "a\U000e0041b",
		"variation-only space": "\u3000",
	}
	for name, raw := range invalid {
		if got, err := CleanAuthenticatorLabel(raw); err != ErrAuthenticatorLabel || got != "" {
			t.Errorf("%s (%q): got %q, %v; want ErrAuthenticatorLabel", name, raw, got, err)
		}
	}
}

// dumpRows renders every column of every row of a query, so two dumps can be compared byte for byte.
func dumpRows(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	columns, _ := rows.Columns()
	var out strings.Builder
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err = rows.Scan(pointers...); err != nil {
			t.Fatal(err)
		}
		for i, v := range values {
			switch x := v.(type) {
			case []byte:
				fmt.Fprintf(&out, "%s=x'%s' ", columns[i], hex.EncodeToString(x))
			default:
				fmt.Fprintf(&out, "%s=%v ", columns[i], x)
			}
		}
		out.WriteString("\n")
	}
	return out.String()
}

// The credential as authentication sees it: the whole authenticators row plus the sealed key record, WITHOUT the label.
func credentialState(t *testing.T, db *sql.DB, id string) string {
	t.Helper()
	return dumpRows(t, db, `SELECT * FROM authenticators WHERE id=?`, id) + dumpRows(t, db, `SELECT authenticator_id, envelope FROM webauthn_credentials WHERE authenticator_id=?`, id)
}

func TestAuthenticatorRenamePersistsAcrossRestartAndTouchesNothingElse(t *testing.T) {
	l, db, session := lifecycleFixture(t)
	en, err := l.BeginTOTP(t.Context(), session, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	id := en.ID
	if err = l.ConfirmTOTP(t.Context(), session, id, enrollmentCode(t, en, l.now()), "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	// The fixture session proved the password only; give it the evidence of this TOTP (as TestRecoveryCodeEntropyHashAndRestart does).
	for _, s := range []string{`UPDATE sessions SET achieved_assurance=2,methods=3`, `INSERT INTO session_authenticators(session_id,authenticator_id,user_id) VALUES('session','` + id + `','u')`} {
		if _, err = db.ExecContext(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	before := credentialState(t, db, id)
	if labels := dumpRows(t, db, `SELECT * FROM totp_labels`); labels != "" {
		t.Fatalf("an unnamed authenticator has a label row: %q", labels)
	}
	got, err := l.RenameAuthenticator(t.Context(), session, id, "  Phone  ")
	if err != nil || got != "Phone" {
		t.Fatalf("rename: %q %v", got, err)
	}
	if after := credentialState(t, db, id); after != before {
		t.Fatalf("renaming changed the credential:\nbefore %s\nafter  %s", before, after)
	}
	// A later rename replaces the label (one row per authenticator).
	if got, err = l.RenameAuthenticator(t.Context(), session, id, "Phone (old)"); err != nil || got != "Phone (old)" {
		t.Fatalf("second rename: %q %v", got, err)
	}
	if n := dumpRows(t, db, `SELECT label FROM totp_labels WHERE authenticator_id=?`, id); n != "label=Phone (old) \n" {
		t.Fatalf("label rows: %q", n)
	}

	// Restart the repository: the label is durable and the credential is byte-identical.
	l = reopenLifecycle(t, l, db)
	if n := dumpRows(t, db, `SELECT label FROM totp_labels WHERE authenticator_id=?`, id); n != "label=Phone (old) \n" {
		t.Fatalf("label after restart: %q", n)
	}
	if after := credentialState(t, db, id); after != before {
		t.Fatal("the credential changed across the restart")
	}
	// ...and it still authenticates, with replay protection intact (the rename did not reset the accepted step).
	at := l.now().Add(61 * time.Second)
	l.now = func() time.Time { return at }
	code := enrollmentCode(t, en, at)
	if _, err = l.VerifyTOTP(t.Context(), "u", id, code, "192.0.2.2"); err != nil {
		t.Fatalf("the renamed authenticator no longer authenticates: %v", err)
	}
	if _, err = l.VerifyTOTP(t.Context(), "u", id, code, "192.0.2.3"); err != ErrDenied {
		t.Fatalf("a replayed code was accepted after the rename: %v", err)
	}
}

func TestAuthenticatorRenameRefusesBadLabelsAndNeverTouchesTheRow(t *testing.T) {
	e := newSessionEnv(t)
	id, en := e.mfaAccount()
	session := e.aal2TOTP(id, en).Secret()
	if _, err := e.l.RenameAuthenticator(t.Context(), session, id, "Phone"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 81), "a\x00b", "a\u202eb", "\xff"} {
		if _, err := e.l.RenameAuthenticator(t.Context(), session, id, bad); err != ErrAuthenticatorLabel {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if n := dumpRows(t, e.db, `SELECT label FROM totp_labels WHERE authenticator_id=?`, id); n != "label=Phone \n" {
		t.Fatalf("a refused rename changed the label: %q", n)
	}
	// A session that does not exist, or none at all, is refused whatever the label.
	if _, err := e.l.RenameAuthenticator(t.Context(), []byte("a session secret that does not exist, 32+ bytes"), id, "Other"); err != ErrDenied {
		t.Fatalf("unknown session: %v", err)
	}
	if _, err := e.l.RenameAuthenticator(t.Context(), nil, id, "Other"); err != ErrDenied {
		t.Fatalf("no session: %v", err)
	}
	// A password-only session (no fresh second factor) cannot rename either.
	if _, err := e.l.RenameAuthenticator(t.Context(), e.passwordOnly().Secret(), id, "Other"); err != ErrDenied {
		t.Fatalf("password-only session: %v", err)
	}
	// Nor can a session once its authentication is no longer fresh.
	e.clock.Advance(16 * time.Minute)
	if _, err := e.l.RenameAuthenticator(t.Context(), session, id, "Other"); err != ErrDenied {
		t.Fatalf("stale session: %v", err)
	}
	if n := dumpRows(t, e.db, `SELECT label FROM totp_labels WHERE authenticator_id=?`, id); n != "label=Phone \n" {
		t.Fatalf("a refused rename changed the label: %q", n)
	}
}

func TestAuthenticatorRenameRefusesWhatTheSignedInUserDoesNotOwn(t *testing.T) {
	e := newSessionEnv(t)
	id, en := e.mfaAccount()
	session := e.aal2TOTP(id, en).Secret()
	pending, err := e.l.BeginTOTP(t.Context(), session, "SHA256") // a second, never-confirmed enrollment
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`INSERT INTO users(id,username,state,mfa_requirement,credential_generation,authority_generation) VALUES('u2','other-user','active','optional',1,1)`,
		`INSERT INTO authenticators(id,user_id,kind,state,credential_generation,created_at,bound_at,encrypted_secret,totp_algorithm,max_assurance,phishing_resistant) VALUES('totp-foreign','u2','totp','active',1,1,1,x'0a0b','SHA256',1,0)`,
		`INSERT INTO authenticators(id,user_id,kind,state,credential_generation,created_at,bound_at,public_key,external_credential_id,max_assurance,phishing_resistant,sign_count,backup_eligible,backup_state,user_verified) VALUES('key-foreign','u2','webauthn','active',1,1,1,x'01',x'02',2,1,0,0,0,1)`,
		`INSERT INTO webauthn_credentials(authenticator_id,label,envelope) VALUES('key-foreign','Foreign key',x'03')`,
		`INSERT INTO authenticators(id,user_id,kind,state,credential_generation,created_at,bound_at,encrypted_secret,totp_algorithm,max_assurance,phishing_resistant) VALUES('totp-revoked','u','totp','active',1,1,1,x'0c','SHA256',1,0)`,
		`UPDATE authenticators SET state='revoked',revoked_at=2,retirement_reason='authorized_removal' WHERE id='totp-revoked'`,
	} {
		e.exec(s)
	}
	snapshot := func() string {
		return dumpRows(t, e.db, `SELECT * FROM totp_labels ORDER BY authenticator_id`) + dumpRows(t, e.db, `SELECT authenticator_id,label FROM webauthn_credentials ORDER BY authenticator_id`)
	}
	before := snapshot()
	for name, target := range map[string]string{
		"another user's authenticator": "totp-foreign",
		"another user's key":           "key-foreign",
		"unknown id":                   "no-such-authenticator",
		"the password authenticator":   "pwd",
		"a pending enrollment":         pending.ID,
		"a revoked authenticator":      "totp-revoked",
		"an empty id":                  "",
		"an oversized id":              strings.Repeat("a", 129),
	} {
		if _, err = e.l.RenameAuthenticator(t.Context(), session, target, "Hijacked"); err != ErrDenied {
			t.Errorf("%s: %v, want the single denial", name, err)
		}
	}
	if after := snapshot(); after != before {
		t.Fatalf("a refused rename wrote a label:\nbefore %s\nafter  %s", before, after)
	}
}

func TestAuthenticatorNamedAtEnrollment(t *testing.T) {
	l, db, session := lifecycleFixture(t)
	count := func() int64 {
		var n int64
		if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM authenticators WHERE kind='totp'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := l.BeginTOTPNamed(t.Context(), session, "SHA256", "bad\x00name"); err != ErrAuthenticatorLabel || count() != 0 {
		t.Fatalf("a bad label created an enrollment: %v %d", err, count())
	}
	en, err := l.BeginTOTPNamed(t.Context(), session, "SHA256", " Work phone ")
	if err != nil {
		t.Fatal(err)
	}
	if n := dumpRows(t, db, `SELECT label FROM totp_labels WHERE authenticator_id=?`, en.ID); n != "label=Work phone \n" {
		t.Fatalf("label stored with the pending row: %q", n)
	}
	unnamed, err := l.BeginTOTP(t.Context(), session, "SHA256") // an unnamed enrollment leaves no row
	if err != nil {
		t.Fatal(err)
	}
	if n := dumpRows(t, db, `SELECT label FROM totp_labels WHERE authenticator_id=?`, unnamed.ID); n != "" {
		t.Fatalf("unnamed enrollment has a label: %q", n)
	}
	if err = l.ConfirmTOTP(t.Context(), session, en.ID, enrollmentCode(t, en, l.now()), "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if n := dumpRows(t, db, `SELECT label FROM totp_labels WHERE authenticator_id=?`, en.ID); n != "label=Work phone \n" {
		t.Fatalf("label after confirmation: %q", n)
	}
	if n := dumpRows(t, db, `SELECT label FROM totp_labels WHERE authenticator_id!=?`, en.ID); n != "" {
		t.Fatalf("another authenticator has a label: %q", n)
	}
}

// ───────────────────────── over HTTP, with the real session, CSRF and WebAuthn services ─────────────────────────

func (h *securityHarness) rename(s cookieSession, id, label string) *httptest.ResponseRecorder {
	h.t.Helper()
	return h.post(s, AccountRenamePath, map[string]string{"authenticator_id": id, "label": label})
}

func TestAuthenticatorRenameOverHTTPForTOTPAndSecurityKey(t *testing.T) {
	h := newSecurityHarness(t)
	e := h.e
	s := h.signIn()
	v := newVirtualKey(t)
	h.enrollKeyOverHTTP(s, v)
	inv := h.inventory(s)
	if len(inv.TOTP) != 1 || len(inv.Keys) != 1 || inv.TOTP[0].Label != "" || inv.Keys[0].Label != "" {
		t.Fatalf("a new registration is unnamed: %+v", inv)
	}
	totpID, keyID := inv.TOTP[0].ID, inv.Keys[0].ID
	before := credentialState(t, e.db, totpID) + credentialState(t, e.db, keyID)
	notices := h.scalarNotices("authenticator_bound") + h.scalarNotices("authenticator_removed")

	w := h.rename(s, totpID, "  My phone ")
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"label":"My phone"}` {
		t.Fatalf("rename TOTP: %d %s", w.Code, w.Body.String())
	}
	if w = h.rename(s, keyID, "Desk key"); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"label":"Desk key"}` {
		t.Fatalf("rename key: %d %s", w.Code, w.Body.String())
	}
	// Read back, in a fresh request, and after a stricter reader (a new session) too.
	inv = h.inventory(s)
	if inv.TOTP[0].Label != "My phone" || inv.Keys[0].Label != "Desk key" {
		t.Fatalf("labels not read back: %+v", inv)
	}
	// Nothing about the credentials changed, and no security notice was queued for a mere label.
	if after := credentialState(t, e.db, totpID) + credentialState(t, e.db, keyID); after != before {
		t.Fatalf("a rename changed a credential:\n%s\n%s", before, after)
	}
	if h.scalarNotices("authenticator_bound")+h.scalarNotices("authenticator_removed") != notices {
		t.Fatal("a label change queued a security notice")
	}
	// The response and the inventory disclose no secret, public key or sealed record.
	for _, body := range []string{w.Body.String(), h.get(s, AccountSecurityPath).Body.String()} {
		for _, forbidden := range []string{h.en.secret, "encrypted", "envelope", "public_key", "verifier", "otpauth"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("response discloses %q: %s", forbidden, body)
			}
		}
	}

	// The account still signs in with BOTH renamed authenticators (counters and replay state are untouched).
	e.clock.Advance(time.Minute)
	login := h.password("synthetic-user", sessionTestPassword)
	pre, _ := issuedCookie(login)
	csrf := decodeLogin(t, login).CSRFToken
	var factors struct {
		Factors []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		} `json:"totp_factors"`
	}
	mustDecode(t, login.Body.Bytes(), &factors)
	if len(factors.Factors) != 1 || factors.Factors[0].ID != totpID || factors.Factors[0].Label != "My phone" {
		t.Fatalf("the sign-in chooser does not show the saved name: %s", login.Body.String())
	}
	if w = h.do(loginCall{method: "POST", path: LoginTOTPPath, cookie: pre, csrf: csrf, body: mustJSON(t, map[string]string{"code": e.nextCode(h.en)})}); w.Code != http.StatusOK {
		t.Fatalf("TOTP sign-in after the rename: %d %s", w.Code, w.Body.String())
	}
	e.clock.Advance(time.Minute)
	login = h.password("synthetic-user", sessionTestPassword)
	pre, _ = issuedCookie(login)
	csrf = decodeLogin(t, login).CSRFToken
	begin := decodeCeremonyOptions(t, h.do(loginCall{method: "POST", path: LoginWebAuthnBeginPath, cookie: pre, csrf: csrf, body: "{}"}))
	if w = h.do(loginCall{method: "POST", path: LoginWebAuthnFinishPath, cookie: pre, csrf: csrf, body: finishBody(t, begin.ID, v.assert(t, begin.Options.PublicKey.Challenge, sessionTestOrigin, 5, e.nextCounter()))}); w.Code != http.StatusOK {
		t.Fatalf("key sign-in after the rename: %d %s", w.Code, w.Body.String())
	}
	keySession := h.adopt(w)
	// The session shows the saved TOTP name too (the step-up chooser reads it from here).
	var info struct {
		Factors []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		} `json:"totp_factors"`
	}
	mustDecode(t, h.get(keySession, SessionPath).Body.Bytes(), &info)
	if len(info.Factors) != 1 || info.Factors[0].Label != "My phone" {
		t.Fatalf("session info does not carry the saved name: %+v", info)
	}
	// Renaming again is allowed and replaces the label; a second rename to the same text is a no-op, not an error.
	if w = h.rename(keySession, keyID, "Desk key"); w.Code != http.StatusOK {
		t.Fatalf("idempotent rename: %d", w.Code)
	}
}

func TestAuthenticatorRenameOverHTTPRefusesInvalidLabelsSafelyAndUnauthorisedCallers(t *testing.T) {
	h := newSecurityHarness(t)
	e := h.e
	s := h.signIn()
	inv := h.inventory(s)
	totpID := inv.TOTP[0].ID
	if w := h.rename(s, totpID, "Original"); w.Code != http.StatusOK {
		t.Fatalf("setup rename: %d", w.Code)
	}
	label := func() string { return h.inventory(s).TOTP[0].Label }

	// Invalid labels: a fixed, non-echoing 422; the stored label is untouched.
	for _, bad := range []string{"", "   ", strings.Repeat("x", 81), "a\x00b", "line\nbreak", "bidi\u202e", "<script>alert(1)</script>\x00"} {
		w := h.rename(s, totpID, bad)
		if w.Code != http.StatusUnprocessableEntity || errorCode(w) != "invalid_label" || strings.Contains(w.Body.String(), "script") || strings.Contains(w.Body.String(), "bidi") {
			t.Errorf("%q: %d %s", bad, w.Code, w.Body.String())
		}
	}
	if got := label(); got != "Original" {
		t.Fatalf("an invalid label changed the stored one: %q", got)
	}
	// A label that is merely text is stored as text and is never interpreted.
	if w := h.rename(s, totpID, `<img src=x onerror=alert(1)>`); w.Code != http.StatusOK || label() != `<img src=x onerror=alert(1)>` {
		t.Fatalf("markup as text: %d", w.Code)
	}
	// Malformed bodies: unknown members, wrong types, missing id, not an object.
	for _, body := range []string{`{}`, `{"authenticator_id":"` + totpID + `"}`, `{"authenticator_id":"` + totpID + `","label":"x","extra":1}`, `{"authenticator_id":5,"label":"x"}`, `{"authenticator_id":"","label":"x"}`, `[]`, `null`, `"x"`} {
		w := h.do(loginCall{method: "POST", path: AccountRenamePath, cookie: s.cookie, csrf: s.csrf, body: body})
		// Structural problems are 400; a well-formed body with a missing or unusable label is 422 invalid_label.
		if w.Code != http.StatusBadRequest && (w.Code != http.StatusUnprocessableEntity || errorCode(w) != "invalid_label") {
			t.Errorf("body %s: %d %s", body, w.Code, w.Body.String())
		}
	}

	// Unauthenticated: no cookie, a made-up cookie. CSRF/origin forgeries are covered by the forged-request test.
	if w := h.do(loginCall{method: "POST", path: AccountRenamePath, body: mustJSON(t, map[string]string{"authenticator_id": totpID, "label": "x"})}); w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Errorf("no session: %d", w.Code)
	}
	if w := h.do(loginCall{method: "POST", path: AccountRenamePath, cookie: "not-a-session", csrf: s.csrf, body: mustJSON(t, map[string]string{"authenticator_id": totpID, "label": "x"})}); w.Code != http.StatusUnauthorized {
		t.Errorf("forged cookie: %d", w.Code)
	}
	// A label request with the wrong CSRF token is refused and writes nothing.
	if w := h.do(loginCall{method: "POST", path: AccountRenamePath, cookie: s.cookie, csrf: "AAAA" + s.csrf[4:], body: mustJSON(t, map[string]string{"authenticator_id": totpID, "label": "Csrf"})}); w.Code != http.StatusForbidden {
		t.Errorf("wrong CSRF: %d", w.Code)
	}

	// Another account's registrations: the same single denial as an unknown id, and nothing is written.
	e.exec(`INSERT INTO users(id,username,state,mfa_requirement,credential_generation,authority_generation) VALUES('u2','other-user','active','optional',1,1)`)
	e.exec(`INSERT INTO authenticators(id,user_id,kind,state,credential_generation,created_at,bound_at,encrypted_secret,totp_algorithm,max_assurance,phishing_resistant) VALUES('totp-foreign','u2','totp','active',1,1,1,x'0a0b','SHA256',1,0)`)
	for _, id := range []string{"totp-foreign", "pwd", "no-such-id"} {
		w := h.rename(s, id, "Hijacked")
		if w.Code != http.StatusForbidden || errorCode(w) != "denied" {
			t.Errorf("%s: %d %s", id, w.Code, w.Body.String())
		}
	}
	if e.scalar(`SELECT count(*) FROM totp_labels WHERE authenticator_id!=?`, totpID) != 0 {
		t.Fatal("a refused rename wrote a label")
	}

	// A password-only session cannot change any authenticator, a label included.
	lower := h.lowerSession()
	if w := h.rename(lower, totpID, "Lower"); w.Code != http.StatusForbidden {
		t.Errorf("password-only session: %d %s", w.Code, w.Body.String())
	}
	// A session whose authentication is no longer fresh must step up first, like every authenticator change.
	e.clock.Advance(16 * time.Minute)
	if w := h.rename(s, totpID, "Stale"); w.Code != http.StatusForbidden || errorCode(w) != "step_up_required" {
		t.Errorf("stale session: %d %s", w.Code, w.Body.String())
	}
	if got := e.scalar(`SELECT count(*) FROM totp_labels WHERE label IN ('Lower','Stale','Hijacked','Csrf')`); got != 0 {
		t.Fatal("a refused call wrote a label")
	}
}

// A key registered WITH a name is stored under it and shows it; an invalid name is refused BEFORE the ceremony is
// consumed, so the same ceremony can still be completed.
func TestAuthenticatorKeyNamedAtEnrollmentAndBadNameDoesNotConsumeTheCeremony(t *testing.T) {
	h := newSecurityHarness(t)
	s := h.signIn()
	v := newVirtualKey(t)
	c := decodeCeremonyOptions(t, h.post(s, AccountKeyBeginPath, nil))
	response := v.create(t, c.Options.PublicKey.Challenge, sessionTestOrigin, 5)
	bad := mustJSON(t, map[string]any{"id": c.ID, "response": json.RawMessage(response), "label": "bad\u202ename"})
	if w := h.do(loginCall{method: "POST", path: AccountKeyFinishPath, cookie: s.cookie, csrf: s.csrf, body: bad}); w.Code != http.StatusUnprocessableEntity || errorCode(w) != "invalid_label" {
		t.Fatalf("bad key name: %d %s", w.Code, w.Body.String())
	}
	if len(h.inventory(s).Keys) != 0 {
		t.Fatal("a refused name still registered the key")
	}
	good := mustJSON(t, map[string]any{"id": c.ID, "response": json.RawMessage(response), "label": "Blue key"})
	if w := h.do(loginCall{method: "POST", path: AccountKeyFinishPath, cookie: s.cookie, csrf: s.csrf, body: good}); w.Code != http.StatusNoContent {
		t.Fatalf("named key: %d %s", w.Code, w.Body.String())
	}
	if inv := h.inventory(s); len(inv.Keys) != 1 || inv.Keys[0].Label != "Blue key" {
		t.Fatalf("named key inventory: %+v", inv)
	}
	// Unnamed registration (the pre-existing request shape) still works and shows no name.
	h2 := newSecurityHarness(t)
	s2 := h2.signIn()
	h2.enrollKeyOverHTTP(s2, newVirtualKey(t))
	if inv := h2.inventory(s2); len(inv.Keys) != 1 || inv.Keys[0].Label != "" {
		t.Fatalf("unnamed key: %+v", inv)
	}
}

func TestAuthenticatorTOTPNamedAtEnrollmentOverHTTP(t *testing.T) {
	h := newSecurityHarness(t)
	e := h.e
	s := h.signIn()
	before := e.scalar(`SELECT count(*) FROM authenticators WHERE kind='totp'`)
	if w := h.post(s, AccountTOTPPath, map[string]string{"label": "bad\x00"}); w.Code != http.StatusUnprocessableEntity || errorCode(w) != "invalid_label" {
		t.Fatalf("bad TOTP name: %d %s", w.Code, w.Body.String())
	}
	if e.scalar(`SELECT count(*) FROM authenticators WHERE kind='totp'`) != before {
		t.Fatal("a refused name created an enrollment")
	}
	w := h.post(s, AccountTOTPPath, map[string]string{"label": "Tablet"})
	if w.Code != http.StatusOK {
		t.Fatalf("named begin: %d %s", w.Code, w.Body.String())
	}
	var begun map[string]any
	mustDecode(t, w.Body.Bytes(), &begun)
	assertEnrollmentQR(t, begun, "synthetic-user")
	en := Enrollment{ID: begun["authenticator_id"].(string), secret: begun["secret"].(string)}
	if strings.Contains(w.Body.String(), "Tablet") {
		t.Fatal("the begin response echoes the label inside the secret-bearing body")
	}
	e.clock.Advance(31 * time.Second)
	if w = h.post(s, AccountTOTPConfirmPath, map[string]string{"authenticator_id": en.ID, "code": enrollmentCode(t, en, e.clock.Now())}); w.Code != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", w.Code, w.Body.String())
	}
	found := false
	for _, row := range h.inventory(s).TOTP {
		if row.ID == en.ID {
			found = row.Label == "Tablet"
		} else if row.Label != "" {
			t.Fatalf("another authenticator got a label: %+v", row)
		}
	}
	if !found {
		t.Fatal("the name chosen at enrollment is not shown")
	}
}

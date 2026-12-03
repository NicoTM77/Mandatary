package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/NicoTM77/Mandatary/internal/store"
)

// Display labels of registered authenticators (pre-Phase-2 correction pass, finding 2).
//
// A label is the account owner's own name for one registration ("Phone", "Work key"). It is presentation only: it is
// stored beside the credential, never inside it, and no authentication, assurance, replay, counter, enrolment or
// recovery decision reads it. Renaming therefore cannot change a credential ID, secret, public key, signature
// counter, TOTP replay step or assurance, and never re-enrols anything. It is an authenticator-lifecycle change in
// the account-security family, so it keeps that family's gate: a signed-in session with FRESH maximum-assurance
// evidence (the same freshSession check every factor change uses, applied again inside the write transaction).
// The service renames only an authenticator that belongs to the signed-in user, is bound and is not revoked; a
// foreign, unknown, pending, revoked or other-kind id is the same single denial as everywhere else.

const (
	// maxAuthenticatorLabelRunes bounds a label. The table CHECK counts characters (code points), like this.
	maxAuthenticatorLabelRunes = 80
	// defaultSecurityKeyLabel is what a key registered without a name is stored under (webauthn_binding.go). It is the
	// "no name chosen" marker: the account page then shows its positional default ("Security key 2"), not eight
	// identical rows. A person who deliberately types exactly this text gets the same positional display.
	defaultSecurityKeyLabel = "Security key"
)

// ErrAuthenticatorLabel reports a label that cannot be stored. It is input validation only: it depends on the text, never
// on any account or credential, so it can be answered before authority is checked.
var ErrAuthenticatorLabel = errors.New("auth: invalid authenticator label")

// CleanAuthenticatorLabel returns the label as it will be stored: surrounding space removed, 1-80 characters, valid
// UTF-8, and made only of letters, marks, digits, punctuation, symbols and the ordinary space. Control characters,
// line and paragraph separators, other space characters, format characters (zero-width and bidirectional
// controls), private-use and unassigned code points are refused rather than silently stripped, so what a person sees
// in the field is what is saved and no look-alike or direction trick can be hidden in a name. The UI renders a label as text only.
func CleanAuthenticatorLabel(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrAuthenticatorLabel
	}
	// Trim the ordinary and the Unicode spaces at the ends; interior spaces other than U+0020 are refused below.
	start, end := 0, len(raw)
	for start < end {
		r, size := utf8.DecodeRuneInString(raw[start:end])
		if !unicode.IsSpace(r) {
			break
		}
		start += size
	}
	for end > start {
		r, size := utf8.DecodeLastRuneInString(raw[start:end])
		if !unicode.IsSpace(r) {
			break
		}
		end -= size
	}
	label := raw[start:end]
	if label == "" || utf8.RuneCountInString(label) > maxAuthenticatorLabelRunes {
		return "", ErrAuthenticatorLabel
	}
	for _, r := range label {
		if r != ' ' && !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsNumber(r) && !unicode.IsPunct(r) && !unicode.IsSymbol(r) {
			return "", ErrAuthenticatorLabel
		}
	}
	return label, nil
}

// RenameAuthenticator sets the display label of one of the SIGNED-IN user's own registrations (a TOTP authenticator or a
// security key) and returns the stored text. Only the label changes.
func (l *Lifecycle) RenameAuthenticator(ctx context.Context, session []byte, id, label string) (string, error) {
	clean, err := CleanAuthenticatorLabel(label)
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil || id == "" || len(id) > 128 {
		return "", ErrDenied
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	e := l.repo.Control(ctx, func(q *store.Queries) error {
		now := l.now().Unix()
		c, u, _, e := freshSession(ctx, q, session, now)
		if e != nil {
			return e
		}
		a, e := q.GetAuthenticator(ctx, id)
		if e != nil {
			return authorityReadError(e)
		}
		if a.UserID != u.ID || a.CredentialGeneration != c.CredentialGeneration || a.RevokedAt.Valid || !a.BoundAt.Valid {
			return ErrDenied
		}
		switch {
		case a.Kind == "totp" && (a.State == "active" || a.State == "disabled"):
			return q.PutTOTPLabel(ctx, store.PutTOTPLabelParams{AuthenticatorID: a.ID, Label: clean})
		case a.Kind == "webauthn" && a.State == "active":
			n, e := q.UpdateWebAuthnLabel(ctx, store.UpdateWebAuthnLabelParams{Label: clean, AuthenticatorID: a.ID})
			if e != nil || n != 1 {
				return ErrDenied
			}
			return nil
		default:
			return ErrDenied
		}
	}, nil)
	if e != nil {
		return "", ErrDenied
	}
	return clean, nil
}

// authenticatorLabels returns the stored display labels of a user's registrations by authenticator ID. An ID with no
// entry is unnamed. A security key stored under the "no name chosen" default is also reported as unnamed.
func authenticatorLabels(ctx context.Context, q *store.Queries, userID string) (map[string]string, error) {
	labels := map[string]string{}
	totp, e := q.ListUserTOTPLabels(ctx, userID)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	for _, row := range totp {
		labels[row.AuthenticatorID] = row.Label
	}
	keys, e := q.ListUserWebAuthnLabels(ctx, userID)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	for _, row := range keys {
		if row.Label != defaultSecurityKeyLabel {
			labels[row.AuthenticatorID] = row.Label
		}
	}
	return labels, nil
}

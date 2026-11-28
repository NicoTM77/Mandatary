package auth

import (
	"net/url"
	"strconv"
	"strings"
)

// totpIssuer names this application in the authenticator app's list. Fixed and non-secret.
const totpIssuer = "Mandatary"

// provisioningURI formats the Key URI of one pending TOTP enrollment
// (https://github.com/google/google-authenticator/wiki/Key-Uri-Format) for the enrollment QR code. It carries
// exactly what the manual setup key already says, from the same begin response:
//
//	otpauth://totp/Mandatary:<account>?algorithm=<SHA1|SHA256>&digits=6&issuer=Mandatary&period=30&secret=<base32>
//
// The seed is the enrollment's own base32 text (RFC 4648, no padding), so a scanned code and a typed key are the same
// secret by construction. The account is the sign-in name, fully percent-encoded ('+' as %2B, '@' as %40, ...) so a
// name cannot break the label or inject a parameter. The result contains the secret: it is returned in the same
// reveal-once response as the seed, never stored, cached or logged, and a caller must not format it into a log line.
func provisioningURI(account string, seed []byte, algorithm string, digits, period int) string {
	if account == "" {
		account = "account" // a label is mandatory in the format; every real flow has a user name
	}
	query := url.Values{}
	query.Set("secret", string(seed))
	query.Set("issuer", totpIssuer)
	query.Set("algorithm", algorithm)
	query.Set("digits", strconv.Itoa(digits))
	query.Set("period", strconv.Itoa(period))
	// QueryEscape writes a space as '+', which is wrong in a path: spell it %20 (a literal '+' is already %2B).
	label := totpIssuer + ":" + strings.ReplaceAll(url.QueryEscape(account), "+", "%20")
	return "otpauth://totp/" + label + "?" + query.Encode()
}

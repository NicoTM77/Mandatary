package auth

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// Pre-Phase-2 correction, finding 1: the enrollment QR code. Every begin response (first-admin setup, the
// signed-in account page, the recovery capability) carries the Key URI the QR code encodes next to the manual
// setup key. The tests read it back with an independent parser (pquerna/otp, the library that also verifies the
// codes) and prove it is the same pending enrollment: same secret text, same algorithm, digits and period, a
// correct issuer and account label, and a code derived from the scanned URI equals the code derived from the
// typed key.

const synthSeed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSW" // a synthetic base32 text, never a live credential

func TestProvisioningURIIsTheKeyURIOfTheSameEnrollment(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ account, label string }{
		{"first-admin", "first-admin"},
		{"alice", "alice"},
		{"a.b_c-d", "a.b_c-d"},
		{"user@example.invalid", "user@example.invalid"},
		{"plus+tag@example.invalid", "plus+tag@example.invalid"},
		{"A1", "A1"},
	} {
		raw := provisioningURI(c.account, []byte(synthSeed), "SHA256", 6, 30)
		key, err := otp.NewKeyFromURL(raw)
		if err != nil {
			t.Fatalf("%q: %v (%s)", c.account, err, raw)
		}
		if key.Type() != "totp" || key.Issuer() != "Mandatary" || key.AccountName() != c.label || key.Secret() != synthSeed ||
			key.Algorithm() != otp.AlgorithmSHA256 || key.Digits() != otp.DigitsSix || key.Period() != 30 {
			t.Fatalf("%q: type=%s issuer=%q account=%q secretOK=%v algorithm=%v digits=%v period=%d (%s)", c.account, key.Type(), key.Issuer(), key.AccountName(), key.Secret() == synthSeed, key.Algorithm(), key.Digits(), key.Period(), raw)
		}
		// The label's issuer prefix and the issuer parameter agree, and the path carries nothing else.
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "otpauth" || parsed.Host != "totp" || parsed.Fragment != "" || parsed.User != nil {
			t.Fatalf("%q: shape %+v %v", c.account, parsed, err)
		}
		if got := strings.TrimPrefix(parsed.Path, "/"); got != "Mandatary:"+c.label {
			t.Fatalf("%q: label %q", c.account, got)
		}
		q := parsed.Query()
		if len(q) != 5 || q.Get("issuer") != "Mandatary" || q.Get("algorithm") != "SHA256" || q.Get("digits") != "6" || q.Get("period") != "30" || q.Get("secret") != synthSeed {
			t.Fatalf("%q: query %v", c.account, q)
		}
	}
}

func TestProvisioningURIHonoursTheAlgorithmAndCannotBeInjected(t *testing.T) {
	t.Parallel()
	sha1 := provisioningURI("alice", []byte(synthSeed), "SHA1", 6, 30)
	if key, err := otp.NewKeyFromURL(sha1); err != nil || key.Algorithm() != otp.AlgorithmSHA1 {
		t.Fatalf("SHA1: %v %v", key, err)
	}
	// Setup names are validated to a small ASCII set, but the encoder must not depend on that: a hostile label can
	// neither end the path nor add or override a parameter.
	hostile := provisioningURI("evil?secret=AAAA&issuer=X#frag/..", []byte(synthSeed), "SHA256", 6, 30)
	parsed, err := url.Parse(hostile)
	if err != nil || parsed.Fragment != "" {
		t.Fatalf("hostile: %v %v", parsed, err)
	}
	q := parsed.Query()
	if q.Get("secret") != synthSeed || q.Get("issuer") != "Mandatary" || len(q) != 5 {
		t.Fatalf("a label changed a parameter: %v (%s)", q, hostile)
	}
	if key, err := otp.NewKeyFromURL(hostile); err != nil || key.AccountName() != "evil?secret=AAAA&issuer=X#frag/.." {
		t.Fatalf("hostile label did not round-trip: %v %v", key, err)
	}
	// Spaces are %20 in a path, never '+'.
	if got := provisioningURI("a b", []byte(synthSeed), "SHA256", 6, 30); !strings.Contains(got, "Mandatary:a%20b?") {
		t.Fatalf("space: %s", got)
	}
	// An empty account still yields a valid label.
	if _, err := otp.NewKeyFromURL(provisioningURI("", []byte(synthSeed), "SHA256", 6, 30)); err != nil {
		t.Fatalf("empty account: %v", err)
	}
}

// assertEnrollmentQR is the HTTP-level check used by the three begin endpoints: the response's `uri` is the Key
// URI of the very `secret` and `algorithm`/`digits`/`period` the same response shows for manual entry, and a one-time
// code computed from the URI's secret equals the one computed from the typed key.
func assertEnrollmentQR(t *testing.T, response map[string]any, account string) {
	t.Helper()
	raw, _ := response["uri"].(string)
	secret, _ := response["secret"].(string)
	algorithm, _ := response["algorithm"].(string)
	if raw == "" || secret == "" || !strings.HasPrefix(raw, "otpauth://totp/Mandatary:") {
		t.Fatalf("begin response lacks the enrollment URI: %v", response)
	}
	key, err := otp.NewKeyFromURL(raw)
	if err != nil {
		t.Fatalf("enrollment URI does not parse: %v", err)
	}
	if key.Type() != "totp" || key.Issuer() != "Mandatary" || key.AccountName() != account || key.Secret() != secret {
		t.Fatalf("enrollment URI (type %s issuer %q account %q, same secret %v) is not the manual enrollment of %q", key.Type(), key.Issuer(), key.AccountName(), key.Secret() == secret, account)
	}
	if string(key.Algorithm().String()) != algorithm || key.Digits() != otp.DigitsSix || key.Period() != 30 ||
		response["digits"] != float64(6) || response["period"] != float64(30) {
		t.Fatalf("enrollment URI parameters differ from the manual setup values: algorithm %v digits %v period %v vs %v", key.Algorithm(), key.Digits(), key.Period(), response)
	}
	at := time.Unix(2000000010, 0)
	opts := totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: key.Algorithm()}
	fromURI, err1 := totp.GenerateCodeCustom(key.Secret(), at, opts)
	fromTyped, err2 := totp.GenerateCodeCustom(secret, at, opts)
	if err1 != nil || err2 != nil || fromURI != fromTyped {
		t.Fatalf("a scanned and a typed key give different codes: %q %q %v %v", fromURI, fromTyped, err1, err2)
	}
}

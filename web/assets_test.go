package web

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedIndexAndAssets(t *testing.T) {
	handler := Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "<title>Mandatary</title>") {
		t.Fatalf("embedded index missing: status %d", response.Code)
	}
	entries, err := fs.Glob(assets, "dist/assets/*.js")
	if err != nil || len(entries) == 0 {
		t.Fatal("real built JavaScript missing")
	}
	for _, name := range entries {
		path := strings.TrimPrefix(name, "dist")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("asset %s not served", path)
		}
	}
	if response.Header().Get("Content-Security-Policy") == "" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("static response missing security headers")
	}
}

func TestStaticSurfaceRejectsUnknownRoutesAndMethods(t *testing.T) {
	for _, path := range []string{"/api/v1/containers", "/mcp", "/healthz", "/assets/", "/assets/missing.js", "/.env", "/src/App.tsx", "/dist/index.html", "/index.html", "/other"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusNotFound {
				t.Fatalf("unexpected route exposure: %d", w.Code)
			}
		})
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
		w := httptest.NewRecorder()
		Handler().ServeHTTP(w, httptest.NewRequest(method, "/", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("unexpected method exposure: %s %d", method, w.Code)
		}
	}
}

// D-ROUTE-1: the application documents are an EXACT allowlist. Each serves the
// same index.html (the SPA reads location.pathname), and nothing else becomes a
// document: no wildcard, no trailing-slash alias, no sub-path, no method but
// GET/HEAD. The API behind /setup stays closed on its own (404 when no
// generation is live); serving the shell reveals nothing.
func TestApplicationDocumentRoutesAreAnExactAllowlist(t *testing.T) {
	index := httptest.NewRecorder()
	Handler().ServeHTTP(index, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, path := range []string{"/setup", "/login", "/security", "/recovery", "/agents", "/policy", "/policy/users", "/policy/groups", "/policy/agents", "/backup", "/restore", "/restore/review"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusOK || w.Body.String() != index.Body.String() {
				t.Fatalf("%s is not the application shell: %d", path, w.Code)
			}
			if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Fatalf("content type %q", ct)
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("document headers: %v", w.Header())
			}
			head := httptest.NewRecorder()
			Handler().ServeHTTP(head, httptest.NewRequest(http.MethodHead, path, nil))
			if head.Code != http.StatusOK || head.Body.Len() != 0 {
				t.Fatalf("HEAD %s: %d %d", path, head.Code, head.Body.Len())
			}
			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
				m := httptest.NewRecorder()
				Handler().ServeHTTP(m, httptest.NewRequest(method, path, nil))
				if m.Code != http.StatusMethodNotAllowed {
					t.Fatalf("%s %s: %d", method, path, m.Code)
				}
			}
		})
	}
	for _, path := range []string{
		"/setup/", "/login/", "/Setup", "/LOGIN", "/setup/x", "/login/totp", "/setup/exchange", "/login/..%2f", "/setup%2f", "/setup.html", "//setup", "/setup;x", "/logout", "/session", "/account", "/admin",
		"/security/", "/Security", "/security/totp", "/recovery/", "/recovery/state", "/agents/", "/agents/x", "/policy/", "/policy/x", "/policy/rules", "/policy/users/", "/policy/groups/x", "/policy/agents/x", "/Policy", "/policy%2fusers", "/stepup", "/backup/", "/backup/export", "/Backup", "/restore/", "/restore/x", "/restore/review/", "/restore/manifest", "/restore/approvals", "/Restore", "/restore%2freview", "/restore.html", "/backup.json", "/api/v1/security", "/security.html", "//recovery",
	} {
		t.Run("closed "+path, func(t *testing.T) {
			w := httptest.NewRecorder()
			Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusNotFound {
				t.Fatalf("%s must not be a document: %d", path, w.Code)
			}
		})
	}
}

// The policy may allow same-origin fetch (the SPA calls /api/v1/*) and nothing
// else beyond the original strict policy: exactly one directive changed.
func TestStaticCSPAllowsOnlySameOriginConnect(t *testing.T) {
	const want = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
	for _, path := range []string{"/", "/setup", "/login", "/security", "/recovery", "/agents", "/policy", "/policy/users", "/policy/groups", "/policy/agents", "/backup", "/restore", "/restore/review", "/assets/missing.js", "/other"} {
		w := httptest.NewRecorder()
		Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if got := w.Header().Get("Content-Security-Policy"); got != want {
			t.Fatalf("%s CSP %q", path, got)
		}
	}
}

// The browser-tab icon and the first-paint theme script are packaged assets under /assets (pre-Phase-2
// correction pass). They are real files with the right content type; the same-origin allowlist is unchanged,
// so an icon or script that is NOT packaged is a plain 404, never the application HTML posing as an image.
func TestTabIconAndThemeScriptAreServedWithTheirOwnContentTypes(t *testing.T) {
	cases := []struct {
		path, contentType, magic string
	}{
		{"/assets/favicon.svg", "image/svg+xml", "<svg"},
		{"/assets/favicon-32.png", "image/png", "\x89PNG\r\n\x1a\n"},
		{"/assets/apple-touch-icon.png", "image/png", "\x89PNG\r\n\x1a\n"},
		{"/assets/theme-init.js", "text/javascript", "(function"},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, c.path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("%s: %d", c.path, w.Code)
			}
			if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, c.contentType) {
				t.Fatalf("%s content type %q, want %q", c.path, ct, c.contentType)
			}
			if w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("%s headers: %v", c.path, w.Header())
			}
			body := w.Body.String()
			head512 := body[:min(len(body), 512)]
			if !strings.Contains(head512, c.magic) || strings.Contains(strings.ToLower(head512), "<!doctype html") {
				t.Fatalf("%s is not the expected file", c.path)
			}
			head := httptest.NewRecorder()
			Handler().ServeHTTP(head, httptest.NewRequest(http.MethodHead, c.path, nil))
			if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Type") != w.Header().Get("Content-Type") {
				t.Fatalf("HEAD %s: %d %q", c.path, head.Code, head.Header().Get("Content-Type"))
			}
		})
	}
}

func TestMissingIconsAreNotFoundAndNeverApplicationHTML(t *testing.T) {
	for _, path := range []string{"/favicon.ico", "/favicon.svg", "/favicon.png", "/apple-touch-icon.png", "/assets/favicon.ico", "/assets/favicon-16.png", "/assets/missing.svg", "/assets/missing.png", "/assets/../favicon.svg", "/assets/theme-init.js/", "/assets/favicon.svg/x"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusNotFound {
				t.Fatalf("%s: %d, want 404", path, w.Code)
			}
			if strings.Contains(strings.ToLower(w.Body.String()), "<!doctype html") || strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("%s answered with HTML", path)
			}
		})
	}
}

// Every application document links the packaged icons and the theme script by absolute same-origin /assets
// paths, so a direct entry or a reload at /setup, /login or any admin route finds the same files; each linked
// file exists in the embedded build.
func TestEveryDocumentRouteLinksPackagedIconsAndThemeScript(t *testing.T) {
	links := []string{
		`<script src="/assets/theme-init.js"></script>`,
		`<link rel="icon" type="image/svg+xml" sizes="any" href="/assets/favicon.svg" />`,
		`<link rel="icon" type="image/png" sizes="32x32" href="/assets/favicon-32.png" />`,
		`<link rel="apple-touch-icon" sizes="180x180" href="/assets/apple-touch-icon.png" />`,
	}
	for _, path := range []string{"/", "/setup", "/login", "/security", "/recovery", "/agents", "/policy", "/policy/users", "/policy/groups", "/policy/agents", "/backup", "/restore", "/restore/review"} {
		w := httptest.NewRecorder()
		Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		for _, link := range links {
			if !strings.Contains(w.Body.String(), link) {
				t.Fatalf("%s does not contain %s", path, link)
			}
		}
	}
	for _, name := range []string{"dist/assets/favicon.svg", "dist/assets/favicon-32.png", "dist/assets/apple-touch-icon.png", "dist/assets/theme-init.js"} {
		if info, err := fs.Stat(assets, name); err != nil || info.Size() == 0 {
			t.Fatalf("%s is not embedded: %v", name, err)
		}
	}
}

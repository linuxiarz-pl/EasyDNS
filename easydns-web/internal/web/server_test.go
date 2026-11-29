package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.linuxiarz.pl/gru/easydns-web/internal/mock"
)

var ref = time.Date(2026, 11, 29, 15, 0, 0, 0, time.UTC)

func newServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(mock.New(ref), slog.New(slog.NewTextHandler(io.Discard, nil)), func() time.Time { return ref })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func get(t *testing.T, s *Server, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func TestEveryPageRenders(t *testing.T) {
	s := newServer(t)
	paths := []string{"/", "/zones", "/zones?q=example&kind=primary", "/zones/example.com.", "/zones/example.com.?tab=dnssec",
		"/zones/example.com.?tab=transfers", "/zones/example.com.?tab=settings", "/zones/corp.example.?tab=dnssec",
		"/zones/example.com.?type=A", "/dnssec", "/resolver", "/transports", "/policy", "/blocklists", "/provisioning", "/backups", "/audit"}
	for _, p := range paths {
		w := get(t, s, p)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d", p, w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, "</html>") || strings.Contains(body, "ZgotmplZ") {
			t.Fatalf("%s: broken output", p)
		}
		// The CSP forbids inline styles and scripts; the markup must not need them.
		if strings.Contains(body, " style=") || strings.Contains(body, "<script") {
			t.Fatalf("%s: inline style or script", p)
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Fatalf("%s: missing CSP", p)
		}
		if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: missing security headers", p)
		}
	}
}

func TestStaticAndNotFound(t *testing.T) {
	s := newServer(t)
	if w := get(t, s, "/static/app.css"); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("css: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if w := get(t, s, "/zones/nope.example."); w.Code != http.StatusNotFound {
		t.Fatalf("unknown zone: %d", w.Code)
	}
	if w := get(t, s, "/zones?q=<script>"); strings.Contains(w.Body.String(), "<script>") {
		t.Fatal("query reflected without escaping")
	}
}

func post(s *Server, form url.Values, cookie string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/action/cache-flush", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: csrfCookie, Value: cookie})
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestCSRFAndRedirects(t *testing.T) {
	s := newServer(t)
	tok := strings.Repeat("ab", 32)
	if w := post(s, url.Values{"back": {"/resolver"}}, ""); w.Code != http.StatusForbidden {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := post(s, url.Values{"csrf": {strings.Repeat("cd", 32)}, "back": {"/resolver"}}, tok); w.Code != http.StatusForbidden {
		t.Fatalf("wrong token: %d", w.Code)
	}
	w := post(s, url.Values{"csrf": {tok}, "back": {"/resolver"}}, tok)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/resolver?done=cache-flush" {
		t.Fatalf("good token: %d %q", w.Code, w.Header().Get("Location"))
	}
	for _, evil := range []string{"//evil.example/", "https://evil.example/", "/\\evil.example", "javascript:alert(1)"} {
		w := post(s, url.Values{"csrf": {tok}, "back": {evil}}, tok)
		if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, "/?") {
			t.Fatalf("open redirect via %q -> %q", evil, loc)
		}
	}
	// The flash notice says nothing was changed.
	if !strings.Contains(get(t, s, "/resolver?done=cache-flush").Body.String(), "nothing was changed") {
		t.Fatal("missing mockup notice")
	}
}

func TestHelpers(t *testing.T) {
	if humanInt(1234567) != "1 234 567" || humanInt(12) != "12" {
		t.Fatal(humanInt(1234567))
	}
	if relTime(ref, ref.Add(-90*time.Minute)) != "1 h ago" || relTime(ref, ref.Add(3*24*time.Hour)) != "in 3 days" {
		t.Fatal("relTime")
	}
	if sparkline([]float64{1}, 10, 10) != "" || !strings.HasPrefix(sparkline([]float64{0, 1}, 10, 10), "0.0,8.0") {
		t.Fatal(sparkline([]float64{0, 1}, 10, 10))
	}
}

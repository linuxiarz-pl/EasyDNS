// Package web serves the EasyDNS panel mockup: server-rendered HTML with no
// JavaScript, one embedded stylesheet and a strict Content-Security-Policy.
package web

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"git.linuxiarz.pl/gru/easydns-web/internal/api"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Server is the panel's HTTP handler.
type Server struct {
	backend api.Backend
	pages   map[string]*template.Template
	mux     *http.ServeMux
	now     func() time.Time
	log     *slog.Logger
}

const csrfCookie = "easydns_csrf"

// New builds the handler; it parses every template up front so a broken
// template fails at start-up, not on first request.
func New(b api.Backend, log *slog.Logger, now func() time.Time) (*Server, error) {
	s := &Server{backend: b, mux: http.NewServeMux(), now: now, log: log, pages: map[string]*template.Template{}}
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		base := strings.TrimPrefix(n, "templates/")
		if base == "layout.html" || base == "partials.html" {
			continue
		}
		t, err := template.New("layout.html").Funcs(s.funcs()).ParseFS(templateFS, "templates/layout.html", "templates/partials.html", n)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", base, err)
		}
		s.pages[strings.TrimSuffix(base, ".html")] = t
	}
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	s.routes()
	return s, nil
}

// ServeHTTP applies the security headers and the CSRF check to every request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
	if r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=63072000")
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !s.csrfOK(r) {
			http.Error(w, "invalid or missing CSRF token", http.StatusForbidden)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) csrfOK(r *http.Request) bool {
	c, err := r.Cookie(csrfCookie)
	if err != nil || len(c.Value) != 64 {
		return false
	}
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.PostFormValue("csrf"))) == 1
}

// csrfToken returns the request's token, issuing a new cookie if needed.
func csrfToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) == 64 {
		return c.Value
	}
	var b [32]byte
	_, _ = rand.Read(b[:])
	v := hex.EncodeToString(b[:])
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: v, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
	return v
}

type nav struct{ Path, Label string }

var navItems = []nav{
	{"/", "Dashboard"}, {"/zones", "Zones"}, {"/dnssec", "DNSSEC"}, {"/resolver", "Resolver & cache"},
	{"/transports", "Transports & upstreams"}, {"/policy", "Policy & RPZ"}, {"/blocklists", "Block lists"},
	{"/provisioning", "Views & catalogs"}, {"/backups", "Backup & restore"}, {"/audit", "Audit log"},
}

type page struct {
	Title  string
	Active string
	Nav    []nav
	CSRF   string
	Flash  string
	Status api.Status
	Data   any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title, active string, data any) {
	t, ok := s.pages[name]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	st, _ := s.backend.Status(r.Context())
	p := page{Title: title, Active: active, Nav: navItems, CSRF: csrfToken(w, r), Status: st, Data: data}
	if r.URL.Query().Get("done") != "" {
		p.Flash = "Mockup: the action \"" + r.URL.Query().Get("done") + "\" was accepted, but nothing was changed on the server."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := t.ExecuteTemplate(w, "layout.html", p); err != nil {
		s.log.Error("render", "page", name, "err", err)
	}
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, api.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.log.Error("backend", "err", err)
	http.Error(w, "backend error", http.StatusBadGateway)
}

// action handles every form POST in the mockup: it validates the target page
// and redirects back with a notice. No change is sent to EasyDNS.
func (s *Server) action(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	back := r.PostFormValue("back")
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") || strings.Contains(back, "\\") {
		back = "/"
	}
	u, err := url.Parse(back)
	if err != nil {
		u = &url.URL{Path: "/"}
	}
	q := u.Query()
	q.Set("done", name)
	u.RawQuery = q.Encode()
	s.log.Info("mock action", "action", name)
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

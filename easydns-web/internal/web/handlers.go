package web

import (
	"fmt"
	"html/template"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"git.linuxiarz.pl/gru/easydns-web/internal/api"
)

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /{$}", s.dashboard)
	m.HandleFunc("GET /zones", s.zones)
	m.HandleFunc("GET /zones/{zone}", s.zone)
	m.HandleFunc("GET /dnssec", s.dnssec)
	m.HandleFunc("GET /resolver", s.resolver)
	m.HandleFunc("GET /transports", s.transports)
	m.HandleFunc("GET /policy", s.policy)
	m.HandleFunc("GET /blocklists", s.blocklists)
	m.HandleFunc("GET /provisioning", s.provisioning)
	m.HandleFunc("GET /backups", s.backups)
	m.HandleFunc("GET /audit", s.audit)
	m.HandleFunc("POST /action/{name}", s.action)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, err := s.backend.Stats(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	bl, _ := s.backend.Blocklists(ctx)
	up, _ := s.backend.Upstreams(ctx)
	audit, _ := s.backend.Audit(ctx, 5)
	s.render(w, r, "dashboard", "Dashboard", "/", map[string]any{"Stats": st, "Blocklists": bl, "Upstreams": up, "Audit": audit})
}

func (s *Server) zones(w http.ResponseWriter, r *http.Request) {
	zs, err := s.backend.Zones(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	kind := r.URL.Query().Get("kind")
	out := zs[:0:0]
	for _, z := range zs {
		if (q == "" || strings.Contains(z.Name, q)) && (kind == "" || z.Kind == kind) {
			out = append(out, z)
		}
	}
	s.render(w, r, "zones", "Zones", "/zones", map[string]any{"Zones": out, "Q": q, "Kind": kind})
}

func (s *Server) zone(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("zone")
	z, err := s.backend.Zone(ctx, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	tab := r.URL.Query().Get("tab")
	switch tab {
	case "records", "dnssec", "transfers", "settings":
	default:
		tab = "records"
	}
	rs, err := s.backend.Records(ctx, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	if t := r.URL.Query().Get("type"); t != "" {
		f := rs[:0:0]
		for _, x := range rs {
			if x.Type == t {
				f = append(f, x)
			}
		}
		rs = f
	}
	ds, _ := s.backend.DNSSEC(ctx, name)
	s.render(w, r, "zone", z.Name, "/zones", map[string]any{"Zone": z, "Tab": tab, "Records": rs, "DNSSEC": ds,
		"Types": []string{"A", "AAAA", "CNAME", "DNAME", "MX", "NS", "TXT", "SRV", "CAA", "TLSA", "HTTPS", "SVCB", "PTR"}})
}

func (s *Server) dnssec(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	zs, err := s.backend.Zones(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	var signed []api.DNSSECStatus
	for _, z := range zs {
		if z.Signed {
			d, err := s.backend.DNSSEC(ctx, z.Name)
			if err == nil {
				signed = append(signed, d)
			}
		}
	}
	ta, _ := s.backend.TrustAnchors(ctx)
	s.render(w, r, "dnssec", "DNSSEC", "/dnssec", map[string]any{"Zones": signed, "Anchors": ta})
}

func (s *Server) resolver(w http.ResponseWriter, r *http.Request) {
	c, err := s.backend.Cache(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	ta, _ := s.backend.TrustAnchors(r.Context())
	s.render(w, r, "resolver", "Resolver & cache", "/resolver", map[string]any{"Cache": c, "Anchors": ta})
}

func (s *Server) transports(w http.ResponseWriter, r *http.Request) {
	up, err := s.backend.Upstreams(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	ls, _ := s.backend.Listeners(r.Context())
	s.render(w, r, "transports", "Transports & upstreams", "/transports", map[string]any{"Upstreams": up, "Listeners": ls})
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rpz, err := s.backend.RPZ(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	sp, _ := s.backend.SubnetPolicies(ctx)
	rrl, _ := s.backend.RRL(ctx)
	s.render(w, r, "policy", "Policy & RPZ", "/policy", map[string]any{"RPZ": rpz, "Subnets": sp, "RRL": rrl})
}

func (s *Server) blocklists(w http.ResponseWriter, r *http.Request) {
	bl, err := s.backend.Blocklists(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, "blocklists", "Block lists", "/blocklists", map[string]any{"Lists": bl})
}

func (s *Server) provisioning(w http.ResponseWriter, r *http.Request) {
	vs, err := s.backend.Views(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	cs, _ := s.backend.Catalogs(r.Context())
	s.render(w, r, "provisioning", "Views & catalogs", "/provisioning", map[string]any{"Views": vs, "Catalogs": cs})
}

func (s *Server) backups(w http.ResponseWriter, r *http.Request) {
	bs, err := s.backend.Backups(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, "backups", "Backup & restore", "/backups", map[string]any{"Backups": bs})
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	a, err := s.backend.Audit(r.Context(), 100)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, "audit", "Audit log", "/audit", map[string]any{"Entries": a})
}

func (s *Server) funcs() template.FuncMap {
	return template.FuncMap{
		"num": func(v any) string {
			switch n := v.(type) {
			case int:
				return humanInt(uint64(max(n, 0)))
			case int64:
				return humanInt(uint64(max(n, 0)))
			case uint64:
				return humanInt(n)
			}
			return fmt.Sprint(v)
		},
		"act": func(csrf, name, back, label string) map[string]string {
			return map[string]string{"CSRF": csrf, "Name": name, "Back": back, "Label": label}
		},
		"actd": func(csrf, name, back, label string) map[string]string {
			return map[string]string{"CSRF": csrf, "Name": name, "Back": back, "Label": label, "Class": "danger-btn"}
		},
		"dict": func(kv ...any) (map[string]any, error) {
			if len(kv)%2 != 0 {
				return nil, fmt.Errorf("dict: odd number of arguments")
			}
			m := make(map[string]any, len(kv)/2)
			for i := 0; i < len(kv); i += 2 {
				k, ok := kv[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict: key %v is not a string", kv[i])
				}
				m[k] = kv[i+1]
			}
			return m, nil
		},
		"pct": func(f float64) string { return fmt.Sprintf("%.1f%%", f*100) },
		"ms": func(sec float64) string {
			if sec < 0.001 {
				return fmt.Sprintf("%.0f µs", sec*1e6)
			}
			return fmt.Sprintf("%.1f ms", sec*1e3)
		},
		"bytes": func(n int64) string {
			const u = 1024
			if n < u {
				return fmt.Sprintf("%d B", n)
			}
			f, i := float64(n), 0
			for f >= u && i < 4 {
				f /= u
				i++
			}
			return fmt.Sprintf("%.1f %ciB", f, "KMGT"[i-1])
		},
		"uptime": func(sec int64) string {
			d := time.Duration(sec) * time.Second
			return fmt.Sprintf("%dd %dh %dm", int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60)
		},
		"rel":  func(t time.Time) string { return relTime(s.now(), t) },
		"date": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"join": strings.Join,
		"spark": func(vals []float64, w, h float64) string {
			return sparkline(vals, w, h)
		},
		"share": func(m map[string]uint64) []shareRow { return shares(m) },
		"last": func(v []float64) float64 {
			if len(v) == 0 {
				return 0
			}
			return v[len(v)-1]
		},
		"qps": func(f float64) string { return humanInt(uint64(math.Round(f))) },
	}
}

type shareRow struct {
	Key   string
	Value uint64
	Frac  float64
	Width string
}

func shares(m map[string]uint64) []shareRow {
	var total uint64
	rows := make([]shareRow, 0, len(m))
	for k, v := range m {
		total += v
		rows = append(rows, shareRow{Key: k, Value: v})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Value > rows[j].Value })
	for i := range rows {
		if total > 0 {
			rows[i].Frac = float64(rows[i].Value) / float64(total)
		}
		rows[i].Width = fmt.Sprintf("%.2f", rows[i].Frac*100)
	}
	return rows
}

func humanInt(n uint64) string {
	s := fmt.Sprint(n)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func relTime(now, t time.Time) string {
	d := t.Sub(now)
	future := d > 0
	if d < 0 {
		d = -d
	}
	var v string
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		v = fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		v = fmt.Sprintf("%d h", int(d.Hours()))
	default:
		v = fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	if future {
		return "in " + v
	}
	return v + " ago"
}

// sparkline returns SVG polyline points scaled into a w×h box.
func sparkline(vals []float64, w, h float64) string {
	if len(vals) < 2 {
		return ""
	}
	lo, hi := vals[0], vals[0]
	for _, v := range vals {
		lo, hi = math.Min(lo, v), math.Max(hi, v)
	}
	if hi == lo {
		hi = lo + 1
	}
	var b strings.Builder
	for i, v := range vals {
		x := float64(i) / float64(len(vals)-1) * w
		y := h - (v-lo)/(hi-lo)*(h-4) - 2
		fmt.Fprintf(&b, "%.1f,%.1f ", x, y)
	}
	return strings.TrimSpace(b.String())
}

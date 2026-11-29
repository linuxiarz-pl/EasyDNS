// Package mock is a fixed, in-memory api.Backend used by the mockup. All data
// is invented (example.com / RFC 5737 / RFC 3849 addresses) and never changes.
package mock

import (
	"context"
	"fmt"
	"math"
	"time"

	"git.linuxiarz.pl/gru/easydns-web/internal/api"
)

// Backend implements api.Backend with fixed data relative to a reference time.
type Backend struct{ now time.Time }

// New returns a mock backend; now anchors all generated timestamps.
func New(now time.Time) *Backend { return &Backend{now: now.UTC().Truncate(time.Second)} }

var _ api.Backend = (*Backend)(nil)

func (b *Backend) ago(d time.Duration) time.Time { return b.now.Add(-d) }
func (b *Backend) in(d time.Duration) time.Time  { return b.now.Add(d) }

var zones = []api.Zone{
	{Name: "example.com.", Kind: "primary", Views: []string{"internal", "external"}, Serial: 2026112901, Loaded: true, Records: 48, Signed: true, Denial: "nsec3", Catalog: "catalog.example.", Storage: "standard"},
	{Name: "example.net.", Kind: "primary", Views: []string{"external"}, Serial: 2026112803, Loaded: true, Records: 12, Signed: true, Denial: "nsec", Catalog: "catalog.example.", Storage: "standard"},
	{Name: "corp.example.", Kind: "primary", Views: []string{"internal"}, Serial: 418, Loaded: true, Records: 1312, Signed: false, Storage: "standard"},
	{Name: "big.example.", Kind: "primary", Views: []string{"external"}, Serial: 77, Loaded: true, Records: 2_400_000, Signed: true, Denial: "nsec3", Storage: "compact"},
	{Name: "2.0.192.in-addr.arpa.", Kind: "primary", Views: []string{"internal"}, Serial: 31, Loaded: true, Records: 40},
	{Name: "partner.example.org.", Kind: "secondary", Views: []string{"external"}, Serial: 2026112001, Loaded: true, Records: 220, Catalog: "catalog.partner.example."},
	{Name: "old.example.org.", Kind: "secondary", Views: []string{"external"}, Serial: 9, Loaded: true, Expired: true, Records: 6, Catalog: "catalog.partner.example."},
}

func (b *Backend) Status(context.Context) (api.Status, error) {
	return api.Status{
		Version: "0.2.0-dev", Mode: "hybrid", UptimeSeconds: 3*86400 + 4*3600 + 17*60,
		Listeners: []string{"udp 0.0.0.0:53", "tcp 0.0.0.0:53", "dot 0.0.0.0:853", "doh 0.0.0.0:443", "doq 0.0.0.0:853", "doh3 0.0.0.0:443"},
		Roles:     api.Roles{Primary: 5, Secondary: 2, Recursive: true, Forwarder: true, ForwardZones: 3, DefaultResolution: "recursive"},
		Zones:     zones, DNSSECValidation: true,
	}, nil
}

func (b *Backend) Stats(context.Context) (api.Stats, error) {
	h := make([]float64, 60)
	for i := range h {
		h[i] = 41000 + 9000*math.Sin(float64(i)/7) + float64((i*7919)%3000)
	}
	return api.Stats{
		QueriesTotal: 11_284_551_203,
		Responses:    map[string]uint64{"noerror": 10_101_220_004, "nxdomain": 1_002_430_118, "servfail": 2_301_442, "refused": 178_599_639},
		Sources:      map[string]uint64{"authoritative": 3_900_112_000, "cache": 6_210_400_000, "recursive": 610_000_003, "forward": 312_000_100, "blocked": 151_400_000, "local": 21_000_000, "refused": 79_639_100},
		LatencyP50:   0.000041, LatencyP95: 0.0021, LatencyP99: 0.0384,
		CacheHitRate: 0.912, Blocked: 151_400_000, RateLimited: 3_002_118, UptimeSeconds: 3*86400 + 4*3600 + 17*60,
		QPSHistory: h,
	}, nil
}

func (b *Backend) Zones(context.Context) ([]api.Zone, error) { return zones, nil }

func (b *Backend) Zone(_ context.Context, name string) (api.Zone, error) {
	for _, z := range zones {
		if z.Name == name || z.Name == name+"." {
			return z, nil
		}
	}
	return api.Zone{}, api.ErrNotFound
}

func (b *Backend) Records(ctx context.Context, zone string) ([]api.Record, error) {
	z, err := b.Zone(ctx, zone)
	if err != nil {
		return nil, err
	}
	n := z.Name
	rs := []api.Record{
		{Name: n, Type: "SOA", TTL: 3600, Data: fmt.Sprintf("ns1.%s hostmaster.%s %d 7200 900 1209600 300", n, n, z.Serial)},
		{Name: n, Type: "NS", TTL: 3600, Data: "ns1." + n},
		{Name: n, Type: "NS", TTL: 3600, Data: "ns2." + n},
		{Name: n, Type: "MX", TTL: 3600, Data: "10 mail." + n},
		{Name: n, Type: "TXT", TTL: 3600, Data: `"v=spf1 mx -all"`},
		{Name: "ns1." + n, Type: "A", TTL: 3600, Data: "192.0.2.1"},
		{Name: "ns2." + n, Type: "AAAA", TTL: 3600, Data: "2001:db8::2"},
		{Name: "www." + n, Type: "A", TTL: 300, Data: "192.0.2.10"},
		{Name: "www." + n, Type: "AAAA", TTL: 300, Data: "2001:db8::10"},
		{Name: "mail." + n, Type: "A", TTL: 300, Data: "192.0.2.25"},
		{Name: "legacy." + n, Type: "DNAME", TTL: 3600, Data: "example.org."},
		{Name: "_443._tcp.www." + n, Type: "TLSA", TTL: 3600, Data: "3 1 1 0C72AC70B745AC19998811B131D662C9AC69DBDBE7CB23E5B514B56664C5D3D6"},
	}
	for i := 1; i <= 8; i++ {
		rs = append(rs, api.Record{Name: fmt.Sprintf("host%02d.%s", i, n), Type: "A", TTL: 300, Data: fmt.Sprintf("192.0.2.%d", 100+i)})
	}
	for i := range rs {
		rs[i].ID = fmt.Sprintf("r%08x", uint32(i*2654435761))
	}
	return rs, nil
}

func (b *Backend) DNSSEC(ctx context.Context, zone string) (api.DNSSECStatus, error) {
	z, err := b.Zone(ctx, zone)
	if err != nil {
		return api.DNSSECStatus{}, err
	}
	if !z.Signed {
		return api.DNSSECStatus{Zone: z.Name}, nil
	}
	return api.DNSSECStatus{
		Zone: z.Name, Denial: z.Denial, NSEC3Iter: 0, NSEC3Salt: "-", NSEC3OptOut: false,
		Keys: []api.DNSSECKey{
			{Tag: 20326, Role: "KSK", Algorithm: "ECDSAP256SHA256", State: "active", Created: b.ago(400 * 24 * time.Hour), NextEvent: "roll (double-DS)", NextAt: b.in(330 * 24 * time.Hour)},
			{Tag: 47511, Role: "ZSK", Algorithm: "ECDSAP256SHA256", State: "active", Created: b.ago(60 * 24 * time.Hour), NextEvent: "retire", NextAt: b.in(2 * 24 * time.Hour)},
			{Tag: 51002, Role: "ZSK", Algorithm: "ECDSAP256SHA256", State: "published", Created: b.ago(5 * 24 * time.Hour), NextEvent: "activate (pre-publish)", NextAt: b.in(2 * 24 * time.Hour)},
		},
		CDS:        []string{"20326 13 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
		CDNSKEY:    []string{"257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="},
		DSAtParent: "seen",
	}, nil
}

func (b *Backend) TrustAnchors(context.Context) ([]api.TrustAnchor, error) {
	return []api.TrustAnchor{
		{Zone: ".", Tag: 20326, State: "Valid", Since: time.Date(2017, 10, 11, 0, 0, 0, 0, time.UTC)},
		{Zone: ".", Tag: 38696, State: "AddPend", Since: b.ago(12 * 24 * time.Hour), HoldDown: b.in(18 * 24 * time.Hour)},
	}, nil
}

func (b *Backend) Upstreams(context.Context) ([]api.Upstream, error) {
	return []api.Upstream{
		{Group: "default", Address: "dns.quad9.net@9.9.9.9:853", Transport: "doq", Pins: []string{"sha256/yioEpqeR4WtDwE9YxNVnCEkTxIjx6EEIwFSQW+lJsbc="}, RTTms: 7.9, Healthy: true, Queries: 211_000_003, Failures: 412},
		{Group: "default", Address: "https://cloudflare-dns.com/dns-query", Transport: "doh3", Pins: []string{"sha256/GP8Knf7qBae+aIfythytMbYnL+yowaWVeD6MoLHkVRg="}, RTTms: 5.1, Healthy: true, Queries: 98_000_201, Failures: 88},
		{Group: "default", Address: "192.0.2.53:53", Transport: "udp", RTTms: 1.2, Healthy: false, Queries: 3_000_100, Failures: 30_002},
		{Group: "corp.example.", Address: "198.51.100.53:853", Transport: "dot", RTTms: 2.3, Healthy: true, Queries: 1_200_000, Failures: 3},
	}, nil
}

func (b *Backend) Listeners(context.Context) ([]api.Listener, error) {
	return []api.Listener{
		{Address: "0.0.0.0:53", Transport: "udp"}, {Address: "0.0.0.0:53", Transport: "tcp", Clients: 41},
		{Address: "0.0.0.0:853", Transport: "dot", Clients: 233}, {Address: "0.0.0.0:443", Transport: "doh", Clients: 1180},
		{Address: "0.0.0.0:853/udp", Transport: "doq", Clients: 97}, {Address: "0.0.0.0:443/udp", Transport: "doh3", Clients: 402},
	}, nil
}

func (b *Backend) RPZ(context.Context) ([]api.RPZZone, error) {
	return []api.RPZZone{
		{Name: "rpz.local.", Source: "/etc/easydns/rpz/local.rpz", Rules: 312, Policy: "given", Hits: 81_002, Serial: 44, Updated: b.ago(3 * time.Hour)},
		{Name: "threats.rpz.example.", Source: "axfr 203.0.113.7 (TSIG rpz-key)", Rules: 1_210_331, Policy: "nxdomain", Hits: 2_018_441, Serial: 2026112917, Updated: b.ago(14 * time.Minute)},
	}, nil
}

func (b *Backend) SubnetPolicies(context.Context) ([]api.SubnetPolicy, error) {
	return []api.SubnetPolicy{
		{Name: "kids", Subnets: []string{"192.168.50.0/24"}, Blocklists: []string{"ads", "adult", "malware"}, Action: "nxdomain"},
		{Name: "servers", Subnets: []string{"10.0.0.0/16", "2001:db8:10::/48"}, Blocklists: []string{"malware"}, BlockTypes: []string{"ANY", "HINFO"}, Action: "refused"},
		{Name: "guests", Subnets: []string{"172.16.0.0/22"}, Blocklists: []string{"ads", "malware"}, BlockTypes: []string{"AAAA"}, Action: "nodata"},
	}, nil
}

func (b *Backend) RRL(context.Context) (api.RRL, error) {
	return api.RRL{ResponsesPerSecond: 10, NXDomainsPerSecond: 5, ErrorsPerSecond: 5, Window: 15, Slip: 2, Dropped: 1_200_418, Slipped: 600_201}, nil
}

func (b *Backend) Blocklists(context.Context) ([]api.Blocklist, error) {
	return []api.Blocklist{
		{Name: "ads", URL: "https://lists.example/ads.txt", Rules: 182_003, Interval: "6h", LastRun: b.ago(2 * time.Hour), NextRun: b.in(4 * time.Hour), LastOK: true, Message: "304 not modified"},
		{Name: "malware", URL: "https://lists.example/malware.txt", Rules: 92_111, Interval: "1h", LastRun: b.ago(20 * time.Minute), NextRun: b.in(40 * time.Minute), LastOK: true, Message: "updated, +214 / -31"},
		{Name: "adult", URL: "https://lists.example/adult.txt", Rules: 401_220, Interval: "24h", LastRun: b.ago(26 * time.Hour), NextRun: b.in(5 * time.Minute), LastOK: false, Message: "TLS handshake timeout; previous copy kept"},
	}, nil
}

func (b *Backend) Views(context.Context) ([]api.View, error) {
	return []api.View{
		{Name: "internal", Clients: []string{"10.0.0.0/8", "192.168.0.0/16"}, Zones: 4, Recursion: true, Forwarders: []string{"corp.example. -> 198.51.100.53 (dot)"}},
		{Name: "external", Clients: []string{"any"}, Zones: 5, Recursion: false},
	}, nil
}

func (b *Backend) Catalogs(context.Context) ([]api.CatalogZone, error) {
	return []api.CatalogZone{
		{Name: "catalog.example.", Role: "producer", Members: []string{"example.com.", "example.net."}, Serial: 12},
		{Name: "catalog.partner.example.", Role: "consumer", Primary: "203.0.113.20:53", Members: []string{"partner.example.org.", "old.example.org."}, Serial: 301},
	}, nil
}

func (b *Backend) Cache(context.Context) (api.CacheInfo, error) {
	return api.CacheInfo{Entries: 812_331, Capacity: 1_000_000, Hits: 6_210_400_000, Misses: 600_118_200, Persistent: true,
		SnapshotPath: "/var/lib/easydns/cache.snap", LastSnapshot: b.ago(9 * time.Minute), SnapshotSize: 61_441_002, AggressiveNSEC: 18_220_101}, nil
}

func (b *Backend) Backups(context.Context) ([]api.Backup, error) {
	return []api.Backup{
		{Name: "easydns-2026-11-29T03-00.tar.zst", Created: b.ago(11 * time.Hour), Size: 18_220_000, Zones: 7, Keys: true},
		{Name: "easydns-2026-11-28T03-00.tar.zst", Created: b.ago(35 * time.Hour), Size: 18_190_412, Zones: 7, Keys: true},
		{Name: "pre-upgrade-0.2.tar.zst", Created: b.ago(6 * 24 * time.Hour), Size: 17_002_118, Zones: 6, Keys: false},
	}, nil
}

func (b *Backend) Audit(_ context.Context, n int) ([]api.AuditEntry, error) {
	all := []api.AuditEntry{
		{Time: b.ago(4 * time.Minute), Actor: "token:ops", Action: "record-add", Target: "example.com./www A", Result: "ok"},
		{Time: b.ago(42 * time.Minute), Actor: "local", Action: "cache-flush", Target: "example.net.", Result: "ok"},
		{Time: b.ago(3 * time.Hour), Actor: "scheduler", Action: "blocklist-update", Target: "adult", Result: "error"},
		{Time: b.ago(5 * time.Hour), Actor: "keymgr", Action: "zsk-publish", Target: "example.com./51002", Result: "ok"},
		{Time: b.ago(11 * time.Hour), Actor: "scheduler", Action: "backup", Target: "easydns-2026-11-29T03-00.tar.zst", Result: "ok"},
	}
	if n > 0 && n < len(all) {
		all = all[:n]
	}
	return all, nil
}

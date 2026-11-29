// Package api describes the data the web panel reads from and sends to the
// EasyDNS REST API (/api/v1). Field names follow the JSON the server returns,
// so a real HTTP backend can decode responses straight into these types.
//
// Types marked "planned" describe endpoints that EasyDNS does not expose yet;
// they document what the panel will need from the server.
package api

import (
	"context"
	"errors"
	"time"
)

// ErrReadOnly is returned by backends that do not perform changes (the mockup).
var ErrReadOnly = errors.New("this backend is read-only: changes are not performed")

// Status mirrors GET /api/v1/status.
type Status struct {
	Version          string   `json:"version"`
	Mode             string   `json:"mode"`
	UptimeSeconds    int64    `json:"uptime_seconds"`
	Listeners        []string `json:"listeners"`
	Roles            Roles    `json:"roles"`
	Zones            []Zone   `json:"zones"`
	DNSSECValidation bool     `json:"dnssec_validation"`
}

// Roles mirrors the "roles" object of /status.
type Roles struct {
	Primary           int    `json:"primary"`
	Secondary         int    `json:"secondary"`
	Recursive         bool   `json:"recursive"`
	Forwarder         bool   `json:"forwarder"`
	ForwardZones      int    `json:"forward_zones"`
	DefaultResolution string `json:"default_resolution"`
}

// Stats mirrors GET /api/v1/stats.
type Stats struct {
	QueriesTotal  uint64            `json:"queries_total"`
	Responses     map[string]uint64 `json:"responses"`
	Sources       map[string]uint64 `json:"sources"`
	LatencyP50    float64           `json:"latency_p50_s"`
	LatencyP95    float64           `json:"latency_p95_s"`
	LatencyP99    float64           `json:"latency_p99_s"`
	CacheHitRate  float64           `json:"cache_hit_rate"`
	Blocked       uint64            `json:"blocked"`
	RateLimited   uint64            `json:"rate_limited"`
	UptimeSeconds int64             `json:"uptime_seconds"`
	// QPSHistory is planned: per-minute query rate for the last hour.
	QPSHistory []float64 `json:"qps_history,omitempty"`
}

// Zone mirrors the zone summary of /zones and /status.
type Zone struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"` // primary | secondary
	Views   []string `json:"views"`
	Serial  uint32   `json:"serial"`
	Loaded  bool     `json:"loaded"`
	Expired bool     `json:"expired"`
	Records int      `json:"records"`
	// Planned fields.
	Signed  bool   `json:"signed,omitempty"`
	Denial  string `json:"denial,omitempty"`  // nsec | nsec3
	Catalog string `json:"catalog,omitempty"` // catalog zone this zone is a member of
	Storage string `json:"storage,omitempty"` // standard | compact
}

// Record mirrors /zones/{zone}/records items.
type Record struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

// DNSSECKey describes a signing key and its rollover state (planned endpoint
// GET /zones/{zone}/dnssec).
type DNSSECKey struct {
	Tag       uint16    `json:"tag"`
	Role      string    `json:"role"` // KSK | ZSK | CSK
	Algorithm string    `json:"algorithm"`
	State     string    `json:"state"` // published | active | retired | removed
	Created   time.Time `json:"created"`
	NextEvent string    `json:"next_event"`
	NextAt    time.Time `json:"next_at"`
}

// DNSSECStatus is the planned per-zone DNSSEC view.
type DNSSECStatus struct {
	Zone        string      `json:"zone"`
	Denial      string      `json:"denial"`
	NSEC3Iter   int         `json:"nsec3_iterations"`
	NSEC3Salt   string      `json:"nsec3_salt"`
	NSEC3OptOut bool        `json:"nsec3_opt_out"`
	Keys        []DNSSECKey `json:"keys"`
	CDS         []string    `json:"cds"`
	CDNSKEY     []string    `json:"cdnskey"`
	DSAtParent  string      `json:"ds_at_parent"` // seen | missing | unknown
}

// TrustAnchor is an RFC 5011 managed key (planned GET /resolver/trust-anchors).
type TrustAnchor struct {
	Zone     string    `json:"zone"`
	Tag      uint16    `json:"tag"`
	State    string    `json:"state"` // Start | AddPend | Valid | Missing | Revoked | Removed
	Since    time.Time `json:"since"`
	HoldDown time.Time `json:"hold_down,omitempty"`
}

// Upstream is one forwarding target (/upstreams + planned transport/pin fields).
type Upstream struct {
	Group     string   `json:"group"`
	Address   string   `json:"address"`
	Transport string   `json:"transport"` // udp | dot | doh | doq | doh3
	Pins      []string `json:"spki_pins,omitempty"`
	RTTms     float64  `json:"rtt_ms"`
	Healthy   bool     `json:"healthy"`
	Queries   uint64   `json:"queries"`
	Failures  uint64   `json:"failures"`
}

// Listener is a bound transport.
type Listener struct {
	Address   string `json:"address"`
	Transport string `json:"transport"`
	Clients   int    `json:"clients"`
}

// RPZZone is a response policy zone (planned).
type RPZZone struct {
	Name    string    `json:"name"`
	Source  string    `json:"source"` // file path or primary address
	Rules   int       `json:"rules"`
	Policy  string    `json:"policy"` // given | nxdomain | nodata | passthru | drop | cname
	Hits    uint64    `json:"hits"`
	Serial  uint32    `json:"serial"`
	Updated time.Time `json:"updated"`
}

// SubnetPolicy applies different lists / blocking to a client subnet (planned).
type SubnetPolicy struct {
	Name       string   `json:"name"`
	Subnets    []string `json:"subnets"`
	Blocklists []string `json:"blocklists"`
	BlockTypes []string `json:"block_types"`
	Action     string   `json:"action"`
}

// RRL is response rate limiting configuration and counters (planned).
type RRL struct {
	ResponsesPerSecond int    `json:"responses_per_second"`
	NXDomainsPerSecond int    `json:"nxdomains_per_second"`
	ErrorsPerSecond    int    `json:"errors_per_second"`
	Window             int    `json:"window"`
	Slip               int    `json:"slip"`
	Dropped            uint64 `json:"dropped"`
	Slipped            uint64 `json:"slipped"`
}

// Blocklist is a configured list with its update schedule (planned scheduler fields).
type Blocklist struct {
	Name     string    `json:"name"`
	URL      string    `json:"url"`
	Rules    int       `json:"rules"`
	Interval string    `json:"interval"`
	LastRun  time.Time `json:"last_run"`
	NextRun  time.Time `json:"next_run"`
	LastOK   bool      `json:"last_ok"`
	Message  string    `json:"message"`
}

// View with its own recursion/forwarding policy (planned fields).
type View struct {
	Name       string   `json:"name"`
	Clients    []string `json:"clients"`
	Zones      int      `json:"zones"`
	Recursion  bool     `json:"recursion"`
	Forwarders []string `json:"forwarders"`
}

// CatalogZone (RFC 9432) – planned.
type CatalogZone struct {
	Name    string   `json:"name"`
	Role    string   `json:"role"` // producer | consumer
	Primary string   `json:"primary"`
	Members []string `json:"members"`
	Serial  uint32   `json:"serial"`
}

// CacheInfo – /cache plus planned persistence fields.
type CacheInfo struct {
	Entries        int       `json:"entries"`
	Capacity       int       `json:"capacity"`
	Hits           uint64    `json:"hits"`
	Misses         uint64    `json:"misses"`
	Persistent     bool      `json:"persistent"`
	SnapshotPath   string    `json:"snapshot_path"`
	LastSnapshot   time.Time `json:"last_snapshot"`
	SnapshotSize   int64     `json:"snapshot_bytes"`
	AggressiveNSEC uint64    `json:"aggressive_nsec_answers"`
}

// Backup is one backup archive (planned `easydns backup`).
type Backup struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Size    int64     `json:"size"`
	Zones   int       `json:"zones"`
	Keys    bool      `json:"includes_keys"`
}

// AuditEntry mirrors /audit items.
type AuditEntry struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Result string    `json:"result"`
}

// Backend is everything the panel reads. The mockup implements it with fixed
// data; a production backend will call the EasyDNS REST API.
type Backend interface {
	Status(ctx context.Context) (Status, error)
	Stats(ctx context.Context) (Stats, error)
	Zones(ctx context.Context) ([]Zone, error)
	Zone(ctx context.Context, name string) (Zone, error)
	Records(ctx context.Context, zone string) ([]Record, error)
	DNSSEC(ctx context.Context, zone string) (DNSSECStatus, error)
	TrustAnchors(ctx context.Context) ([]TrustAnchor, error)
	Upstreams(ctx context.Context) ([]Upstream, error)
	Listeners(ctx context.Context) ([]Listener, error)
	RPZ(ctx context.Context) ([]RPZZone, error)
	SubnetPolicies(ctx context.Context) ([]SubnetPolicy, error)
	RRL(ctx context.Context) (RRL, error)
	Blocklists(ctx context.Context) ([]Blocklist, error)
	Views(ctx context.Context) ([]View, error)
	Catalogs(ctx context.Context) ([]CatalogZone, error)
	Cache(ctx context.Context) (CacheInfo, error)
	Backups(ctx context.Context) ([]Backup, error)
	Audit(ctx context.Context, n int) ([]AuditEntry, error)
}

// ErrNotFound is returned for unknown zones.
var ErrNotFound = errors.New("not found")

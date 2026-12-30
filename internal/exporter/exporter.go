// Package exporter owns the Prometheus metrics and GeoIP labels.
package exporter

import (
	"container/list"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/oschwald/maxminddb-golang"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"sni_analyzer/tls-observer/internal/observer"
)

const (
	cacheSize       = 4096
	maxGroups       = 3000
	maxDomains      = 1000
	maxDomainSeries = 10000
)

type labels struct{ provider, region string }

type cached struct {
	ip [4]byte
	labels
}

// Geo maps client addresses to bounded provider/region labels.
// It is used by the capture goroutine only.
type Geo struct {
	asn, city *maxminddb.Reader
	order     *list.List
	cache     map[[4]byte]*list.Element
	groups    map[labels]bool
}

// OpenGeo opens the ASN and city MMDB files.
func OpenGeo(asnPath, cityPath string) (*Geo, error) {
	asn, err := maxminddb.Open(asnPath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", asnPath, err)
	}
	city, err := maxminddb.Open(cityPath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", cityPath, err)
	}
	return &Geo{asn, city, list.New(), map[[4]byte]*list.Element{}, map[labels]bool{}}, nil
}

func (g *Geo) lookup(ip [4]byte) labels {
	var network struct {
		Number uint   `maxminddb:"autonomous_system_number"`
		Name   string `maxminddb:"autonomous_system_organization"`
	}
	var city struct {
		Country struct {
			ISO string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		Subdivisions []struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"subdivisions"`
	}
	addr := net.IP(ip[:])
	// A failed lookup leaves the fields empty and yields the Unknown labels.
	_ = g.asn.Lookup(addr, &network)
	_ = g.city.Lookup(addr, &city)
	if network.Name == "" {
		network.Name = "Unknown"
	}
	iso, region := city.Country.ISO, ""
	if iso == "" {
		iso = "??"
	}
	if len(city.Subdivisions) > 0 {
		region = city.Subdivisions[0].Names["en"]
	}
	if region == "" {
		region = "Unknown"
	}
	valid := func(s string) string { return strings.ToValidUTF8(s, "?") }
	return labels{valid(fmt.Sprintf("AS%d %s", network.Number, network.Name)), valid(iso + " / " + region)}
}

func (g *Geo) classify(ip [4]byte) labels {
	if e := g.cache[ip]; e != nil {
		g.order.MoveToFront(e)
		return e.Value.(cached).labels
	}
	l := g.lookup(ip)
	if !g.groups[l] && len(g.groups) >= maxGroups {
		l = labels{"Other", "Other"}
	} else {
		g.groups[l] = true
	}
	g.cache[ip] = g.order.PushFront(cached{ip, l})
	if g.order.Len() > cacheSize {
		last := g.order.Back()
		g.order.Remove(last)
		delete(g.cache, last.Value.(cached).ip)
	}
	return l
}

// counter mirrors the Python client: name_total plus a name_created gauge.
type counter struct {
	total   *prometheus.CounterVec
	created *prometheus.GaugeVec
	seen    map[string]bool
}

func (c *counter) with(values ...string) prometheus.Counter {
	if k := strings.Join(values, "\x00"); !c.seen[k] {
		c.seen[k] = true
		c.created.WithLabelValues(values...).SetToCurrentTime()
	}
	return c.total.WithLabelValues(values...)
}

// Metrics is the full metric set of the exporter.
type Metrics struct {
	monitoring                                             map[[4]byte]bool
	fragments, fragmentEvents, fragmentOverflow            *counter
	ttl, ttlEvents, ttlOverflow                            *counter
	domains                                                map[string]bool
	domainSeries                                           map[string]bool
	registry                                               *prometheus.Registry
	connections, prefix, hello, sni, skips, path, overflow *counter
	Tracking                                               prometheus.Gauge
	Heartbeat, Drops, Pending                              prometheus.Gauge
	geo                                                    *Geo
}

// New registers all metrics in a private registry.
func New(geo *Geo) *Metrics {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}), collectors.NewGoCollector())
	newCounter := func(name, help string, names ...string) *counter {
		c := &counter{
			prometheus.NewCounterVec(prometheus.CounterOpts{Name: name + "_total", Help: help}, names),
			prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: name + "_created", Help: help}, names),
			map[string]bool{},
		}
		r.MustRegister(c.total, c.created)
		return c
	}
	gauge := func(name, help string) prometheus.Gauge {
		g := prometheus.NewGauge(prometheus.GaugeOpts{Name: name, Help: help})
		r.MustRegister(g)
		return g
	}
	m := &Metrics{
		domains: make(map[string]bool), domainSeries: make(map[string]bool),
		registry:    r,
		geo:         geo,
		connections: newCounter("sni_analyzer_tcp_connections", "Observed established TCP connections, classified once", "source", "address", "provider", "region", "outcome"),
		prefix:      newCounter("sni_analyzer_tcp_prefix", "Observed client stream prefix", "source", "address", "provider", "region", "result"),
		hello:       newCounter("sni_analyzer_clienthello", "ClientHello message wire coverage", "source", "address", "provider", "region", "result"),
		sni:         newCounter("sni_analyzer_sni", "Visible SNI name or category per observed connection", "source", "address", "provider", "region", "result", "target"),
		path:        newCounter("sni_analyzer_path", "One final transport observation per tracked attempt", "source", "address", "provider", "region", "asn", "target", "outcome", "acked", "ack_kib"),
		overflow:    newCounter("sni_analyzer_path_overflow", "Transport events omitted at label limit"),
		Tracking:    gauge("sni_analyzer_tracking", "Flows monitored after ClientHello"),
		skips:       newCounter("sni_analyzer_capture_skipped", "New SYNs ignored at flow limit"),
		Heartbeat:   gauge("sni_analyzer_capture_tick_seconds", "Last completed capture housekeeping pass"),
		Drops:       gauge("sni_analyzer_capture_drops", "Kernel capture drops since capture opened"),
		Pending:     gauge("sni_analyzer_hello_pending", "Established connections awaiting classification"),
	}
	m.fragments = newCounter("sni_analyzer_fragment", "Incomplete ClientHello wire coverage, including TLS headers", "source", "address", "provider", "region", "target", "stage", "expected", "received", "missing", "first")
	m.fragmentEvents = newCounter("sni_analyzer_fragment_events", "Recognized ClientHello by observed TCP coverage", "source", "stage")
	for _, s := range []string{"single", "assembled", "first", "later", "gap", "undetermined"} {
		for _, src := range []string{"client", "blackbox"} {
			m.fragmentEvents.with(src, s)
		}
	}
	m.fragmentOverflow = newCounter("sni_analyzer_fragment_overflow", "Dropped fragment details at series limit")
	m.fragmentOverflow.with()
	m.ttl = newCounter("sni_analyzer_rst_ttl", "First inbound RST per flow, IPv4 TTL comparison", "source", "target", "provider", "asn", "phase", "result", "client_ttl", "rst_ttl", "delta", "ack_kib")
	m.ttlEvents = newCounter("sni_analyzer_rst_ttl_events", "Inbound reset comparisons by confidence", "source", "result")
	for _, result := range []string{"same", "different", "insufficient", "variable", "capture_gap"} {
		for _, src := range []string{"client", "blackbox"} {
			m.ttlEvents.with(src, result)
		}
	}
	m.ttlOverflow = newCounter("sni_analyzer_rst_ttl_overflow", "TTL observations without detail due to label limits")
	m.ttlOverflow.with()
	m.overflow.with()
	m.skips.with() // exported as zero from the start
	return m
}

// SetMonitoringIPs configures exact IPv4 matches before the capture loop starts.
func (m *Metrics) SetMonitoringIPs(list string) error {
	ips := make(map[[4]byte]bool)
	if strings.TrimSpace(list) != "" {
		for _, raw := range strings.Split(list, ",") {
			a, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil || !a.Is4() {
				return fmt.Errorf("MONITORING_IPS: invalid IPv4 %q", raw)
			}
			ips[a.As4()] = true
		}
	}
	m.monitoring = ips
	return nil
}
func (m *Metrics) source(ip [4]byte) string {
	if m.monitoring[ip] {
		return "blackbox"
	}
	return "client"
}

// Skipped counts a SYN ignored at the flow limit.
func (m *Metrics) Skipped() { m.skips.with().Inc() }

// Called only by the capture goroutine. Bound names and their cross-product
// with address, geography and result. Never evict labels retained by CounterVec.
func (m *Metrics) boundedName(name string, base []string, result string) string {
	if !strings.Contains(name, ".") {
		return name
	}
	if !m.domains[name] && len(m.domains) >= maxDomains {
		return "overflow"
	}
	key := strings.Join(base, "\x00") + "\x00" + result + "\x00" + name
	if m.domainSeries[key] {
		return name
	}
	if len(m.domainSeries) >= maxDomainSeries {
		return "overflow"
	}
	m.domainSeries[key] = true
	m.domains[name] = true
	return name
}

// Emit records one finished connection.
func (m *Metrics) Emit(res observer.Result) {
	g := m.geo.classify(res.Key.Client)
	base := []string{m.source(res.Key.Client), netip.AddrFrom4(res.Key.Server).String(), g.provider, g.region}
	with := func(c *counter, extra ...string) prometheus.Counter {
		return c.with(append(base[:len(base):len(base)], extra...)...)
	}
	yes, no := with(m.connections, "hello"), with(m.connections, "no_hello")
	if res.Prefix == "hello" {
		yes.Inc()
	} else {
		no.Inc()
	}
	with(m.prefix, res.Prefix).Inc()
	for _, s := range []string{"complete", "partial", "no_payload", "other", "unknown"} {
		with(m.hello, s)
	}
	with(m.hello, res.Reception).Inc()
	name := m.boundedName(res.SNI, base, res.Reception)
	with(m.sni, res.Reception, name).Inc()
	m.recordFragment(res.Fragment, base, name)
}

// Handler serves the metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// Build interval labels once. Only observed combinations create series.
var ackIntervals = func() [64]string {
	var v [64]string
	v[0] = "1-1023 B"
	for i := 1; i < len(v); i++ {
		v[i] = fmt.Sprintf("%d-<%d KiB", i, i+1)
	}
	return v
}()

func ackInterval(n uint32) string {
	if n == 0 {
		return "0 B"
	}
	if n >= 64*1024 {
		return ">=64 KiB"
	}
	return ackIntervals[n/1024]
}

// Progress runs on the same goroutine as Emit. Only expose previously admitted names.
func (m *Metrics) Progress(p observer.Progress) {
	g := m.geo.classify(p.Key.Client)
	asn, _, _ := strings.Cut(g.provider, " ")
	if !strings.HasPrefix(asn, "AS") {
		asn = "unknown"
	}
	if p.TTLState.Seen {
		m.observeTTL(p, asn, g.provider)
	}
	if strings.Contains(p.Target, ".") && !m.domains[p.Target] {
		m.overflow.with().Inc()
		return
	}
	bucket := "none"
	fine := ""
	if p.Outcome == "stalled" || p.Outcome == "client_rst" || p.Outcome == "server_rst" || p.Outcome == "unacked" {
		fine = ackInterval(p.Acked)
		switch {
		case p.Acked == 0:
			bucket = "0"
		case p.Acked < 8192:
			bucket = "1-8191"
		case p.Acked < 16384:
			bucket = "8192-16383"
		case p.Acked < 20480:
			bucket = "16384-20479"
		default:
			bucket = "20480+"
		}
	}
	v := []string{m.source(p.Key.Client), netip.AddrFrom4(p.Key.Server).String(), g.provider, g.region, asn, p.Target, p.Outcome, bucket, fine}
	if len(m.path.seen) >= maxDomainSeries && !m.path.seen[strings.Join(v, "\x00")] {
		m.overflow.with().Inc()
		return
	}
	m.path.with(v...).Inc()
}

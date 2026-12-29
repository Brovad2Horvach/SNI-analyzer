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

	"beamdy/tls-observer/internal/observer"
)

const (
	cacheSize = 4096
	maxGroups = 3000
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
	registry                               *prometheus.Registry
	connections, prefix, hello, sni, skips *counter
	Heartbeat, Drops, Pending              prometheus.Gauge
	geo                                    *Geo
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
		registry:    r,
		geo:         geo,
		connections: newCounter("beamdy_tcp_connections", "Observed established TCP connections, classified once", "address", "provider", "region", "outcome"),
		prefix:      newCounter("beamdy_tcp_prefix", "Observed client stream prefix", "address", "provider", "region", "result"),
		hello:       newCounter("beamdy_clienthello", "ClientHello message wire coverage", "address", "provider", "region", "result"),
		sni:         newCounter("beamdy_sni", "Visible SNI category per observed connection", "address", "provider", "region", "result", "target"),
		skips:       newCounter("beamdy_capture_skipped", "New SYNs ignored at flow limit"),
		Heartbeat:   gauge("beamdy_capture_tick_seconds", "Last completed capture housekeeping pass"),
		Drops:       gauge("beamdy_capture_drops", "Kernel capture drops since capture opened"),
		Pending:     gauge("beamdy_hello_pending", "Established connections awaiting classification"),
	}
	m.skips.with() // exported as zero from the start
	return m
}

// Skipped counts a SYN ignored at the flow limit.
func (m *Metrics) Skipped() { m.skips.with().Inc() }

// Emit records one finished connection.
func (m *Metrics) Emit(res observer.Result) {
	g := m.geo.classify(res.Key.Client)
	base := []string{netip.AddrFrom4(res.Key.Server).String(), g.provider, g.region}
	with := func(c *counter, extra ...string) prometheus.Counter {
		return c.with(append(base[:3:3], extra...)...)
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
	with(m.sni, res.Reception, res.SNI).Inc()
}

// Handler serves the metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

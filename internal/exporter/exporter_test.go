package exporter

import (
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sni_analyzer/tls-observer/internal/mmdbtest"
	"sni_analyzer/tls-observer/internal/observer"
)

type M = mmdbtest.M

func geo(t *testing.T, asn, city M) *Geo {
	t.Helper()
	dir := t.TempDir()
	a, c := filepath.Join(dir, "asn.mmdb"), filepath.Join(dir, "city.mmdb")
	if err := mmdbtest.Write(a, asn); err != nil {
		t.Fatal(err)
	}
	if err := mmdbtest.Write(c, city); err != nil {
		t.Fatal(err)
	}
	g, err := OpenGeo(a, c)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestExposition(t *testing.T) {
	m := New(geo(t,
		M{"autonomous_system_number": uint32(64500), "autonomous_system_organization": "Example Net"},
		M{"country": M{"iso_code": "LV"}, "subdivisions": []any{M{"names": M{"en": "Riga"}}}}))
	m.Emit(observer.Result{
		Key:    observer.Key{Client: [4]byte{192, 0, 2, 10}, Port: 40000, Server: [4]byte{198, 51, 100, 1}},
		Prefix: "hello", Reception: "partial", SNI: "other"})
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	base := `address="198.51.100.1",`
	for _, want := range []string{
		`sni_analyzer_tcp_connections_total{` + base + `outcome="hello",provider="AS64500 Example Net",region="LV / Riga",source="client"} 1`,
		`sni_analyzer_tcp_connections_total{` + base + `outcome="no_hello",provider="AS64500 Example Net",region="LV / Riga",source="client"} 0`,
		`sni_analyzer_tcp_prefix_total{` + base + `provider="AS64500 Example Net",region="LV / Riga",result="hello",source="client"} 1`,
		`sni_analyzer_clienthello_total{` + base + `provider="AS64500 Example Net",region="LV / Riga",result="partial",source="client"} 1`,
		`sni_analyzer_clienthello_total{` + base + `provider="AS64500 Example Net",region="LV / Riga",result="complete",source="client"} 0`,
		`sni_analyzer_sni_total{` + base + `provider="AS64500 Example Net",region="LV / Riga",result="partial",source="client",target="other"} 1`,
		"sni_analyzer_capture_skipped_total 0\n",
		"# TYPE sni_analyzer_capture_skipped_created gauge",
		"# TYPE sni_analyzer_capture_tick_seconds gauge",
		"# TYPE sni_analyzer_capture_drops gauge",
		"# TYPE sni_analyzer_hello_pending gauge",
		"# TYPE process_resident_memory_bytes gauge",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if n := len(regexp.MustCompile(`(?m)^sni_analyzer_clienthello_total\{`).FindAllString(body, -1)); n != 5 {
		t.Errorf("clienthello series: %d", n)
	}
}

func TestUnknownLabelsAndGroupLimit(t *testing.T) {
	g := geo(t, M{}, M{})
	if got := g.classify([4]byte{1, 2, 3, 4}); got != (labels{"AS0 Unknown", "?? / Unknown"}) {
		t.Fatal(got)
	}
	g = geo(t, M{}, M{})
	for i := 0; i < maxGroups; i++ {
		g.groups[labels{strings.Repeat("x", 1+i%7), string(rune(0x4e00 + i))}] = true
	}
	if got := g.classify([4]byte{1, 2, 3, 4}); got != (labels{"Other", "Other"}) {
		t.Fatal(got)
	}
}

func TestCacheBounded(t *testing.T) {
	g := geo(t, M{}, M{})
	for i := 0; i < cacheSize+10; i++ {
		g.classify([4]byte{10, 0, byte(i >> 8), byte(i)})
	}
	if len(g.cache) != cacheSize || g.order.Len() != cacheSize {
		t.Fatal(len(g.cache))
	}
}

func TestPathLimit(t *testing.T) {
	m := New(geo(t, M{"autonomous_system_number": uint32(64500), "autonomous_system_organization": "Example Net"}, M{}))
	k := observer.Key{Client: [4]byte{192, 0, 2, 10}}
	m.Emit(observer.Result{Key: k, Reception: "complete", SNI: "example.org", Prefix: "hello"})
	p := observer.Progress{Key: k, Target: "example.org", Outcome: "stalled", Acked: 16384}
	m.Progress(p)
	for i := 0; i < maxDomainSeries; i++ {
		m.path.seen[string(rune(i))] = true
	}
	m.Progress(p)
	p.Outcome = "client_rst"
	m.Progress(p)
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, v := range []string{`region="?? / Unknown",source="client",target="example.org"} 2`, `acked="16384-20479"`, `asn="AS64500"`, `target="example.org"} 2`, "sni_analyzer_path_overflow_total 1"} {
		if !strings.Contains(w.Body.String(), v) {
			t.Error(v)
		}
	}
}

func TestFineAck(t *testing.T) {
	for n, want := range map[uint32]string{0: "0 B", 1: "1-1023 B", 1023: "1-1023 B", 1024: "1-<2 KiB", 20480: "20-<21 KiB", 65535: "63-<64 KiB", 65536: ">=64 KiB"} {
		if got := ackInterval(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
	m := New(geo(t, M{}, M{}))
	for _, n := range []uint32{20480, 21000, 21504} {
		m.Progress(observer.Progress{Target: "absent", Outcome: "client_rst", Acked: n})
	}
	m.Progress(observer.Progress{Target: "absent", Outcome: "short_acked", Acked: 21000})
	m.Progress(observer.Progress{Target: "absent", Outcome: "short_acked", Acked: 22000})
	if len(m.path.seen) != 3 {
		t.Fatal(len(m.path.seen))
	}
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, s := range []string{`ack_kib="20-<21 KiB",acked="20480+"`, `ack_kib="21-<22 KiB",acked="20480+"`} {
		if !strings.Contains(w.Body.String(), s) {
			t.Error(s)
		}
	}
}

func TestMonitoringSplit(t *testing.T) {
	m := New(geo(t, M{}, M{}))
	for _, bad := range []string{"::1", "10.0.0.0/8", "abc", "192.0.2.1,"} {
		if m.SetMonitoringIPs(bad) == nil {
			t.Fatal(bad)
		}
	}
	if err := m.SetMonitoringIPs("192.0.2.10, 192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	for i, src := range []string{"blackbox", "blackbox", "client"} {
		k := observer.Key{Client: [4]byte{192, 0, 2, byte(i + 10)}, Server: [4]byte{198, 51, 100, 1}}
		if m.source(k.Client) != src {
			t.Fatal(i)
		}
		m.Emit(observer.Result{Key: k, Prefix: "hello", Reception: "complete", SNI: "example.org"})
		m.Progress(observer.Progress{Key: k, Target: "example.org", Outcome: "short_acked"})
	}
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, family := range []string{"path", "sni", "clienthello", "tcp_prefix", "tcp_connections"} {
		for src, n := range map[string]string{"blackbox": "2", "client": "1"} {
			for _, suffix := range []string{"total", "created"} {
				value := n
				if suffix == "created" {
					value = "[0-9.e+]+"
				}
				if !regexp.MustCompile(`(?m)^sni_analyzer_` + family + "_" + suffix + `[{].*source="` + src + `".*} ` + value + "$").MatchString(w.Body.String()) {
					t.Fatal(family, src, suffix)
				}
			}
		}
	}
	if strings.Contains(w.Body.String(), "192.0.2.10") {
		t.Fatal("client IP exposed")
	}
}

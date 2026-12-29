package exporter

import (
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"beamdy/tls-observer/internal/mmdbtest"
	"beamdy/tls-observer/internal/observer"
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
		`beamdy_tcp_connections_total{` + base + `outcome="hello",provider="AS64500 Example Net",region="LV / Riga"} 1`,
		`beamdy_tcp_connections_total{` + base + `outcome="no_hello",provider="AS64500 Example Net",region="LV / Riga"} 0`,
		`beamdy_tcp_prefix_total{` + base + `provider="AS64500 Example Net",region="LV / Riga",result="hello"} 1`,
		`beamdy_clienthello_total{` + base + `provider="AS64500 Example Net",region="LV / Riga",result="partial"} 1`,
		`beamdy_clienthello_total{` + base + `provider="AS64500 Example Net",region="LV / Riga",result="complete"} 0`,
		`beamdy_sni_total{` + base + `provider="AS64500 Example Net",region="LV / Riga",result="partial",target="other"} 1`,
		"beamdy_capture_skipped_total 0\n",
		"# TYPE beamdy_capture_skipped_created gauge",
		"# TYPE beamdy_capture_tick_seconds gauge",
		"# TYPE beamdy_capture_drops gauge",
		"# TYPE beamdy_hello_pending gauge",
		"# TYPE process_resident_memory_bytes gauge",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if n := len(regexp.MustCompile(`(?m)^beamdy_clienthello_total\{`).FindAllString(body, -1)); n != 5 {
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

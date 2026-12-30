package exporter

import (
	"net/http/httptest"
	"sni_analyzer/tls-observer/internal/tlshello"
	"strings"
	"testing"
)

func TestFragmentLabels(t *testing.T) {
	m := New(geo(t, M{}, M{}))
	base := []string{"client", "192.0.2.1", "AS64500 Example", "Region"}
	f := tlshello.Fragment{Stage: "first", First: 1448, Expected: 1574, Received: 1448, Missing: 126}
	m.recordFragment(f, base, "example.org")
	for i := 0; i < maxFragmentSeries; i++ {
		m.fragments.seen[string(rune(i))] = true
	}
	m.recordFragment(f, base, "example.org")
	m.recordFragment(f, base, "another.org")
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, v := range []string{`expected="1574",first="1448",missing="126"`, `received="1448"`, `stage="first",target="example.org"} 2`, `sni_analyzer_fragment_events_total{source="client",stage="first"} 3`, "sni_analyzer_fragment_overflow_total 1"} {
		if !strings.Contains(w.Body.String(), v) {
			t.Error(v)
		}
	}
}

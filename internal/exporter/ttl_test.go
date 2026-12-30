package exporter

import (
	"encoding/binary"
	"net/http/httptest"
	"net/netip"
	"sni_analyzer/tls-observer/internal/observer"
	"strings"
	"testing"
	"time"
)

func TestTTLStats(t *testing.T) {
	m := New(geo(t, M{}, M{}))
	ip := netip.MustParseAddr("198.51.100.1")
	o := observer.New("", []netip.Addr{ip}, m.Emit, m.Skipped)
	o.TrackProgress(m.Progress)
	send := func(ttl, flags byte) {
		f := make([]byte, 54)
		f[12], f[14], f[23], f[46] = 8, 0x45, 6, 0x50
		f[22] = ttl
		f[47] = flags
		binary.BigEndian.PutUint16(f[16:], 40)
		copy(f[30:], ip.AsSlice())
		binary.BigEndian.PutUint16(f[36:], 443)
		o.Packet(f, 0)
	}
	send(51, 2)
	send(51, 2)
	send(62, 4)
	o.Expire(time.Minute)
	send(55, 2)
	send(55, 2)
	send(40, 4)
	o.Expire(time.Minute)
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, s := range []string{`delta="+11"`, `delta="-15"`, `sni_analyzer_rst_ttl_events_total{result="different",source="client"} 2`, `sni_analyzer_rst_ttl_overflow_total 0`} {
		if !strings.Contains(w.Body.String(), s) {
			t.Error(s)
		}
	}
}

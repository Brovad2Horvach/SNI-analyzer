package exporter

import (
	"encoding/binary"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"sni_analyzer/tls-observer/internal/mmdbtest"
	"sni_analyzer/tls-observer/internal/observer"
)

// address is the local IP; provider comes from the remote client.
func TestLabelsFromDirection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asn.mmdb")
	own := M{"autonomous_system_number": uint32(64500), "autonomous_system_organization": "Own"}
	eyeball := M{"autonomous_system_number": uint32(64501), "autonomous_system_organization": "Client"}
	if err := mmdbtest.WriteSplit(path, own, eyeball); err != nil {
		t.Fatal(err)
	}
	g, err := OpenGeo(path, path)
	if err != nil {
		t.Fatal(err)
	}
	m := New(g)
	local, client := [4]byte{10, 0, 0, 1}, [4]byte{203, 0, 113, 7}
	o := observer.New("example.org", []netip.Addr{netip.AddrFrom4(local)}, m.Emit, m.Skipped)
	send := func(src, dst [4]byte, sport, dport uint16, seq, ack uint32, flags byte) {
		f := make([]byte, 54)
		f[12], f[14], f[17], f[23], f[46], f[47] = 8, 0x45, 40, 6, 0x50, flags
		copy(f[26:], src[:])
		copy(f[30:], dst[:])
		binary.BigEndian.PutUint16(f[34:], sport)
		binary.BigEndian.PutUint16(f[36:], dport)
		binary.BigEndian.PutUint32(f[38:], seq)
		binary.BigEndian.PutUint32(f[42:], ack)
		o.Packet(f, 0)
	}
	session := func(from, to [4]byte, sport uint16) {
		send(from, to, sport, 443, 100, 0, 0x02)
		send(to, from, 443, sport, 500, 101, 0x12)
		send(from, to, sport, 443, 101, 501, 0x10)
	}
	session(local, client, 50000) // outgoing HTTPS
	session(client, local, 443)   // incoming, client port 443
	o.Expire(1 << 62)
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	want := `sni_analyzer_tcp_connections_total{address="10.0.0.1",outcome="no_hello",provider="AS64501 Client",region="?? / Unknown",source="client"} 1`
	if !strings.Contains(body, want) {
		t.Errorf("missing %s", want)
	}
	for _, bad := range []string{`address="203.0.113.7"`, "AS64500"} {
		if strings.Contains(body, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
}

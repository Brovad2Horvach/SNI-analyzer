//go:build linux

package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"sni_analyzer/tls-observer/internal/observer"
)

const (
	syn, synack, ack = 0x02, 0x12, 0x10
	clientISN        = 1000
	serverISN        = 5000
)

var client, server, stranger = [4]byte{192, 0, 2, 10}, [4]byte{198, 51, 100, 1}, [4]byte{198, 51, 100, 99}
var second = [4]byte{198, 51, 100, 2}

func u16(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }

func ext(kind int, body []byte) []byte {
	return bytes.Join([][]byte{u16(kind), u16(len(body)), body}, nil)
}

// hello returns one TLS record holding a ClientHello, total bytes long.
func hello(total int, sniLast bool) []byte {
	name := []byte("example.org")
	sni := ext(0, bytes.Join([][]byte{u16(len(name) + 3), {0}, u16(len(name)), name}, nil))
	head := bytes.Join([][]byte{{3, 3}, make([]byte, 32), {0, 0, 2, 0x13, 1, 1, 0}}, nil)
	pad := ext(21, make([]byte, total-5-4-len(head)-2-len(sni)-4))
	extensions := append(append([]byte{}, sni...), pad...)
	if sniLast {
		extensions = append(append([]byte{}, pad...), sni...)
	}
	body := bytes.Join([][]byte{head, u16(len(extensions)), extensions}, nil)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append(append([]byte{0x16, 3, 1}, u16(len(hs))...), hs...)
}

func frame(src, dst [4]byte, sport, dport int, seq, ackNo uint32, flags byte, payload []byte) []byte {
	f := make([]byte, 54+len(payload))
	f[12], f[14], f[22], f[23], f[46], f[47] = 8, 0x45, 64, 6, 0x50, flags
	copy(f[16:], u16(40+len(payload)))
	copy(f[26:], src[:])
	copy(f[30:], dst[:])
	copy(f[34:], u16(sport))
	copy(f[36:], u16(dport))
	binary.BigEndian.PutUint32(f[38:], seq)
	binary.BigEndian.PutUint32(f[42:], ackNo)
	copy(f[54:], payload)
	return f
}

type part struct {
	offset int
	data   []byte
}

// session is a handshake followed by client segments.
func session(dst [4]byte, parts ...part) [][]byte {
	out := [][]byte{
		frame(client, dst, 40000, 443, clientISN, 0, syn, nil),
		frame(dst, client, 443, 40000, serverISN, clientISN+1, synack, nil),
		frame(client, dst, 40000, 443, clientISN+1, serverISN+1, ack, nil),
	}
	for _, p := range parts {
		out = append(out, frame(client, dst, 40000, 443, uint32(clientISN+1+p.offset), serverISN+1, ack, p.data))
	}
	return out
}

// replay writes a pcap truncated at snap bytes and reads it back through libpcap.
func replay(t *testing.T, snap int, frames [][]byte) []observer.Result {
	t.Helper()
	le := binary.LittleEndian
	file := le.AppendUint32(nil, 0xa1b2c3d4)
	file = le.AppendUint16(le.AppendUint16(file, 2), 4)
	file = le.AppendUint32(le.AppendUint32(le.AppendUint32(le.AppendUint32(file, 0), 0), uint32(snap)), 1)
	for _, f := range frames {
		n := min(len(f), snap)
		file = le.AppendUint32(le.AppendUint32(file, 0), 0)
		file = le.AppendUint32(le.AppendUint32(file, uint32(n)), uint32(len(f)))
		file = append(file, f[:n]...)
	}
	path := filepath.Join(t.TempDir(), "t.pcap")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	filter, err := Filter("198.51.100.1,198.51.100.2")
	if err != nil {
		t.Fatal(err)
	}
	h, err := OpenOffline(path, filter)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	var results []observer.Result
	o := observer.New("example.org", []netip.Addr{netip.AddrFrom4(server), netip.AddrFrom4(second)}, func(r observer.Result) { results = append(results, r) }, func() {})
	for {
		f, err := h.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		o.Packet(f, 0)
	}
	o.Expire(1 << 62)
	return results
}

func TestClientHelloOffline(t *testing.T) {
	early, late := hello(1575, false), hello(1575, true)
	if len(early) != 1575 {
		t.Fatal(len(early))
	}
	first := part{0, early[:1448]}
	ackFrame := func(n int) []byte {
		return frame(server, client, 443, 40000, serverISN+1, uint32(clientISN+1+n), ack, nil)
	}
	for _, c := range []struct {
		name                   string
		snap                   int
		frames                 [][]byte
		prefix, reception, sni string
	}{
		{"1448of1575", 2048, append(session(server, first), ackFrame(1448)), "hello", "partial", "example.org"},
		{"1448of1575 late sni", 2048, session(server, part{0, late[:1448]}), "hello", "partial", "unknown"},
		{"1448of1575 server acked more", 2048, append(session(server, first), ackFrame(1575)), "hello", "unknown", "example.org"},
		{"1574of1575", 2048, session(server, part{0, early[:1574]}), "hello", "partial", "example.org"},
		{"1575of1575", 2048, session(server, part{0, early}), "hello", "complete", "example.org"},
		{"1575of1575 two segments", 2048, session(server, first, part{1448, early[1448:]}), "hello", "complete", "example.org"},
		{"1575of1575 reordered", 2048, session(server, part{1448, late[1448:]}, part{0, late[:1448]}), "hello", "complete", "example.org"},
		{"retransmits", 2048, session(server, first, first, first), "hello", "partial", "example.org"},
		{"overlap", 2048, session(server, first, part{1000, early[1000:]}), "hello", "complete", "example.org"},
		{"snaplen", 200, session(server, part{0, early}), "hello", "complete", "example.org"},
		{"snaplen late sni", 200, session(server, part{0, late}), "hello", "complete", "unknown"},
		{"snaplen cuts headers", 57, session(server, part{0, early}), "partial", "unknown", "unknown"},
		{"snaplen headers only", 54, session(server, part{0, early}), "no_payload", "unknown", "unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := replay(t, c.snap, c.frames)
			if len(got) != 1 || got[0].Prefix != c.prefix || got[0].Reception != c.reception || got[0].SNI != c.sni {
				t.Fatalf("got %+v, want %s/%s/%s", got, c.prefix, c.reception, c.sni)
			}
		})
	}
}

func TestFilterExcludesOtherHosts(t *testing.T) {
	if got := replay(t, 2048, session(stranger, part{0, hello(1575, false)})); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestFilterInput(t *testing.T) {
	got, err := Filter("192.0.2.1,192.0.2.2")
	if err != nil || got != "ip and tcp port 443 and (host 192.0.2.1 or host 192.0.2.2)" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", "::1", "192.0.2.1 or port 22", "192.0.2.1,"} {
		if _, err := Filter(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The outgoing request passes the BPF filter and must be rejected by the observer.
func TestDirectionOffline(t *testing.T) {
	data := hello(1575, false)
	outgoing := [][]byte{
		frame(server, stranger, 50000, 443, clientISN, 0, syn, nil),
		frame(stranger, server, 443, 50000, serverISN, clientISN+1, synack, nil),
		frame(server, stranger, 50000, 443, clientISN+1, serverISN+1, ack, data),
	}
	frames := append(outgoing, session(server, part{0, data})...)
	frames = append(frames, session(second, part{0, data})...)
	got := replay(t, 2048, frames)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for i, want := range [][4]byte{server, second} {
		if got[i].Key.Server != want || got[i].Key.Client != client || got[i].Reception != "complete" {
			t.Fatalf("got %+v", got[i])
		}
	}
}

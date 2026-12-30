package observer

import (
	"encoding/binary"
	"testing"
	"time"
)

func testHello() []byte {
	name := "example.org"
	ext := []byte{0, 0, 0, byte(len(name) + 5), 0, byte(len(name) + 3), 0, 0, byte(len(name))}
	ext = append(ext, name...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0, 0, byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, 0, 0, byte(len(body))}, body...)
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 1}, uint16(len(hs))), hs...)
}
func TestProgress(t *testing.T) {
	for _, want := range []string{"syn_only", "no_final_ack", "unacked", "stalled", "short_acked", "no_reply", "client_rst", "server_rst", "capture_gap", "acked_64k", "client_fin", "server_fin", "window_end"} {
		t.Run(want, func(t *testing.T) {
			var got []Progress
			n := 0
			o := New("", testLocal, func(r Result) {
				n++
				if r.SNI != "example.org" {
					t.Fatal(r)
				}
			}, func() { t.Fatal("skipped") })
			o.TrackProgress(func(p Progress) { got = append(got, p) })
			send := func(seq, a uint32, flags byte, in bool, b []byte, sec time.Duration) {
				o.Packet(packet(4000, seq, a, flags, in, b), sec*time.Second)
			}
			send(100, 0, syn, true, nil, 0)
			send(100, 0, syn, true, nil, 0)
			if want != "syn_only" {
				send(500, 101, syn|ack, false, nil, 0)
			}
			if want != "syn_only" && want != "no_final_ack" {
				send(101, 501, ack, true, testHello(), 0)
				if n != 1 || o.Tracking() != 1 {
					t.Fatal(n, o.Tracking())
				}
				switch want {
				case "client_rst", "server_rst":
					send(101, 501, rst, want == "client_rst", nil, 1)
				case "client_fin", "server_fin":
					send(101, 501, fin|ack, want == "client_fin", nil, 1)
				case "capture_gap":
					o.MarkLoss()
				case "window_end":
					send(501, 101, ack, false, make([]byte, 500), 29)
				case "acked_64k":
					for i := uint32(0); i < 65536; i += 32768 {
						send(501+i, 101, ack, false, make([]byte, 32768), 1)
						send(101, 501+i+32768, ack, true, nil, 2)
					}
				case "short_acked", "stalled", "unacked":
					b := make([]byte, 20000)
					send(501, 101, ack, false, b, 1)
					if want == "short_acked" {
						send(101, 20501, ack, true, nil, 2)
					}
					if want == "stalled" {
						send(101, 16885, ack, true, nil, 2)
					}
					send(501, 101, ack, false, b, 9)
					o.Expire(12 * time.Second)
					if want != "short_acked" && len(got) != 1 {
						t.Fatal(got)
					}
				}
			}
			o.Expire(30 * time.Second)
			o.Expire(time.Minute)
			if len(got) != 1 || got[0].Outcome != want || o.Tracking() != 0 {
				t.Fatal(got)
			}
			if want == "stalled" && got[0].Acked != 16384 {
				t.Fatal(got)
			}
		})
	}
}

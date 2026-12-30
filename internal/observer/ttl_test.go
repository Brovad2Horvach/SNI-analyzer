package observer

import (
	"testing"
	"time"
)

func TestInboundTTL(t *testing.T) {
	for _, c := range []struct {
		name        string
		last, reset byte
		want        string
	}{
		{"higher", 51, 62, "different"}, {"lower", 51, 40, "different"}, {"same", 51, 51, "same"}, {"route", 50, 62, "variable"}, {"early", 51, 62, "insufficient"}, {"out", 51, 62, ""}, {"loss", 51, 62, "capture_gap"}} {
		t.Run(c.name, func(t *testing.T) {
			var got []Progress
			o := New("", testLocal, func(Result) {}, func() {})
			o.TrackProgress(func(p Progress) { got = append(got, p) })
			send := func(seq, a uint32, flags, ttl byte, in bool, b []byte) {
				pkt := packet(4000, seq, a, flags, in, b)
				pkt[22] = ttl
				o.Packet(pkt, 0)
			}
			send(100, 0, syn, 51, true, nil)
			send(500, 101, syn|ack, 64, false, nil)
			if c.name != "early" {
				send(101, 501, ack, 51, true, testHello())
				send(101, 501, ack, c.last, true, nil)
			}
			if c.name == "loss" {
				o.MarkLoss()
			}
			send(101, 501, rst|ack, c.reset, c.name != "out", nil)
			send(101, 501, rst|ack, 12, c.name != "out", nil)
			o.Expire(time.Minute)
			if len(got) != 1 {
				t.Fatal(got)
			}
			p := got[0]
			v := p.TTLState
			if c.name == "out" {
				if v.Seen {
					t.Fatal(v)
				}
				return
			}
			if !v.Seen || v.Client != c.last || v.Reset != c.reset {
				t.Fatal(v)
			}
			if c.name == "loss" {
				if p.Outcome != "capture_gap" {
					t.Fatal(p)
				}
				return
			}
			if v.Result() != c.want {
				t.Fatal(v.Result())
			}
		})
	}
}

package observer

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestFragmentCoverage(t *testing.T) {
	for _, c := range []struct {
		name, stage                 string
		expected, received, missing int
	}{
		{"first", "first", 1574, 1448, 126}, {"later", "later", 1574, 1500, 74}, {"gap", "gap", 1574, 1522, 52}, {"full", "assembled", 1574, 1574, 0}, {"single", "single", 1574, 1574, 0}, {"split", "first", 1579, 1448, 131}, {"unknown", "undetermined", 0, 1448, 0}, {"loss", "", 0, 0, 0}, {"acked", "", 0, 0, 0}} {
		t.Run(c.name, func(t *testing.T) {
			o, got := collect()
			o.Packet(packet(4000, 100, 0, syn, true, nil), 0)
			o.Packet(packet(4000, 500, 101, syn|ack, false, nil), 0)
			b := make([]byte, 1574)
			copy(b, []byte{22, 3, 1, 6, 33, 1, 0, 6, 29, 3, 3})
			if c.name == "split" || c.name == "unknown" {
				cut := 60
				if c.name == "unknown" {
					cut = 1448
				}
				binary.BigEndian.PutUint16(b[3:], uint16(cut-5))
				h := binary.BigEndian.AppendUint16([]byte{22, 3, 1}, uint16(len(b)-cut))
				b = append(b[:cut:cut], append(h, b[cut:]...)...)
			}
			send := func(i, j int) { o.Packet(packet(4000, uint32(101+i), 501, ack, true, b[i:j]), 0) }
			if c.name == "single" {
				send(0, 1574)
			} else {
				send(0, 1448)
				send(0, 1448)
			}
			switch c.name {
			case "gap":
				send(1500, 1574)
			case "later":
				send(1448, 1500)
			case "full":
				send(1448, 1574)
			case "loss":
				o.MarkLoss()
			case "acked":
				o.Packet(packet(4000, 501, 1675, ack, false, nil), 0)
			}
			o.Expire(61 * time.Second)
			if len(*got) != 1 {
				t.Fatal(got)
			}
			f := (*got)[0].Fragment
			if f.Stage != c.stage || f.Expected != c.expected || f.Received != c.received || f.Missing != c.missing {
				t.Fatal(f)
			}
		})
	}
}

package tlshello

import (
	"encoding/binary"
	"testing"
)

func record(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{0x16, 3, 1}, uint16(len(b))), b...)
}

// A ClientHello split into two records at every position stays complete.
func TestTwoRecordsAtEverySplit(t *testing.T) {
	name := "example.org"
	ext := []byte{0, 0, 0, byte(len(name) + 5), 0, byte(len(name) + 3), 0, 0, byte(len(name))}
	ext = append(ext, name...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0, 0, byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, 0, 0, byte(len(body))}, body...)
	for cut := 1; cut < len(hs); cut++ {
		data := append(record(hs[:cut]), record(hs[cut:])...)
		var whole, short Message
		whole.Feed(0, data, len(data))
		short.Feed(0, data[:len(data)-1], len(data)-1)
		if whole.State() != "complete" || whole.SNI(name) != name || whole.SNI("") != name || whole.SNI("another.org") != "other" {
			t.Fatalf("cut %d: %s/%s", cut, whole.State(), whole.SNI(name))
		}
		if short.State() != "partial" {
			t.Fatalf("cut %d: short is %s", cut, short.State())
		}
	}
}

package tlshello

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// SNI returns the visible DNS name by default. A configured target enables legacy grouping.
func (m *Message) SNI(target string) string {
	if !m.recognized || m.buf == nil {
		return "unknown"
	}
	n := 0
	for n < min(m.Contiguous(), sampleLimit) && m.buf.has(n) {
		n++
	}
	return parseHello(handshake(m.buf.data[:n]), target)
}

// handshake strips record headers from consecutive handshake records.
func handshake(s []byte) []byte {
	var out []byte
	for pos := 0; pos+5 <= len(s) && s[pos] == 0x16 && s[pos+1] == 3; {
		n := int(binary.BigEndian.Uint16(s[pos+3:]))
		pos += 5
		out = append(out, s[pos:min(len(s), pos+n)]...)
		pos += n
	}
	return out
}

func parseHello(d []byte, target string) string {
	pos, end, failed := 0, len(d), false
	take := func(n int) []byte {
		if failed || pos+n > min(end, len(d)) {
			failed = true
			return nil
		}
		pos += n
		return d[pos-n : pos]
	}
	number := func(width int) int {
		v := 0
		for _, b := range take(width) {
			v = v<<8 | int(b)
		}
		return v
	}
	if kind := number(1); failed || kind != 1 {
		return "unknown"
	}
	end = 4 + number(3)
	take(34)
	take(number(1))
	take(number(2))
	take(number(1))
	if failed {
		return "unknown"
	}
	if pos == end {
		return "absent"
	}
	total := number(2)
	if failed || total != end-pos {
		return "unknown"
	}
	for pos < end {
		kind, size := number(2), number(2)
		ext := take(size)
		if failed {
			return "unknown"
		}
		if kind != 0 {
			continue
		}
		if size < 6 || int(binary.BigEndian.Uint16(ext)) != size-2 ||
			ext[2] != 0 || int(binary.BigEndian.Uint16(ext[3:])) != size-5 {
			return "unknown"
		}
		name := asciiLower(ext[5:])
		if target == "" {
			return dnsName(name)
		}
		if name == target {
			return target
		}
		return "other"
	}
	return "absent"
}

func asciiLower(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}

// Only publish DNS hostnames. Single labels could collide with reserved categories.
func dnsName(name string) string {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 || !strings.Contains(name, ".") {
		return "unknown"
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "unknown"
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "unknown"
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "unknown"
			}
		}
	}
	return name
}

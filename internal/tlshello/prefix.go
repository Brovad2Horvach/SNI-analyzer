// Package tlshello classifies the beginning of a client TCP stream.
package tlshello

import "encoding/binary"

const prefixLen = 11

// Prefix inspects the first 11 bytes of the stream. The first copy of a byte wins.
type Prefix struct {
	buf  [prefixLen]byte
	mask uint16
	seen bool
}

// Feed adds captured payload at a stream offset (negative offsets are clipped).
func (p *Prefix) Feed(offset int, data []byte) {
	if len(data) == 0 || offset+len(data) <= 0 {
		return
	}
	p.seen = true
	for i := max(offset, 0); i < min(offset+len(data), prefixLen); i++ {
		if p.mask&(1<<i) == 0 {
			p.buf[i] = data[i-offset]
			p.mask |= 1 << i
		}
	}
}

// Result is no_payload, other, hello or partial.
func (p *Prefix) Result() string {
	if !p.seen {
		return "no_payload"
	}
	has := func(m uint16) bool { return p.mask&m == m }
	b := &p.buf
	bad := func(i int, lo, hi byte) bool { return has(1<<i) && (b[i] < lo || b[i] > hi) }
	if bad(0, 22, 22) || bad(1, 3, 3) || bad(2, 0, 4) || bad(5, 1, 1) || bad(9, 3, 3) || bad(10, 0, 4) {
		return "other"
	}
	if n := binary.BigEndian.Uint16(b[3:5]); has(0x18) && (n < 6 || n > 16384) {
		return "other"
	}
	if has(0x1c0) && int(b[6])<<16|int(b[7])<<8|int(b[8]) < 41 {
		return "other"
	}
	if p.mask == 1<<prefixLen-1 {
		return "hello"
	}
	return "partial"
}

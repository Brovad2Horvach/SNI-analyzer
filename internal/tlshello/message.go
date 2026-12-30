package tlshello

import (
	"encoding/binary"
	"slices"
	"sort"
)

const (
	limit       = 131072 // wire bytes tracked per stream
	maxSegments = 64     // bound for coverage ranges and kept slices
	sampleLimit = 8192   // captured bytes kept per stream
)

type span struct{ a, b int }

type sampleBuf struct {
	data [sampleLimit]byte
	have [sampleLimit / 64]uint64
}

func (s *sampleBuf) has(i int) bool { return s.have[i/64]&(1<<(i%64)) != 0 }

// Message measures wire coverage of a ClientHello. Memory per value is bounded:
// one fixed buffer plus at most 2*(maxSegments+1) ranges.
type Message struct {
	first, expected int
	coverage        []span // merged wire ranges
	samples         []span // ranges of kept captured slices
	buf             *sampleBuf
	state           string
	recognized      bool
}

// State is no_payload, partial, complete, other or unknown.
func (m *Message) State() string {
	if m.state == "" {
		return "no_payload"
	}
	return m.state
}

// Recognized reports that a ClientHello handshake header was seen.
func (m *Message) Recognized() bool { return m.recognized }

// Terminal reports that further data cannot change the state.
func (m *Message) Terminal() bool {
	return m.state == "complete" || m.state == "other" || m.state == "unknown"
}

// Contiguous is the number of wire bytes covered without a gap from offset 0.
func (m *Message) Contiguous() int {
	if len(m.coverage) > 0 && m.coverage[0].a == 0 {
		return m.coverage[0].b
	}
	return 0
}

// Feed adds a segment: data is what was captured, length is what was on the wire.
// data is copied; the caller may reuse it.
func (m *Message) Feed(offset int, data []byte, length int) {
	if m.Terminal() || length <= 0 {
		return
	}
	if offset < 0 {
		length += offset
		data = data[min(-offset, len(data)):]
		offset = 0
	}
	if length <= 0 {
		return
	}
	m.state = "partial"
	if offset >= limit {
		return
	}
	end := min(offset+length, limit)
	if offset == 0 && m.first == 0 {
		m.first = end
	}
	m.cover(offset, end)
	if !m.sample(offset, data, end) || len(m.coverage) > maxSegments {
		m.state = "unknown"
		return
	}
	m.evaluate()
}

func (m *Message) cover(left, right int) {
	r := m.coverage
	i := sort.Search(len(r), func(i int) bool { return r[i].a >= left })
	if i > 0 && r[i-1].b >= left {
		i--
	}
	j := i
	for ; j < len(r) && r[j].a <= right; j++ {
		left, right = min(left, r[j].a), max(right, r[j].b)
	}
	m.coverage = slices.Replace(r, i, j, span{left, right})
}

func (m *Message) sample(offset int, data []byte, end int) bool {
	n := min(len(data), max(0, min(end, sampleLimit)-offset))
	if n == 0 {
		return true
	}
	for _, s := range m.samples {
		if s.a <= offset && offset+n <= s.b {
			return true
		}
	}
	if len(m.samples) >= maxSegments {
		return false
	}
	m.samples = append(m.samples, span{offset, offset + n})
	if m.buf == nil {
		m.buf = new(sampleBuf)
	}
	for k := 0; k < n; k++ {
		if i := offset + k; !m.buf.has(i) {
			m.buf.data[i] = data[k]
			m.buf.have[i/64] |= 1 << (i % 64)
		}
	}
	return true
}

func (m *Message) read(offset, n int) ([]byte, bool) {
	if m.buf == nil || offset+n > sampleLimit {
		return nil, false
	}
	for i := offset; i < offset+n; i++ {
		if !m.buf.has(i) {
			return nil, false
		}
	}
	return m.buf.data[offset : offset+n], true
}

// evaluate walks TLS record headers over the contiguous wire coverage.
func (m *Message) evaluate() {
	contiguous := m.Contiguous()
	if contiguous == 0 {
		return
	}
	pos, consumed := 0, 0
	header := make([]byte, 0, 6) // first handshake bytes, may span records
	for contiguous > pos {
		if contiguous < pos+5 {
			return
		}
		record, ok := m.read(pos, 5)
		if !ok {
			m.state = "unknown"
			return
		}
		size := int(binary.BigEndian.Uint16(record[3:]))
		if record[0] != 0x16 || record[1] != 3 || record[2] > 4 || size < 1 || size > 16384 {
			m.state = "other"
			return
		}
		pos += 5
		available := min(size, contiguous-pos)
		if take := min(6-len(header), available); take > 0 {
			part, ok := m.read(pos, take)
			if !ok {
				m.state = "unknown"
				return
			}
			header = append(header, part...)
		}
		if len(header) > 0 && header[0] != 1 {
			m.state = "other"
			return
		}
		if len(header) >= 6 {
			target := 4 + (int(header[1])<<16 | int(header[2])<<8 | int(header[3]))
			if target < 45 || header[4] != 3 || header[5] > 4 {
				m.state = "other"
				return
			}
			m.recognized = true
			if target > limit {
				m.state = "unknown"
				return
			}
			// Exact TCP offset only once the final TLS record header is known.
			if consumed+size >= target {
				m.expected = pos + target - consumed
			}
			if consumed+available >= target {
				m.state = "complete"
				return
			}
		}
		consumed += available
		pos += size
	}
	if contiguous == limit {
		m.state = "unknown"
	}
}

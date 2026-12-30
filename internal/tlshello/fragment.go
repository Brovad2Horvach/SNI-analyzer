package tlshello

// Fragment reports unique TCP payload bytes, including all observed TLS
// headers through the end of ClientHello. First is the first span at offset 0.
type Fragment struct {
	Stage                              string
	First, Expected, Received, Missing int
}

func (m *Message) Fragment() Fragment {
	if !m.recognized || (m.state != "partial" && m.state != "complete") {
		return Fragment{}
	}
	f := Fragment{First: m.first, Expected: m.expected}
	if m.state == "complete" {
		f.Received = m.expected
		f.Stage = "single"
		if m.first < m.expected {
			f.Stage = "assembled"
		}
		return f
	}
	f.Stage = "undetermined"
	if m.expected == 0 {
		f.Received = m.Contiguous()
		return f
	}
	// Ranges are merged and ordered. Exclude retransmissions and later messages.
	for _, r := range m.coverage {
		if r.a >= m.expected {
			break
		}
		f.Received += min(r.b, m.expected) - r.a
	}
	f.Missing = m.expected - f.Received
	switch {
	case f.Received > m.Contiguous():
		f.Stage = "gap"
	case f.Received == f.First:
		f.Stage = "first"
	default:
		f.Stage = "later"
	}
	return f
}

package observer

// TTL compares the first inbound reset with packets from the same direction.
// Freeze the baseline on reset, including during the ClientHello close grace.
type TTL struct {
	Client, Reset            uint8
	multiple, variable, Seen bool
}

func (t *TTL) observe(s segment) {
	if !s.inbound || t.Seen {
		return
	}
	if s.flags&rst != 0 {
		t.Seen = true
		t.Reset = s.ttl
		return
	}
	if s.ttl == 0 {
		return
	}
	if t.Client != 0 {
		t.multiple = true
		if t.Client != s.ttl {
			t.variable = true
		}
	}
	t.Client = s.ttl
}
func (t TTL) Result() string {
	if !t.multiple || t.Reset == 0 {
		return "insufficient"
	}
	if t.variable {
		return "variable"
	}
	if t.Client == t.Reset {
		return "same"
	}
	return "different"
}

package observer

import "time"

// Progress reports a transport observation, never a TLS or HTTP verdict.
type Progress struct {
	TTLState        TTL
	Key             Key
	Target, Outcome string
	Acked           uint32
}

const (
	maxTracked = 8192
	goal       = 64 * 1024
	stallAfter = 10 * time.Second
	watchFor   = 30 * time.Second
)

// After classification, retain no packet data or client stream buffer.
type progress struct {
	ttl                                 TTL
	target                              string
	clientBase, serverBase, sent, acked uint32
	deadline, waitingSince              time.Duration
	loss                                bool
}

func (o *Observer) TrackProgress(report func(Progress)) {
	o.report = report
	o.tracked = make(map[Key]*progress)
}

func (o *Observer) Tracking() int { return len(o.tracked) }

func (o *Observer) follow(k Key, f *flow, r Result, now time.Duration) {
	if o.report == nil {
		return
	}
	if f.loss {
		o.report(Progress{f.ttl, k, r.SNI, "capture_gap", 0})
		return
	}
	if r.Reception != "complete" {
		o.report(Progress{f.ttl, k, r.SNI, r.Reception, 0})
		return
	}
	if len(o.tracked) >= maxTracked {
		o.report(Progress{f.ttl, k, r.SNI, "capacity", 0})
		return
	}
	o.tracked[k] = &progress{ttl: f.ttl, target: r.SNI, clientBase: f.base, serverBase: f.serverAck, deadline: now + watchFor}
}

func (o *Observer) endProgress(k Key, p *progress, reason string) {
	delete(o.tracked, k)
	if p.loss {
		reason = "capture_gap"
	}
	o.report(Progress{p.ttl, k, p.target, reason, p.acked})
}

func (o *Observer) expireProgress(k Key, p *progress, now time.Duration) bool {
	if p.sent > p.acked && now-p.waitingSince >= stallAfter {
		reason := "stalled"
		if p.acked == 0 {
			reason = "unacked"
		}
		o.endProgress(k, p, reason)
		return true
	}
	if now >= p.deadline {
		reason := "short_acked"
		if p.sent == 0 {
			reason = "no_reply"
		} else if p.sent > p.acked {
			reason = "window_end"
		}
		o.endProgress(k, p, reason)
		return true
	}
	return false
}

func (o *Observer) advance(s segment, p *progress, now time.Duration) {
	if o.expireProgress(s.key, p, now) {
		return
	}
	p.ttl.observe(s)
	if s.flags&rst != 0 {
		reason := "server_rst"
		if s.inbound {
			reason = "client_rst"
		}
		o.endProgress(s.key, p, reason)
		return
	}
	if !s.inbound && s.wireLen > 0 {
		// Relative sequence numbers use modular arithmetic, including wrap-around.
		end := s.seq - p.serverBase + uint32(s.wireLen)
		if end < 1<<31 && end > p.sent {
			if p.sent == p.acked {
				p.waitingSince = now
			}
			p.sent = end
		}
	}
	if s.inbound && s.flags&ack != 0 {
		a := s.ack - p.serverBase
		if a < 1<<31 && a > p.acked {
			if a > p.sent {
				p.loss = true
			} else {
				p.acked = a
				p.waitingSince = now
			}
		}
	}
	if p.acked >= goal {
		o.endProgress(s.key, p, "acked_64k")
		return
	}
	if s.flags&fin != 0 {
		reason := "server_fin"
		if s.inbound {
			reason = "client_fin"
		}
		o.endProgress(s.key, p, reason)
	}
}

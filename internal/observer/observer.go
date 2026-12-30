// Package observer tracks incoming TCP flows to local addresses on port 443.
// An Observer is not safe for concurrent use.
package observer

import (
	"encoding/binary"
	"net/netip"
	"time"

	"sni_analyzer/tls-observer/internal/tlshello"
)

const (
	MaxFlows   = 8192
	window     = 60 * time.Second
	closeGrace = 2 * time.Second

	fin, syn, rst, ack = 0x01, 0x02, 0x04, 0x10
)

// Key identifies a flow by client address and port and server address.
type Key struct {
	Client [4]byte
	Port   uint16
	Server [4]byte
}

// Result is reported once for every established flow.
type Result struct {
	Fragment               tlshello.Fragment
	Key                    Key
	Prefix, Reception, SNI string
}

type segment struct {
	ttl      byte
	key      Key
	inbound  bool
	seq, ack uint32
	flags    byte
	payload  []byte // captured, possibly shorter than wireLen
	wireLen  int
}

// decode accepts only the two directions of an incoming connection:
// remote -> local:443 (inbound) and local:443 -> remote. A local address is one
// listed in local; traffic between two local addresses is rejected.
func decode(f []byte, local map[[4]byte]bool) (s segment, ok bool) {
	if len(f) < 54 || f[12] != 8 || f[13] != 0 || f[23] != 6 {
		return s, false
	}
	tcp := 14 + int(f[14]&15)*4
	if len(f) < tcp+20 || binary.BigEndian.Uint16(f[20:])&0x3fff != 0 {
		return s, false
	}
	sport := binary.BigEndian.Uint16(f[tcp:])
	dport := binary.BigEndian.Uint16(f[tcp+2:])
	s.ttl = f[22]
	s.seq = binary.BigEndian.Uint32(f[tcp+4:])
	s.ack = binary.BigEndian.Uint32(f[tcp+8:])
	s.flags = f[tcp+13]
	src, dst := [4]byte(f[26:30]), [4]byte(f[30:34])
	switch {
	case dport == 443 && local[dst] && !local[src]:
		// The client port may be 443 too: the addresses decide the direction.
		s.inbound = true
		s.key = Key{src, sport, dst}
	case sport == 443 && local[src] && !local[dst]:
		s.key = Key{dst, dport, src}
	default:
		return s, false
	}
	start := tcp + int(f[tcp+12]>>4)*4
	ipEnd := 14 + int(binary.BigEndian.Uint16(f[16:]))
	if end := min(len(f), ipEnd); start < end {
		s.payload = f[start:end]
	}
	s.wireLen = ipEnd - start
	return s, true
}

type flow struct {
	ttl                          TTL
	base, serverAck, acked       uint32
	hasServerAck                 bool
	established, loss, clientFin bool
	deadline                     time.Duration
	prefix                       tlshello.Prefix
	message                      tlshello.Message
}

func (f *flow) reception() string {
	state := f.message.State()
	if (state == "partial" || state == "no_payload") && (f.loss || int(f.acked) > f.message.Contiguous()) {
		return "unknown"
	}
	if state == "partial" && !f.message.Recognized() {
		return "unknown"
	}
	return state
}

// Observer holds at most MaxFlows flows.
type Observer struct {
	tracked map[Key]*progress
	report  func(Progress)
	flows   map[Key]*flow
	local   map[[4]byte]bool
	target  string
	emit    func(Result)
	skipped func()
}

// New creates an Observer. target is the lower-case ASCII domain to match,
// local holds the server's own IPv4 addresses.
func New(target string, local []netip.Addr, emit func(Result), skipped func()) *Observer {
	set := make(map[[4]byte]bool, len(local))
	for _, a := range local {
		set[a.As4()] = true
	}
	return &Observer{flows: map[Key]*flow{}, local: set, target: target, emit: emit, skipped: skipped}
}

func (o *Observer) finish(k Key, now time.Duration) {
	f := o.flows[k]
	delete(o.flows, k)
	if f.established {
		r := Result{Key: k, Prefix: f.prefix.Result(), Reception: f.reception(), SNI: f.message.SNI(o.target)}
		if !f.loss && (r.Reception == "partial" || r.Reception == "complete") {
			r.Fragment = f.message.Fragment()
		}
		o.emit(r)
		o.follow(k, f, r, now)
	} else if o.report != nil {
		reason := "syn_only"
		if f.hasServerAck {
			reason = "no_final_ack"
		}
		if f.loss {
			reason = "capture_gap"
		}
		o.report(Progress{f.ttl, k, "unknown", reason, 0})
	}
}

// Expire finishes flows past their deadline and returns the number still pending.
func (o *Observer) Expire(now time.Duration) (pending int) {
	for k, p := range o.tracked {
		o.expireProgress(k, p, now)
	}
	for k, f := range o.flows {
		if f.deadline <= now {
			o.finish(k, now)
		} else if f.established {
			pending++
		}
	}
	return pending
}

// MarkLoss records that the sensor dropped packets while these flows were open.
func (o *Observer) MarkLoss() {
	for _, p := range o.tracked {
		p.loss = true
	}
	for _, f := range o.flows {
		f.loss = true
	}
}

// Packet processes one Ethernet frame. The frame is not retained.
func (o *Observer) Packet(frame []byte, now time.Duration) {
	s, ok := decode(frame, o.local)
	if !ok {
		return
	}
	if s.inbound && s.flags&(syn|ack) == syn {
		if p := o.tracked[s.key]; p != nil {
			if p.clientBase == s.seq+1 {
				return
			}
			o.endProgress(s.key, p, "reused")
		}
		o.open(s, now)
		return
	}
	f := o.flows[s.key]
	if f == nil {
		if p := o.tracked[s.key]; p != nil {
			o.advance(s, p, now)
		}
		return
	}
	if s.inbound {
		f.ttl.observe(s)
		if o.client(f, s, now) {
			if p := o.tracked[s.key]; p != nil && s.flags&(fin|rst) != 0 {
				o.advance(s, p, now)
			}
			return
		}
	} else {
		server(f, s)
	}
	if s.flags&(fin|rst) != 0 {
		if s.inbound && s.flags&fin != 0 {
			f.clientFin = true
		}
		f.deadline = min(f.deadline, now+closeGrace)
	}
}

func (o *Observer) open(s segment, now time.Duration) {
	f := o.flows[s.key]
	if f != nil && f.base != s.seq+1 {
		o.finish(s.key, now)
		f = nil
	}
	if f == nil {
		if len(o.flows) >= MaxFlows {
			o.skipped()
			return
		}
		o.flows[s.key] = &flow{base: s.seq + 1, deadline: now + window}
	}
	o.flows[s.key].ttl.observe(s)
}

func (o *Observer) client(f *flow, s segment, now time.Duration) (finished bool) {
	if !f.established && s.flags&(ack|rst) == ack && f.hasServerAck && s.ack == f.serverAck {
		f.established = true
		f.deadline = now + window
	}
	if !f.established {
		return false
	}
	offset := int(int32(s.seq - f.base))
	f.prefix.Feed(offset, s.payload)
	f.message.Feed(offset, s.payload, s.wireLen)
	if f.message.Terminal() {
		o.finish(s.key, now)
		return true
	}
	return false
}

func server(f *flow, s segment) {
	if s.flags&(syn|ack) == syn|ack && s.ack == f.base {
		f.serverAck, f.hasServerAck = s.seq+1, true
	}
	if f.established && s.flags&ack != 0 {
		// A FIN consumes a sequence number, so ignore ACKs after the client FIN.
		if seen := s.ack - f.base; seen < 1<<31 && !f.clientFin {
			f.acked = max(f.acked, seen)
		}
	}
}

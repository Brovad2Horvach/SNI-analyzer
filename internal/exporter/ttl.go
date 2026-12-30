package exporter

import (
	"sni_analyzer/tls-observer/internal/observer"
	"strconv"
	"strings"
)

const maxTTLSeries = 2048

func (m *Metrics) observeTTL(p observer.Progress, asn, provider string) {
	t := p.TTLState
	result := t.Result()
	if p.Outcome == "capture_gap" {
		result = "capture_gap"
	}
	m.ttlEvents.with(m.source(p.Key.Client), result).Inc()
	if strings.Contains(p.Target, ".") && !m.domains[p.Target] {
		m.ttlOverflow.with().Inc()
		return
	}
	phase, volume := "early", ""
	if p.Outcome == "client_rst" {
		phase = "post_hello"
		volume = ackInterval(p.Acked)
	}
	if result == "capture_gap" {
		phase = "unknown"
	}
	delta := "n/a"
	if result == "different" || result == "same" {
		n := int(t.Reset) - int(t.Client)
		delta = strconv.Itoa(n)
		if n > 0 {
			delta = "+" + delta
		}
	}
	v := []string{m.source(p.Key.Client), p.Target, provider, asn, phase, result, strconv.Itoa(int(t.Client)), strconv.Itoa(int(t.Reset)), delta, volume}
	if len(m.ttl.seen) >= maxTTLSeries && !m.ttl.seen[strings.Join(v, "\x00")] {
		m.ttlOverflow.with().Inc()
		return
	}
	m.ttl.with(v...).Inc()
}

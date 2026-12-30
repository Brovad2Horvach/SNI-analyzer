package exporter

import (
	"sni_analyzer/tls-observer/internal/tlshello"
	"strconv"
	"strings"
)

const maxFragmentSeries = 2048

func (m *Metrics) recordFragment(f tlshello.Fragment, base []string, name string) {
	if f.Stage == "" {
		return
	}
	m.fragmentEvents.with(base[0], f.Stage).Inc()
	if f.Stage == "single" || f.Stage == "assembled" {
		return
	}
	expected, missing := "n/a", "n/a"
	if f.Expected > 0 {
		expected = strconv.Itoa(f.Expected)
		missing = strconv.Itoa(f.Missing)
	}
	v := []string{base[0], base[1], base[2], base[3], name, f.Stage, expected, strconv.Itoa(f.Received), missing, strconv.Itoa(f.First)}
	if len(m.fragments.seen) >= maxFragmentSeries && !m.fragments.seen[strings.Join(v, "\x00")] {
		m.fragmentOverflow.with().Inc()
		return
	}
	m.fragments.with(v...).Inc()
}

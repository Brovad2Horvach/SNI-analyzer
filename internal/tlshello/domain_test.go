package tlshello

import (
	"strings"
	"testing"
)

func TestDNSLabels(t *testing.T) {
	for in, want := range map[string]string{"Foo.Example.": "foo.example", "xn--bcher-kva.org": "xn--bcher-kva.org", "127.0.0.1": "unknown", "a..com": "unknown", "x-.org": "unknown", "a/b.com": "unknown", "absent": "unknown", strings.Repeat("a", 64) + ".org": "unknown"} {
		if got := dnsName(asciiLower([]byte(in))); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

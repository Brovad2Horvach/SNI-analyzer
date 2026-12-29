// Package mmdbtest writes tiny MMDB files that answer every IPv4 address with one record.
package mmdbtest

import (
	"os"
	"sort"
)

// M is an MMDB map.
type M = map[string]any

func encode(v any) []byte {
	head := func(kind, size int) []byte {
		field, extra := size, []byte{}
		if size >= 29 {
			if size > 284 {
				panic("value too large for test encoder")
			}
			field, extra = 29, []byte{byte(size - 29)}
		}
		if kind > 7 {
			return append([]byte{byte(field), byte(kind - 7)}, extra...)
		}
		return append([]byte{byte(kind<<5 | field)}, extra...)
	}
	switch v := v.(type) {
	case string:
		return append(head(2, len(v)), v...)
	case uint16:
		return append(head(5, 2), byte(v>>8), byte(v))
	case uint32:
		return append(head(6, 4), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	case []any:
		out := head(11, len(v))
		for _, x := range v {
			out = append(out, encode(x)...)
		}
		return out
	case M:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := head(7, len(v))
		for _, k := range keys {
			out = append(append(out, encode(k)...), encode(v[k])...)
		}
		return out
	}
	panic("unsupported type")
}

// Write creates an MMDB file whose single tree node points both ways at record.
func Write(path string, record M) error { return WriteSplit(path, record, record) }

// WriteSplit answers with low for 0.0.0.0/1 and with high for 128.0.0.0/1.
func WriteSplit(path string, low, high M) error {
	first := encode(low)
	// A record value is node_count(1) + 16 + data offset.
	second := 17 + len(first)
	out := []byte{0, 0, 17, 0, byte(second >> 8), byte(second)}
	out = append(out, make([]byte, 16)...)
	out = append(append(out, first...), encode(high)...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...)
	out = append(out, encode(M{
		"node_count": uint32(1), "record_size": uint16(24), "ip_version": uint16(4),
		"binary_format_major_version": uint16(2), "binary_format_minor_version": uint16(0),
		"database_type": "Test", "languages": []any{"en"}, "description": M{"en": "test"},
		"build_epoch": uint32(1),
	})...)
	return os.WriteFile(path, out, 0o644)
}

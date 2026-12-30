package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sni_analyzer/tls-observer/internal/exporter"
	"sni_analyzer/tls-observer/internal/observer"
	"syscall"
	"time"
)

func main() {
	dir := os.Getenv("GEO_DIR")
	if dir == "" {
		dir = "/var/lib/sni_analyzer-geo"
	}
	geo, e := exporter.OpenGeo(filepath.Join(dir, "asn.mmdb"), filepath.Join(dir, "city.mmdb"))
	if e != nil {
		panic(e)
	}
	m := exporter.New(geo)
	counts := map[string]int{}
	obs := observer.New("example.org", []netip.Addr{netip.MustParseAddr("192.0.2.1")}, func(r observer.Result) { counts[r.Reception+"/"+r.SNI]++; m.Emit(r) }, m.Skipped)
	obs.TrackProgress(m.Progress)
	buf, e := os.ReadFile("frames")
	if e != nil {
		panic(e)
	}
	var frames [][]byte
	for len(buf) > 0 {
		if len(buf) < 2 {
			panic("truncated frame length")
		}
		n := int(binary.BigEndian.Uint16(buf))
		if n > len(buf)-2 {
			panic("truncated frame")
		}
		frames = append(frames, buf[2:2+n])
		buf = buf[2+n:]
	}
	var usage syscall.Rusage
	cpu := func() float64 {
		syscall.Getrusage(0, &usage)
		return float64(usage.Utime.Sec+usage.Stime.Sec) + float64(usage.Utime.Usec+usage.Stime.Usec)/1e6
	}
	start := time.Now()
	before := cpu()
	for i := 0; i < 80; i++ {
		now := time.Duration(i) * time.Minute * 2
		for _, f := range frames {
			obs.Packet(f, now)
		}
		obs.Expire(now + 61*time.Second)
	}
	fmt.Println("Go", time.Since(start).Seconds(), cpu()-before, usage.Maxrss, counts)
}

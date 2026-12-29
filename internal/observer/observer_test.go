package observer

import (
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestGoldenAgainstPython(t *testing.T) {
	file, err := os.Open("../../testdata/golden.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	var traces []struct {
		Seed, Loss int
		Expire     bool
		Events     [][]any
		Frames     [][]byte
	}
	if err := json.NewDecoder(gz).Decode(&traces); err != nil {
		t.Fatal(err)
	}
	if len(traces) != 4000 {
		t.Fatalf("got %d traces", len(traces))
	}
	seen := map[string]int{}
	for _, tr := range traces {
		step := 0
		var got, want [][4]any
		o := New("example.org", testLocal, func(r Result) {
			got = append(got, [4]any{step, r.Prefix, r.Reception, r.SNI})
			seen[r.Reception]++
		}, func() {})
		for i, f := range tr.Frames {
			step = i
			if i == tr.Loss {
				o.MarkLoss()
			}
			now := time.Duration(i) * 500 * time.Millisecond
			o.Packet(f, now)
			if tr.Expire {
				o.Expire(now)
			}
		}
		step = len(tr.Frames)
		o.Expire(math.MaxInt64)
		for _, e := range tr.Events {
			want = append(want, [4]any{int(e[0].(float64)), e[1], e[2], e[3]})
		}
		if !slices.Equal(got, want) {
			t.Fatalf("seed %d: got %v want %v", tr.Seed, got, want)
		}
	}
	for _, s := range []string{"complete", "partial", "no_payload", "other", "unknown"} {
		if seen[s] == 0 {
			t.Errorf("golden set never produces %s", s)
		}
	}
}

func packet(port uint16, seq, ack uint32, flags byte, inbound bool, payload []byte) []byte {
	f := make([]byte, 54+len(payload))
	f[12], f[14], f[23], f[46] = 8, 0x45, 6, 0x50
	binary.BigEndian.PutUint16(f[16:], uint16(40+len(payload)))
	client, server := f[26:30], f[30:34]
	sport, dport := port, uint16(443)
	if !inbound {
		client, server, sport, dport = server, client, dport, sport
	}
	copy(client, []byte{192, 0, 2, 10})
	copy(server, []byte{198, 51, 100, 1})
	binary.BigEndian.PutUint16(f[34:], sport)
	binary.BigEndian.PutUint16(f[36:], dport)
	binary.BigEndian.PutUint32(f[38:], seq)
	binary.BigEndian.PutUint32(f[42:], ack)
	f[47] = flags
	copy(f[54:], payload)
	return f
}

func TestFlowLimitAndBoundedMemory(t *testing.T) {
	skipped, emitted := 0, 0
	o := New("example.org", testLocal, func(Result) { emitted++ }, func() { skipped++ })
	// One ClientHello-like record that never completes, sent to every flow.
	data := make([]byte, 1448)
	copy(data, []byte{0x16, 3, 1, 0x40, 0, 1, 0, 0x3f, 0xfc, 3, 3})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < MaxFlows+100; i++ {
		port := uint16(1024 + i)
		o.Packet(packet(port, 100, 0, syn, true, nil), 0)
		o.Packet(packet(port, 500, 101, syn|ack, false, nil), 0)
		for _, offset := range []uint32{0, 1448, 2896, 4344, 5792, 7240} {
			segment := data
			if offset > 0 {
				segment = make([]byte, 1448)
			}
			o.Packet(packet(port, 101+offset, 501, ack, true, segment), 0)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	mib := (after.HeapAlloc - before.HeapAlloc) >> 20
	t.Logf("%d flows with full sample buffers: %d MiB", len(o.flows), mib)
	if len(o.flows) != MaxFlows || skipped != 100 || mib > 128 {
		t.Fatalf("flows=%d skipped=%d heap=%dMiB", len(o.flows), skipped, mib)
	}
	if pending := o.Expire(time.Second); pending != MaxFlows {
		t.Fatalf("pending=%d", pending)
	}
	o.Expire(61 * time.Second)
	if len(o.flows) != 0 || emitted != MaxFlows {
		t.Fatalf("flows=%d emitted=%d", len(o.flows), emitted)
	}
}

func FuzzPacket(f *testing.F) {
	f.Add(packet(40000, 101, 501, ack, true, []byte{0x16, 3, 1, 0, 50, 1, 0, 0, 46, 3, 3}), uint32(0))
	f.Fuzz(func(t *testing.T, raw []byte, offset uint32) {
		o := New("example.org", testLocal, func(Result) {}, func() {})
		o.Packet(packet(40000, 100, 0, syn, true, nil), 0)
		o.Packet(packet(40000, 500, 101, syn|ack, false, nil), 0)
		o.Packet(packet(40000, 101, 501, ack, true, nil), 0)
		o.Packet(raw, 0)
		if len(raw) < 1400 {
			o.Packet(packet(40000, 101+offset%9000, 501, ack, true, raw), 0)
		}
		o.Expire(math.MaxInt64)
	})
}

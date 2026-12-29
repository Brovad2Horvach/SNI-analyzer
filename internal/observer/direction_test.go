package observer

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

var (
	localA, localB = [4]byte{198, 51, 100, 1}, [4]byte{198, 51, 100, 2}
	remote, other  = [4]byte{192, 0, 2, 10}, [4]byte{203, 0, 113, 7}
	testLocal      = []netip.Addr{netip.AddrFrom4(localA), netip.AddrFrom4(localB)}
)

type end struct {
	ip   [4]byte
	port uint16
}

func between(from, to end, seq, ackNo uint32, flags byte, payload []byte) []byte {
	f := packet(1, seq, ackNo, flags, true, payload)
	copy(f[26:], from.ip[:])
	copy(f[30:], to.ip[:])
	binary.BigEndian.PutUint16(f[34:], from.port)
	binary.BigEndian.PutUint16(f[36:], to.port)
	return f
}

// A complete 50-byte ClientHello record.
func smallHello() []byte {
	b := make([]byte, 50)
	copy(b, []byte{0x16, 3, 1, 0, 45, 1, 0, 0, 41, 3, 3})
	return b
}

func converse(o *Observer, client, server end) {
	o.Packet(between(client, server, 100, 0, syn, nil), 0)
	o.Packet(between(server, client, 500, 101, syn|ack, nil), 0)
	o.Packet(between(client, server, 101, 501, ack, nil), 0)
	o.Packet(between(client, server, 101, 501, ack, smallHello()), 0)
}

func collect() (*Observer, *[]Result) {
	results := &[]Result{}
	return New("example.org", testLocal, func(r Result) { *results = append(*results, r) }, func() {}), results
}

func TestIncomingOnBothLocalAddresses(t *testing.T) {
	for _, local := range [][4]byte{localA, localB} {
		for _, port := range []uint16{40000, 443} {
			o, got := collect()
			converse(o, end{remote, port}, end{local, 443})
			want := Key{remote, port, local}
			if len(*got) != 1 || (*got)[0].Key != want || (*got)[0].Reception != "complete" {
				t.Fatalf("local %v port %d: %+v", local, port, *got)
			}
		}
	}
}

func TestIgnoredConnections(t *testing.T) {
	for name, c := range map[string][2]end{
		"outgoing https":                  {{localA, 50000}, {remote, 443}},
		"outgoing from second address":    {{localB, 50000}, {remote, 443}},
		"outgoing with source port 443":   {{localA, 443}, {remote, 443}},
		"between own addresses":           {{localA, 50000}, {localB, 443}},
		"between own, both ports 443":     {{localA, 443}, {localB, 443}},
		"same own address":                {{localA, 50000}, {localA, 443}},
		"foreign addresses":               {{remote, 50000}, {other, 443}},
		"incoming to another port":        {{remote, 50000}, {localA, 8443}},
		"incoming from 443 to other port": {{remote, 443}, {localA, 8443}},
	} {
		o, got := collect()
		converse(o, c[0], c[1])
		if len(o.flows) != 0 {
			t.Errorf("%s: flow created", name)
		}
		o.Expire(time.Hour)
		if len(*got) != 0 {
			t.Errorf("%s: %+v", name, *got)
		}
	}
}

func TestOnlyInitialSynCreatesFlow(t *testing.T) {
	o, _ := collect()
	client, server := end{remote, 443}, end{localA, 443}
	for _, flags := range []byte{syn | ack, ack, fin | ack, rst} {
		o.Packet(between(client, server, 100, 1, flags, nil), 0)
		o.Packet(between(server, client, 500, 101, flags, nil), 0)
	}
	o.Packet(between(server, client, 500, 0, syn, nil), 0) // SYN sent by the server
	if len(o.flows) != 0 {
		t.Fatal(o.flows)
	}
}

func TestRepeatedSyn(t *testing.T) {
	for _, port := range []uint16{40000, 443} {
		o, got := collect()
		client, server := end{remote, port}, end{localA, 443}
		key := Key{remote, port, localA}
		o.Packet(between(client, server, 100, 0, syn, nil), 0)
		first := o.flows[key]
		o.Packet(between(client, server, 100, 0, syn, nil), time.Second)
		o.Packet(between(server, client, 500, 101, syn|ack, nil), time.Second)
		o.Packet(between(client, server, 101, 501, ack, nil), time.Second)
		o.Packet(between(client, server, 100, 0, syn, nil), 2*time.Second)
		if len(o.flows) != 1 || o.flows[key] != first || !first.established || len(*got) != 0 {
			t.Fatal("repeated SYN changed the flow")
		}
		o.Packet(between(client, server, 900, 0, syn, nil), 3*time.Second) // new ISN
		if len(*got) != 1 || o.flows[key].base != 901 {
			t.Fatalf("new ISN: %+v", *got)
		}
	}
}

func TestReturnPackets(t *testing.T) {
	for _, local := range [][4]byte{localA, localB} {
		for _, flags := range []byte{fin | ack, rst, rst | ack} {
			o, _ := collect()
			client, server := end{remote, 443}, end{local, 443}
			o.Packet(between(client, server, 100, 0, syn, nil), 0)
			o.Packet(between(server, client, 500, 101, syn|ack, nil), 0)
			o.Packet(between(client, server, 101, 501, ack, nil), 0)
			o.Packet(between(server, client, 501, 111, ack, nil), 0)
			f := o.flows[Key{remote, 443, local}]
			if !f.established || f.acked != 10 {
				t.Fatalf("SYN-ACK/ACK ignored: %+v", f)
			}
			o.Packet(between(server, client, 501, 111, flags, nil), time.Second)
			if f.deadline != time.Second+closeGrace {
				t.Fatalf("flags %#x ignored", flags)
			}
		}
	}
}

//go:build linux

// Package capture is a minimal passive libpcap binding.
package capture

/*
#cgo LDFLAGS: -lpcap
#include <stdlib.h>
#include <poll.h>
#include <pcap/pcap.h>

static int apply_filter(pcap_t *p, const char *expr) {
	struct bpf_program prog;
	if (pcap_compile(p, &prog, expr, 1, PCAP_NETMASK_UNKNOWN)) return -1;
	int rc = pcap_setfilter(p, &prog);
	pcap_freecode(&prog);
	return rc;
}
static void wait_readable(pcap_t *p, int ms) {
	struct pollfd fd = { pcap_get_selectable_fd(p), POLLIN, 0 };
	poll(&fd, 1, ms);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"unsafe"
)

const snaplen = 2048

// Handle is a live or offline capture source.
type Handle struct{ p *C.pcap_t }

// ParseAddresses parses a comma-separated IPv4 list.
func ParseAddresses(list string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range strings.Split(list, ",") {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("ADDRESSES: invalid IPv4 address %q", s)
		}
		out = append(out, a)
	}
	return out, nil
}

// Filter builds the BPF expression from a comma-separated IPv4 list.
// It only narrows the capture; the observer decides the direction.
func Filter(addresses string) (string, error) {
	parsed, err := ParseAddresses(addresses)
	if err != nil {
		return "", err
	}
	var hosts []string
	for _, a := range parsed {
		hosts = append(hosts, "host "+a.String())
	}
	return "ip and tcp port 443 and (" + strings.Join(hosts, " or ") + ")", nil
}

// OpenLive opens a non-promiscuous, non-blocking capture. Nothing is ever sent.
func OpenLive(iface, filter string) (*Handle, error) {
	name := C.CString(iface)
	defer C.free(unsafe.Pointer(name))
	var errbuf [C.PCAP_ERRBUF_SIZE]C.char
	p := C.pcap_open_live(name, snaplen, 0, 100, &errbuf[0])
	if p == nil {
		return nil, errors.New(C.GoString(&errbuf[0]))
	}
	h := &Handle{p}
	if err := h.setup(filter); err != nil {
		h.Close()
		return nil, err
	}
	if C.pcap_setnonblock(p, 1, &errbuf[0]) != 0 {
		h.Close()
		return nil, errors.New(C.GoString(&errbuf[0]))
	}
	return h, nil
}

// OpenOffline reads a capture file through the same filter.
func OpenOffline(path, filter string) (*Handle, error) {
	name := C.CString(path)
	defer C.free(unsafe.Pointer(name))
	var errbuf [C.PCAP_ERRBUF_SIZE]C.char
	p := C.pcap_open_offline(name, &errbuf[0])
	if p == nil {
		return nil, errors.New(C.GoString(&errbuf[0]))
	}
	h := &Handle{p}
	if err := h.setup(filter); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

func (h *Handle) setup(filter string) error {
	if C.pcap_datalink(h.p) != C.DLT_EN10MB {
		return errors.New("expected Ethernet")
	}
	expr := C.CString(filter)
	defer C.free(unsafe.Pointer(expr))
	if C.apply_filter(h.p, expr) != 0 {
		return fmt.Errorf("cannot attach capture filter: %s", C.GoString(C.pcap_geterr(h.p)))
	}
	return nil
}

// Wait blocks until data may be available or the timeout passes.
func (h *Handle) Wait(milliseconds int) { C.wait_readable(h.p, C.int(milliseconds)) }

// Next returns the next frame, nil if none is ready, or io.EOF at end of file.
// The slice is valid only until the following call.
func (h *Handle) Next() ([]byte, error) {
	var header *C.struct_pcap_pkthdr
	var data *C.u_char
	switch rc := C.pcap_next_ex(h.p, &header, &data); {
	case rc == 1:
		return unsafe.Slice((*byte)(unsafe.Pointer(data)), int(header.caplen)), nil
	case rc == 0:
		return nil, nil
	case rc == C.PCAP_ERROR_BREAK:
		return nil, io.EOF
	default:
		return nil, fmt.Errorf("capture stopped: %s", C.GoString(C.pcap_geterr(h.p)))
	}
}

// Drops returns kernel plus interface drops.
func (h *Handle) Drops() (uint64, bool) {
	var s C.struct_pcap_stat
	if C.pcap_stats(h.p, &s) != 0 {
		return 0, false
	}
	return uint64(s.ps_drop) + uint64(s.ps_ifdrop), true
}

// Close releases the handle.
func (h *Handle) Close() { C.pcap_close(h.p) }

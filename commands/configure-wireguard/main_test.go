package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"commands/netlink"
)

// recordedExchange has netlink.Exchange record each request, as its protocol and its bytes without the sequence
// number and port ID, and answer as the kernel of the recorded run did: the family wireguard has the number 45
// and the interface the index 2.
func recordedExchange(t *testing.T) *[]string {
	saved := netlink.Exchange
	t.Cleanup(func() { netlink.Exchange = saved })
	var requests []string
	netlink.Exchange = func(protocol int, request []byte) ([]syscall.NetlinkMessage, error) {
		requests = append(requests, strconv.Itoa(protocol)+" "+hex.EncodeToString(append(slices.Clone(request[:8]), request[16:]...)))
		switch kind := binary.NativeEndian.Uint16(request[4:]); {
		// The type 16 is the generic netlink controller, whose reply holds the generic header and the number in attribute 1.
		// The test writes linux/genetlink.h's numbers itself, so a wrong constant of the netlink package fails it.
		case protocol == syscall.NETLINK_GENERIC && kind == 16:
			return []syscall.NetlinkMessage{{Data: append([]byte{1, 2, 0, 0}, netlink.Attribute(1, binary.NativeEndian.AppendUint16(nil, 45))...)}}, nil
		case protocol == syscall.NETLINK_ROUTE && kind == syscall.RTM_GETLINK:
			return []syscall.NetlinkMessage{{Data: binary.NativeEndian.AppendUint32(make([]byte, 4, syscall.SizeofIfInfomsg), 2)[:syscall.SizeofIfInfomsg]}}, nil
		}
		return nil, nil
	}
	return &requests
}

func repeated(value byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

// The expected bytes are the requests that kernel 7.3.11 took from this command for these arguments and files.
// `wg show wg0 dump` then printed the key, port 443, and both peers with their preshared keys and addresses, and
// the interface was up with its address and UDP 443 bound (2026-12-30).
func TestConfigureSendsTheRequestsThatTheKernelTook(t *testing.T) {
	requests := recordedExchange(t)
	peers := repeated(1) + " " + repeated(3) + " 10.123.45.4\n" + repeated(2) + " " + repeated(4) + " 10.123.45.5\n"
	if err := configure("wg0", "10.123.45.1/24", "443", repeated(64)+"\n", peers); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"16 2400000010000500030100000e000200776972656775617264000000",
		"16 500000002d00050001010000080002007767300024000300404040404040404040404040404040404040404040404040404040404040404006000600bb0100000800050001000000",
		"16 940000002d00050001010000080002007767300078000880740000802400010001010101010101010101010101010101010101010101010101010101010101012400020003030303030303030303030303030303030303030303030303030303030303030800030002000000200009801c0000800600010002000000080002000a7b2d040500030020000000",
		"16 940000002d00050001010000080002007767300078000880740000802400010002020202020202020202020202020202020202020202020202020202020202022400020004040404040404040404040404040404040404040404040404040404040404040800030002000000200009801c0000800600010002000000080002000a7b2d050500030020000000",
		"0 2800000012000500000000000000000000000000000000000800030077673000",
		"0 28000000140005060218000002000000080002000a7b2d01080001000a7b2d01",
		"0 200000001000050000000000020000000100000001000000",
	}
	if !slices.Equal(*requests, want) {
		t.Errorf("sent\n%s", strings.Join(*requests, "\n"))
	}
}

func TestConfigureRefusesAnInputBeforeItsFirstRequest(t *testing.T) {
	peer := repeated(1) + " " + repeated(3) + " 10.123.45.4\n"
	for _, refused := range []struct{ address, port, privateKey, peers, message string }{
		{"10.123.45.1", "443", repeated(64), peer, "must be an IPv4 address with a prefix length"},
		{"fd00::1/64", "443", repeated(64), peer, "must be an IPv4 address with a prefix length"},
		{"10.123.45.1/24", "0", repeated(64), peer, "must be a port from 1 to 65535"},
		{"10.123.45.1/24", "65536", repeated(64), peer, "must be a port from 1 to 65535"},
		{"10.123.45.1/24", "443", repeated(64)[:40], peer, "the private key: a key is 32 bytes in base64"},
		{"10.123.45.1/24", "443", repeated(64), peer + "\n", "the peers' line 2 must hold a public key, a preshared key, and an address"},
		{"10.123.45.1/24", "443", repeated(64), repeated(1) + " 10.123.45.4\n", "the peers' line 1 must hold a public key, a preshared key, and an address"},
		{"10.123.45.1/24", "443", repeated(64), peer + "AQEB " + repeated(3) + " 10.123.45.5\n", "the public key of the peers' line 2: a key is 32 bytes in base64"},
		{"10.123.45.1/24", "443", repeated(64), repeated(1) + " " + repeated(0) + " 10.123.45.4\n", "the preshared key of the peers' line 1 must be 32 bytes in base64 with a byte above 0"},
		{"10.123.45.1/24", "443", repeated(64), repeated(1) + " " + repeated(3) + " fd00::4\n", "the peers' line 1 must hold an IPv4 address"},
		{"10.123.45.1/24", "443", repeated(64), repeated(1) + " " + repeated(3) + " 10.123.45.4/32\n", "the peers' line 1 must hold an IPv4 address"},
	} {
		requests := recordedExchange(t)
		err := configure("wg0", refused.address, refused.port, refused.privateKey, refused.peers)
		if err == nil || !strings.Contains(err.Error(), refused.message) || len(*requests) != 0 {
			t.Errorf("configure(%q, %q, ...) sent %d requests and returned %v, want %q", refused.address, refused.port, len(*requests), err, refused.message)
		}
		// A message names a line and leaves out its keys.
		if err != nil && (strings.Contains(err.Error(), repeated(64)[:40]) || strings.Contains(err.Error(), repeated(3))) {
			t.Errorf("the message %q holds a key", err)
		}
	}
}

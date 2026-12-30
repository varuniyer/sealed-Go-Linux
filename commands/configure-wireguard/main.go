// Command configure-wireguard gives a WireGuard interface its key, port, and peers, adds its address, and sets it
// up, which binds the port.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"commands/netlink"
	"commands/stdio"
)

// The constants are those of the kernel's linux/wireguard.h.
const (
	setDevice             = 1
	deviceInterfaceName   = 2
	devicePrivateKey      = 3
	deviceFlags           = 5
	deviceListenPort      = 6
	devicePeers           = 8
	deviceReplacePeers    = 1
	peerPublicKey         = 1
	peerPresharedKey      = 2
	peerFlags             = 3
	peerAllowedIPs        = 9
	peerReplaceAllowedIPs = 2
	allowedIPFamily       = 1
	allowedIPAddress      = 2
	allowedIPPrefixLength = 3
)

// decodedKey returns the 32 bytes of a key in base64, whose decoder passes over a line's end. Its error leaves
// the text out, which can be a secret.
func decodedKey(text string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != 32 {
		return nil, errors.New("a key is 32 bytes in base64")
	}
	return key, nil
}

// configure sends the kernel the requests of the command. privateKey is the key in base64, and each line of peers
// is a device's public key, its preshared key, and its IPv4 address in the tunnel, with spaces between.
func configure(interfaceName, address, port, privateKey, peers string) error {
	prefix, err := netip.ParsePrefix(address)
	if err != nil || !prefix.Addr().Is4() {
		return fmt.Errorf("%q must be an IPv4 address with a prefix length", address)
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return fmt.Errorf("%q must be a port from 1 to 65535", port)
	}
	key, err := decodedKey(privateKey)
	if err != nil {
		return fmt.Errorf("the private key: %w", err)
	}
	// The first request replaces the interface's peers with none, and each later request adds one peer.
	requests := [][]byte{bytes.Join([][]byte{netlink.Attribute(devicePrivateKey, key),
		netlink.Attribute(deviceListenPort, binary.NativeEndian.AppendUint16(nil, uint16(portNumber))),
		netlink.Attribute(deviceFlags, binary.NativeEndian.AppendUint32(nil, deviceReplacePeers))}, nil)}
	line := 0
	for peer := range strings.Lines(peers) {
		line++
		fields := strings.Split(strings.TrimSuffix(peer, "\n"), " ")
		if len(fields) != 3 {
			return fmt.Errorf("the peers' line %d must hold a public key, a preshared key, and an address", line)
		}
		publicKey, err := decodedKey(fields[0])
		if err != nil {
			return fmt.Errorf("the public key of the peers' line %d: %w", line, err)
		}
		presharedKey, err := decodedKey(fields[1])
		// WireGuard reads a preshared key of 32 zero bytes as none.
		if err != nil || bytes.Equal(presharedKey, make([]byte, 32)) {
			return fmt.Errorf("the preshared key of the peers' line %d must be 32 bytes in base64 with a byte above 0", line)
		}
		peerAddress, err := netip.ParseAddr(fields[2])
		if err != nil || !peerAddress.Is4() {
			return fmt.Errorf("the peers' line %d must hold an IPv4 address", line)
		}
		// Each member of a list is a nested attribute of type 0.
		requests = append(requests, netlink.Attribute(devicePeers|syscall.NLA_F_NESTED, netlink.Attribute(syscall.NLA_F_NESTED,
			netlink.Attribute(peerPublicKey, publicKey),
			netlink.Attribute(peerPresharedKey, presharedKey),
			netlink.Attribute(peerFlags, binary.NativeEndian.AppendUint32(nil, peerReplaceAllowedIPs)),
			netlink.Attribute(peerAllowedIPs|syscall.NLA_F_NESTED, netlink.Attribute(syscall.NLA_F_NESTED,
				netlink.Attribute(allowedIPFamily, binary.NativeEndian.AppendUint16(nil, syscall.AF_INET)),
				netlink.Attribute(allowedIPAddress, peerAddress.AsSlice()),
				netlink.Attribute(allowedIPPrefixLength, []byte{32}))))))
	}
	family, err := netlink.FamilyID("wireguard")
	if err != nil {
		return err
	}
	for _, request := range requests {
		if _, err := netlink.Exchange(syscall.NETLINK_GENERIC, netlink.GenericMessage(family, setDevice, netlink.TextAttribute(deviceInterfaceName, interfaceName), request)); err != nil {
			return fmt.Errorf("setting the key, port, and peers of %s: %w", interfaceName, err)
		}
	}
	links, err := netlink.Exchange(syscall.NETLINK_ROUTE, netlink.Message(syscall.RTM_GETLINK, 0, make([]byte, syscall.SizeofIfInfomsg),
		netlink.TextAttribute(syscall.IFLA_IFNAME, interfaceName)))
	if err != nil {
		return fmt.Errorf("reading the index of %s: %w", interfaceName, err)
	}
	if len(links) != 1 || len(links[0].Data) < syscall.SizeofIfInfomsg {
		return fmt.Errorf("the kernel's answer about %s must hold an index", interfaceName)
	}
	// The index lies at offset 4 of struct ifinfomsg, and of struct ifaddrmsg after the family, the prefix length,
	// the flags, and the scope.
	index := links[0].Data[4:8]
	local := prefix.Addr().AsSlice()
	if _, err := netlink.Exchange(syscall.NETLINK_ROUTE, netlink.Message(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL,
		append([]byte{syscall.AF_INET, byte(prefix.Bits()), 0, 0}, index...),
		netlink.Attribute(syscall.IFA_LOCAL, local), netlink.Attribute(syscall.IFA_ADDRESS, local))); err != nil {
		return fmt.Errorf("adding %s to %s: %w", address, interfaceName, err)
	}
	// In struct ifinfomsg the flags and the mask of the flags to change follow the index.
	up := binary.NativeEndian.AppendUint32(nil, syscall.IFF_UP)
	if _, err := netlink.Exchange(syscall.NETLINK_ROUTE, netlink.Message(syscall.RTM_NEWLINK, 0,
		bytes.Join([][]byte{make([]byte, 4), index, up, up}, nil))); err != nil {
		return fmt.Errorf("setting %s up, which binds UDP port %s: %w", interfaceName, port, err)
	}
	return nil
}

func main() {
	if len(os.Args) != 6 {
		stdio.ExitUsage("configure-wireguard <interface> <address>/<prefix length> <port> <private key file> <peers file>")
	}
	privateKey, err := os.ReadFile(os.Args[4])
	var peers []byte
	if err == nil {
		peers, err = os.ReadFile(os.Args[5])
	}
	if err == nil {
		err = configure(os.Args[1], os.Args[2], os.Args[3], string(privateKey), string(peers))
	}
	if err != nil {
		os.Stderr.WriteString("configure-wireguard: " + err.Error() + "\n")
		os.Exit(1)
	}
}

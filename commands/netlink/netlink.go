// Package netlink holds the netlink requests that vm-setup and configure-wireguard send.
package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// The constants are those of the kernel's linux/genetlink.h.
const (
	genericControlFamily  = 16
	controlGetFamily      = 3
	controlFamilyID       = 1
	controlFamilyName     = 2
	genericHeaderLength   = 4
	attributeHeaderLength = 4
)

// Attribute returns a netlink attribute of the value's parts, padded to the next multiple of 4 bytes.
func Attribute(kind uint16, value ...[]byte) []byte {
	out := make([]byte, attributeHeaderLength)
	for _, part := range value {
		out = append(out, part...)
	}
	binary.NativeEndian.PutUint16(out, uint16(len(out)))
	binary.NativeEndian.PutUint16(out[2:], kind)
	return append(out, make([]byte, -len(out)&3)...)
}

func TextAttribute(kind uint16, text string) []byte {
	return Attribute(kind, append([]byte(text), 0))
}

// Message returns the netlink request of the type, which the kernel acknowledges. The header is that of the
// type's protocol, and the attributes follow it.
func Message(kind, flags uint16, header []byte, attributes ...[]byte) []byte {
	out := make([]byte, syscall.NLMSG_HDRLEN, 128)
	binary.NativeEndian.PutUint16(out[4:], kind)
	binary.NativeEndian.PutUint16(out[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|flags)
	binary.NativeEndian.PutUint32(out[8:], 1)
	out = append(out, header...)
	for _, value := range attributes {
		out = append(out, value...)
	}
	binary.NativeEndian.PutUint32(out, uint32(len(out)))
	return out
}

// GenericMessage returns the generic netlink request of the family's command.
func GenericMessage(family uint16, command uint8, attributes ...[]byte) []byte {
	return Message(family, 0, []byte{command, 1, 0, 0}, attributes...)
}

// Exchange sends the request on a socket of the netlink protocol and returns the replies that precede the
// kernel's acknowledgment, which holds the request's error.
var Exchange = func(protocol int, request []byte) ([]syscall.NetlinkMessage, error) {
	socket, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, protocol)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer syscall.Close(socket)
	if err := syscall.Sendto(socket, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	var replies []syscall.NetlinkMessage
	for {
		buffer := make([]byte, 32<<10)
		length, _, err := syscall.Recvfrom(socket, buffer, 0)
		if err != nil {
			return nil, fmt.Errorf("netlink receive: %w", err)
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:length])
		if err != nil {
			return nil, fmt.Errorf("netlink reply: %w", err)
		}
		for _, message := range messages {
			if message.Header.Type != syscall.NLMSG_ERROR {
				replies = append(replies, message)
				continue
			}
			if len(message.Data) < 4 {
				return nil, errors.New("netlink reply: truncated acknowledgment")
			}
			if number := int32(binary.NativeEndian.Uint32(message.Data)); number != 0 {
				return nil, syscall.Errno(-number)
			}
			return replies, nil
		}
	}
}

// FamilyID returns the number under which the kernel registered the generic netlink family.
func FamilyID(name string) (uint16, error) {
	replies, err := Exchange(syscall.NETLINK_GENERIC, GenericMessage(genericControlFamily, controlGetFamily, TextAttribute(controlFamilyName, name)))
	if err != nil {
		return 0, fmt.Errorf("the netlink family %s: %w", name, err)
	}
	for _, reply := range replies {
		for data := reply.Data[min(genericHeaderLength, len(reply.Data)):]; len(data) >= attributeHeaderLength; {
			length := int(binary.NativeEndian.Uint16(data))
			if length < attributeHeaderLength || length > len(data) {
				break
			}
			if binary.NativeEndian.Uint16(data[2:]) == controlFamilyID && length >= attributeHeaderLength+2 {
				return binary.NativeEndian.Uint16(data[attributeHeaderLength:]), nil
			}
			data = data[min(length+(-length&3), len(data)):]
		}
	}
	return 0, fmt.Errorf("the kernel must give the netlink family %s a number", name)
}

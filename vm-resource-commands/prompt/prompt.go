// Package prompt reads what the operator types on /dev/tty, with echo off while the operator types a
// secret or password.
package prompt

import (
	"unicode/utf8"
	"vm-resources/machine"
)

// readLine returns the first non-empty line of UTF-8 typed after label, echoed when echo is set. A
// password must hold printable ASCII alone, which every client encodes to the same bytes. It prints
// why it refuses a line and asks again.
func readLine(label string, echo bool, password bool) (string, string) {
	for {
		line, failure := machine.ReadTerminalLine(label, echo)
		if failure != "" {
			return "", failure
		}
		reason := ""
		// pending-secrets holds a secret as a JSON string, whose reader refuses text that is no UTF-8.
		if !utf8.ValidString(line) {
			reason = "The line is no UTF-8 text."
		}
		for i := 0; i < len(line) && reason == "" && password; i++ {
			if line[i] < 0x20 || line[i] > 0x7e {
				reason = "The password holds a character outside printable ASCII."
			}
		}
		if line != "" && reason == "" {
			return line, ""
		}
		if reason != "" {
			machine.WriteTerminal(reason)
		}
	}
}

// ReadSecret returns a secret typed without echo.
func ReadSecret(label string) (string, string) {
	return readLine(label, false, false)
}

// ReadDesecToken prints the URL of the page that creates deSEC tokens, and then returns the token typed without echo.
func ReadDesecToken() (string, string) {
	machine.WriteTerminal("Create a deSEC token-management token at https://desec.io/tokens")
	return ReadSecret("deSEC token-management token")
}

// ReadTailscaleKey prints the URL of the page that generates auth keys, and then returns the key typed without echo.
func ReadTailscaleKey(label string) (string, string) {
	machine.WriteTerminal("Generate a Tailscale auth key at https://login.tailscale.com/admin/settings/keys")
	return ReadSecret(label)
}

// ReadPassword returns a password typed without echo, which holds printable ASCII alone.
func ReadPassword(label string) (string, string) {
	return readLine(label, false, true)
}

func ReadLine(label string) (string, string) {
	return readLine(label, true, false)
}

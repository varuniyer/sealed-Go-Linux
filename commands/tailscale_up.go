package commands

import "time"

func tailscale(arguments ...string) []string {
	return append([]string{"/usr/bin/tailscale", "--socket=/run/tailscale/tailscaled.sock"}, arguments...)
}

// tailscaleStatus returns the text of member in the node's status, a JSON object, and fails when the
// status command fails. found reports whether the status holds member as a string.
func tailscaleStatus(member string) (text string, found bool, ok bool) {
	status, ok := commandOutput(tailscale("status", "--json", "--peers=false"))
	if !ok {
		return "", false, false
	}
	if start, isObject := DocumentStart(status); isObject {
		text, found = MemberTextAt(status, start, member)
	}
	return text, found, true
}

// TailscaleUp retries the join until tailscale accepts it.
func TailscaleUp() bool {
	for {
		// The auth key is for one use, and tailscale receives its file's name. A node that holds a
		// login takes none.
		if state, _, ok := tailscaleStatus("BackendState"); ok {
			arguments := []string{"up", "--accept-dns=false", "--netfilter-mode=off", "--hostname=sealed-go-linux-vm", "--timeout=30s"}
			if fileHoldsBytes(TailscaleAuthKey) && state == "NeedsLogin" {
				arguments = append(arguments, "--auth-key=file:"+TailscaleAuthKey)
			}
			if runCommand(tailscale(arguments...)) {
				break
			}
		}
		pause(5 * time.Second)
	}
	// Each server answers under the MagicDNS name of its own Tailscale Service, where tailscaled ends
	// TLS for david, solomail, and report-server, which take plain connections on Unix sockets.
	const backends = "unix:/run/tailnet-backends"
	for _, serve := range [][]string{
		{"--service=svc:david", "--https=443", backends + "/david"},
		{"--service=svc:solomail", "--tls-terminated-tcp=465", backends + "/submission"},
		{"--service=svc:solomail", "--tls-terminated-tcp=993", backends + "/imap"},
		{"--service=svc:solomail", "--https=443", backends + "/reports"},
		{"--service=svc:diskey", "--tcp=7001", backends + "/diskey"},
	} {
		if !runCommand(tailscale(append([]string{"serve"}, serve...)...)) {
			return false
		}
	}
	// diskey ends its own TLS under a certificate that the node gets once the tailnet approves it as
	// the Service's host. diskey reads both files at its start and restarts until they exist. It
	// reads them again at each handshake, so it serves the pair that a later run renews.
	suffix, found, ok := tailscaleStatus("MagicDNSSuffix")
	if !ok || !found || suffix == "" {
		logLine("The node's status holds no MagicDNS suffix.")
		return false
	}
	for !runCommand(tailscale("cert", "--cert-file=/run/diskey-certificate/certificate.pem", "--key-file=/run/diskey-certificate/key.pem", "diskey."+suffix)) {
		pause(time.Minute)
	}
	if !changeOwner("/run/diskey-certificate/key.pem", DiskeyUser) {
		logLine("Giving /run/diskey-certificate/key.pem to diskey failed.")
		return false
	}
	return true
}

package machine

import (
	"commands/imapclient"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// mailAnswer answers each MailAccepts in place of the mail server once UseMail installs it.
var mailAnswer func(host string, user string, password string) bool

// davidAnswer answers each DavidAccepts in place of DAVid once UseDavid installs it.
var davidAnswer func(host string, user string, password string) bool

// tailnetNameAnswer answers each TailnetName in place of MagicDNS once UseTailnetNames installs it.
var tailnetNameAnswer func(host string) string

// Tailscale gives each node an address from these ranges.
var tailnetRanges = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}

// tailnetServer returns the ts.net name that host has in this machine's tailnet and the Tailscale
// address of that name, the one destination that MailAccepts and DavidAccepts send a password to.
func tailnetServer(ctx context.Context, host string) (string, netip.Addr, string) {
	unresolved := "the name " + host + " resolves to no tailnet address, so this machine must run Tailscale with MagicDNS in the VM's tailnet"
	name, err := net.DefaultResolver.LookupCNAME(ctx, host)
	if err != nil {
		return "", netip.Addr{}, unresolved + ": " + err.Error()
	}
	name = strings.TrimSuffix(name, ".")
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	if err != nil || len(addresses) == 0 || !strings.HasSuffix(name, ".ts.net") {
		return "", netip.Addr{}, unresolved
	}
	address := addresses[0].Unmap()
	if !slices.ContainsFunc(tailnetRanges, func(prefix netip.Prefix) bool { return prefix.Contains(address) }) {
		return "", netip.Addr{}, unresolved
	}
	return name, address, ""
}

// TailnetName returns the ts.net name that host has in this machine's tailnet.
func TailnetName(host string) (string, string) {
	if tailnetNameAnswer != nil {
		return tailnetNameAnswer(host), ""
	}
	ctx, cancel := context.WithTimeout(signalContext, 30*time.Second)
	defer cancel()
	name, _, failure := tailnetServer(ctx, host)
	return name, failure
}

// UseTailnetNames has answer return each name that TailnetName would resolve through MagicDNS.
func UseTailnetNames(answer func(host string) string) {
	tailnetNameAnswer = answer
}

// MailAccepts reports whether the IMAP server named host in this machine's tailnet accepts
// user's login with password. It sends the password only to a ts.net name at a Tailscale address.
func MailAccepts(host string, user string, password string) (bool, string) {
	if mailAnswer != nil {
		return mailAnswer(host, user, password), ""
	}
	ctx, cancel := context.WithTimeout(signalContext, 30*time.Second)
	defer cancel()
	name, address, failure := tailnetServer(ctx, host)
	if failure != "" {
		return false, failure
	}
	return LoginIMAP(ctx, netip.AddrPortFrom(address, 993).String(), &tls.Config{ServerName: name}, user, password), ""
}

// LoginIMAP reports whether the IMAP server at address, under TLS that configuration verifies,
// accepts user's login with password. Any failure counts as a refusal.
func LoginIMAP(ctx context.Context, address string, configuration *tls.Config, user string, password string) bool {
	connection, err := (&tls.Dialer{Config: configuration}).DialContext(ctx, "tcp", address)
	if err != nil {
		return false
	}
	defer connection.Close()
	if deadline, set := ctx.Deadline(); set {
		connection.SetDeadline(deadline)
	}
	session, err := imapclient.Open(connection)
	if err != nil {
		return false
	}
	return session.Login(user, password) == nil
}

// UseMail has MailAccepts return what answer returns, as a test's fake VM does.
func UseMail(answer func(host string, user string, password string) bool) {
	mailAnswer = answer
}

// DavidAccepts reports whether DAVid, under the name host in this machine's tailnet, accepts
// user's login with password. It sends the password only to a ts.net name at a Tailscale address.
func DavidAccepts(host string, user string, password string) (bool, string) {
	if davidAnswer != nil {
		return davidAnswer(host, user, password), ""
	}
	ctx, cancel := context.WithTimeout(signalContext, 30*time.Second)
	defer cancel()
	name, address, failure := tailnetServer(ctx, host)
	if failure != "" {
		return false, failure
	}
	return LoginDavid(ctx, netip.AddrPortFrom(address, 443).String(), &tls.Config{ServerName: name}, user, password), ""
}

// LoginDavid reports whether DAVid at address, under TLS that configuration verifies, accepts user's
// login with password. DAVid checks the login of every request first and then redirects this
// path without reading a file, so only that redirect counts as acceptance.
func LoginDavid(ctx context.Context, address string, configuration *tls.Config, user string, password string) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+configuration.ServerName+"/.well-known/caldav", nil)
	if err != nil {
		return false
	}
	request.SetBasicAuth(user, password)
	// The password goes to address alone, because the transport takes no proxy and the client leaves
	// the redirect unfollowed.
	response, err := (&http.Client{
		Transport: &http.Transport{TLSClientConfig: configuration, DisableKeepAlives: true, DialContext: func(ctx context.Context, network string, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}).Do(request)
	if err != nil {
		return false
	}
	response.Body.Close()
	return response.StatusCode == http.StatusMovedPermanently
}

// UseDavid has DavidAccepts return what answer returns, as a test's fake VM does.
func UseDavid(answer func(host string, user string, password string) bool) {
	davidAnswer = answer
}

// DesecSend sends one request to deSEC's API with token in its Authorization header and body as
// its JSON payload, or no payload when body is empty. A detached request runs whatever signal
// arrives and ends after timeoutSeconds, and the others ignore timeoutSeconds.
func DesecSend(method, url, token, body string, detached bool, timeoutSeconds int) (status int, retryAfter string, content string, failure string) {
	ctx, cancel := callContext(detached, timeoutSeconds)
	defer cancel()
	var payload io.Reader
	if body != "" {
		payload = strings.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, url, payload)
	if err != nil {
		return 0, "", "", err.Error()
	}
	request.Header.Set("Authorization", "Token "+token)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		return 0, "", "", err.Error()
	}
	read, err := io.ReadAll(reply.Body)
	reply.Body.Close()
	if err != nil {
		return 0, "", "", err.Error()
	}
	return reply.StatusCode, reply.Header.Get("Retry-After"), string(read), ""
}

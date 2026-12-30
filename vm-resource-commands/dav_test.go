package resources

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"vm-resources/internal/testpki"
	"vm-resources/machine"
)

func TestLoginDavid(t *testing.T) {
	roots, certificate := testpki.IssueServerCertificate(t, "david.example.ts.net")
	const password = `a "quoted\ pass:word`
	for _, tc := range []struct {
		name, serverPassword, serverName string
		status                           int
		want                             bool
		requests                         []string
	}{
		{"david accepts the password", password, "david.example.ts.net", 0, true, []string{"GET /.well-known/caldav"}},
		{"david refuses the password", "another password", "david.example.ts.net", 0, false, []string{"GET /.well-known/caldav"}},
		{"a proxy answers without david", password, "david.example.ts.net", http.StatusBadGateway, false, []string{"GET /.well-known/caldav"}},
		{"another answer than the redirect", password, "david.example.ts.net", http.StatusOK, false, []string{"GET /.well-known/caldav"}},
		{"the certificate names another server", password, "other.example.ts.net", 0, false, nil},
	} {
		requests := make(chan string, 4)
		// The server answers as DAVid does: 401 unless the request logs in as mailbox with its password, then a
		// redirect to the principal for the well-known path. A status other than 0 answers every request in
		// DAVid's place, as a proxy without its backend does.
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			requests <- request.Method + " " + request.URL.Path
			user, typed, hasCredentials := request.BasicAuth()
			switch {
			case tc.status != 0:
				responseWriter.WriteHeader(tc.status)
			case !hasCredentials || user != "mailbox" || typed != tc.serverPassword:
				responseWriter.Header().Set("WWW-Authenticate", `Basic realm="david", charset="UTF-8"`)
				responseWriter.WriteHeader(http.StatusUnauthorized)
			case request.URL.Path == "/.well-known/caldav":
				http.Redirect(responseWriter, request, "/principal/", http.StatusMovedPermanently)
			default:
				responseWriter.WriteHeader(http.StatusMultiStatus)
			}
		}))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
		server.StartTLS()
		t.Cleanup(server.Close)
		accepted := machine.LoginDavid(context.Background(), server.Listener.Addr().String(), &tls.Config{ServerName: tc.serverName, RootCAs: roots}, "mailbox", password)
		var received []string
		for len(requests) > 0 {
			received = append(received, <-requests)
		}
		if accepted != tc.want || !slices.Equal(received, tc.requests) {
			t.Errorf("%s: accepted %t after the requests %v", tc.name, accepted, received)
		}
	}
}

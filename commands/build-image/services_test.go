package main

import (
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServicesTrustTheGivenRootsAlone(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if user, password, _ := request.BasicAuth(); user != "test" || password != "secret" {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(writer, "content")
	}))
	defer server.Close()
	// httptest's certificate names example.com.
	// The proxy forwards each CONNECT request to the server.
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		backend, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		defer backend.Close()
		client, _, err := writer.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer client.Close()
		io.WriteString(client, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(backend, client)
		io.Copy(client, backend)
	}))
	defer proxy.Close()
	trusted := x509.NewCertPool()
	trusted.AddCert(server.Certificate())
	for name, test := range map[string]struct {
		roots    *x509.CertPool
		password string
		passes   bool
	}{"trusted": {trusted, "secret", true}, "other roots": {x509.NewCertPool(), "secret", false}, "wrong password": {trusted, "other", false}} {
		t.Run(name, func(t *testing.T) {
			services := liveServices{roots: test.roots, proxy: proxy.Listener.Addr().String(), user: "test", password: test.password}
			content, err := services.Download("https://example.com/file")
			if (err == nil) != test.passes || test.passes && content != "content" {
				t.Errorf("returned %q, %v", content, err)
			}
			if err := services.Handshake("example.com:443"); (err == nil) != (test.roots == trusted) {
				t.Errorf("the handshake returned %v", err)
			}
		})
	}
}

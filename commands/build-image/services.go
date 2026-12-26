package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"commands/imapclient"
)

// requestLimit bounds each request of a test VM's services.
const requestLimit = time.Minute

// testServices makes the release test's requests of the test VM's services. Its requests of the Services go through
// the HTTP proxy of the test tailnet's client, and trust the given roots alone.
type testServices interface {
	// Upload and Download are WebDAV's PUT and GET of a file.
	Upload(fileURL, content string) error
	Download(fileURL string) (string, error)
	// Deliver appends the message to the mailbox INBOX, and Search counts the messages there with the subject.
	Deliver(server, message string) error
	Search(server, subject string) (int, error)
	// Handshake completes a TLS handshake that verifies the server's certificate.
	Handshake(server string) error
	// Redirect returns the status of an HTTP request for the host at the VM's address, outside the proxy.
	Redirect(vmAddress, host string) (int, error)
}

var newTestServices = func(rootsFile, proxy, user, password string) (testServices, error) {
	content, err := os.ReadFile(rootsFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(content) {
		return nil, errors.New(rootsFile + " holds no certificate")
	}
	return liveServices{roots: roots, proxy: proxy, user: user, password: password}, nil
}

type liveServices struct {
	roots                 *x509.CertPool
	proxy, user, password string
}

func (s liveServices) request(method, fileURL, content string) (string, error) {
	request, err := http.NewRequest(method, fileURL, strings.NewReader(content))
	if err != nil {
		return "", err
	}
	request.SetBasicAuth(s.user, s.password)
	client := http.Client{Timeout: requestLimit, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: s.proxy}),
		TLSClientConfig: &tls.Config{RootCAs: s.roots}, DisableKeepAlives: true}}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err == nil && response.StatusCode >= http.StatusMultipleChoices {
		err = fmt.Errorf("%s %s: %s", method, fileURL, response.Status)
	}
	return string(body), err
}

func (s liveServices) Upload(fileURL, content string) error {
	_, err := s.request(http.MethodPut, fileURL, content)
	return err
}

func (s liveServices) Download(fileURL string) (string, error) {
	return s.request(http.MethodGet, fileURL, "")
}

// dial returns a verified TLS connection to the server, a host and port, through the proxy.
func (s liveServices) dial(server string) (*tls.Conn, error) {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		return nil, err
	}
	connection, err := net.DialTimeout("tcp", s.proxy, requestLimit)
	if err != nil {
		return nil, err
	}
	secured, err := func() (*tls.Conn, error) {
		if err := connection.SetDeadline(time.Now().Add(requestLimit)); err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintf(connection, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", server, server); err != nil {
			return nil, err
		}
		// The server waits for the TLS client's first message, so the reader buffers nothing past the proxy's answer.
		response, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodConnect})
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusOK {
			return nil, errors.New("the proxy answered CONNECT " + server + " with " + response.Status)
		}
		secured := tls.Client(connection, &tls.Config{RootCAs: s.roots, ServerName: host})
		return secured, secured.Handshake()
	}()
	if err != nil {
		connection.Close()
		return nil, err
	}
	return secured, nil
}

func (s liveServices) Handshake(server string) error {
	connection, err := s.dial(server)
	if err != nil {
		return err
	}
	return connection.Close()
}

// inMailbox runs action in a session that the user logged in to.
func (s liveServices) inMailbox(server string, action func(imapclient.Session) error) error {
	connection, err := s.dial(server)
	if err != nil {
		return err
	}
	defer connection.Close()
	session, err := imapclient.Open(connection)
	if err != nil {
		return err
	}
	if err := session.Login(s.user, s.password); err != nil {
		return err
	}
	return action(session)
}

func (s liveServices) Deliver(server, message string) error {
	return s.inMailbox(server, func(session imapclient.Session) error {
		_, err := session.Run("APPEND INBOX", []byte(message))
		return err
	})
}

func (s liveServices) Search(server, subject string) (int, error) {
	found := 0
	err := s.inMailbox(server, func(session imapclient.Session) error {
		if _, err := session.Run("SELECT INBOX", nil); err != nil {
			return err
		}
		lines, err := session.Run(`SEARCH SUBJECT "`+subject+`"`, nil)
		for _, line := range lines {
			if numbers, ok := strings.CutPrefix(line, "* SEARCH"); ok {
				found += len(strings.Fields(numbers))
			}
		}
		return err
	})
	return found, err
}

func (s liveServices) Redirect(vmAddress, host string) (int, error) {
	request, err := http.NewRequest(http.MethodGet, "http://"+vmAddress+"/", nil)
	if err != nil {
		return 0, err
	}
	request.Host = host
	client := http.Client{Timeout: requestLimit / 2, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	return response.StatusCode, response.Body.Close()
}

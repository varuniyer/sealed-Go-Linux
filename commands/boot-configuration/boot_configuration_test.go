package main

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
)

// parameters answers the Parameter Store calls of awsAPI with values.
func (m *fakeMachine) parameters(values map[string]string) {
	var names []string
	for name, value := range values {
		names = append(names, `{"Name":"/sealed-go-linux-vm/`+name+`"}`)
		answer, err := json.Marshal(map[string]any{"Parameter": map[string]string{"Value": value}})
		if err != nil {
			panic(err)
		}
		m.awsAnswers[`ssm AmazonSSM.GetParameter {"Name":"/sealed-go-linux-vm/`+name+`","WithDecryption":true}`] = string(answer)
	}
	m.awsAnswers[`ssm AmazonSSM.GetParametersByPath {"Path":"/sealed-go-linux-vm/"}`] = `{"Parameters":[` + strings.Join(names, ",") + `]}`
}

func bootParameters() map[string]string {
	return map[string]string{"domain": "example.org\n", "acme-email": "me@example.org", "website-alias-domains": "a.net, b.net", "mail-alias-domains": "c.net, d.net",
		"mail-user": "me", "dkim-selector": "sel1", "relay-host": "relay.example.com", "relay-username": "AKIAABCDEFGHIJKLMNOP", "mta-sts-mode": "enforce", "mta-sts-max-age": "604800",
		"pending-secrets": `{"david-password-hash":"D","mail-password-hash":"M","relay-password":"R","dkim-key":"K\n","desec-token":"T","diskey-admin-password-hash":"G","diskey-server-keys":"server-keys S H","boot-request":"abc"}`}
}

func TestBootConfiguration(t *testing.T) {
	m := installFakeMachine(t)
	m.parameters(bootParameters())
	if !BootConfiguration("/store", "/runtime") {
		t.Fatalf("logs %v", m.logs)
	}
	for path, want := range map[string]string{
		"/run/caddy/environment":    "DOMAIN=example.org\nACME_EMAIL=me@example.org\nWEBSITE_ALIAS_DOMAINS=a.net  b.net\nMTA_STS_ALIAS_NAMES=mta-sts.c.net mta-sts.d.net\nOPENPGPKEY_NAME=\n",
		"/runtime/david-arguments":  "-user\nme\n",
		"/runtime/diskey-arguments": "-jobs-listen\nfd/4\n-server-keys\n/run/diskey/server-keys\n",
		"/runtime/solomail-arguments": "-hostname\nmail.example.org\n-recipients\nexample.org, c.net, d.net\n-user\nme\n-relay\nrelay.example.com:465\n-relay-user\nAKIAABCDEFGHIJKLMNOP\n" +
			"-dkim-domain\nexample.org\n-dkim-selector\nsel1\n-mta-sts-mode\nenforce\n-mta-sts-max-age\n604800\n-delivery-socket\n/run/report-deliveries/socket\n-report-addresses\nreports@example.org\n",
		"/run/solomail/dkim-key.pem": "K\n",
	} {
		if m.files[path] != want {
			t.Errorf("%s holds %q, want %q", path, m.files[path], want)
		}
	}
	owners := map[string]int{"/run/david/password-hash": 2003, "/run/solomail/password-hash": 2002, "/run/solomail/relay-password": 2002,
		"/run/solomail/dkim-key.pem": 2002, "/run/solomail/desec-token": 2002, "/run/diskey/admin-password-hash": 2004, "/run/diskey/server-keys": 2004}
	for path, owner := range owners {
		if got, ok := m.secrets[path]; !ok || got != owner {
			t.Errorf("%s belongs to %d, %v", path, got, ok)
		}
	}
	if len(m.secrets) != len(owners) || m.stdout != "stored boot request abc\n" || !slices.Equal(m.synced, []string{"/store"}) {
		t.Errorf("secrets %v, stdout %q, synced %v", m.secrets, m.stdout, m.synced)
	}
}

func TestBootConfigurationOfALaterBoot(t *testing.T) {
	m := installFakeMachine(t)
	values := bootParameters()
	delete(values, "pending-secrets")
	values["mail-alias-domains"] = ","
	m.parameters(values)
	for _, secret := range []string{"david-password-hash", "mail-password-hash", "relay-password", "dkim-key", "desec-token", "diskey-admin-password-hash", "tailscale-auth-key"} {
		m.files["/store/"+secret] = secret
	}
	if !BootConfiguration("/store", "/runtime") {
		t.Fatalf("logs %v", m.logs)
	}
	if !strings.HasSuffix(m.files["/run/caddy/environment"], "MTA_STS_ALIAS_NAMES=\nOPENPGPKEY_NAME=\n") || !strings.Contains(m.files["/runtime/solomail-arguments"], "-recipients\nexample.org\n") {
		t.Errorf("files %v", m.files)
	}
	// The store of this VM lacks diskey-server-keys, so diskey listens on the tailnet's socket alone.
	if content, written := m.files["/runtime/diskey-arguments"]; !written || content != "" {
		t.Errorf("diskey-arguments holds %q, %v", content, written)
	}
	if _, given := m.secrets["/run/diskey/server-keys"]; given {
		t.Error("diskey got keys that the store lacks")
	}
	if owner, ok := m.secrets["/run/boot-configuration/tailscale-auth-key"]; !ok || owner != 0 || len(m.synced) != 0 || m.stdout != "" {
		t.Errorf("secrets %v, synced %v, stdout %q", m.secrets, m.synced, m.stdout)
	}
}

func TestBootConfigurationWithAPGPKey(t *testing.T) {
	m := installFakeMachine(t)
	m.parameters(bootParameters())
	m.files["/etc/solomail/pgp-public-key.gpg"] = "key"
	if !BootConfiguration("/store", "/runtime") {
		t.Fatalf("logs %v", m.logs)
	}
	if !strings.HasSuffix(m.files["/run/caddy/environment"], "\nOPENPGPKEY_NAME=openpgpkey.example.org\n") ||
		!strings.HasSuffix(m.files["/runtime/solomail-arguments"], "\n-pgp-public-key\n/etc/solomail/pgp-public-key.gpg\n") {
		t.Errorf("files %v", m.files)
	}
}

func TestBootConfigurationStops(t *testing.T) {
	for key, value := range map[string]string{"domain": "a b", "acme-email": "a@b.org\nx", "website-alias-domains": ",", "mail-alias-domains": "a.net,b.net",
		"mail-user": "a b", "dkim-selector": "ü", "relay-host": "relay", "relay-username": "short", "mta-sts-mode": "", "mta-sts-max-age": "1\n2", "pending-secrets": `{"../x":"y"}`} {
		m := installFakeMachine(t)
		values := bootParameters()
		values[key] = value
		m.parameters(values)
		if BootConfiguration("/store", "/runtime") || len(m.secrets) != 0 || len(m.logs) != 1 {
			t.Errorf("%s = %q: secrets %v, logs %q", key, value, m.secrets, m.logs)
		}
	}
	m := installFakeMachine(t)
	values := bootParameters()
	values["pending-secrets"] = `{"david-password-hash":"D"}`
	m.parameters(values)
	if BootConfiguration("/store", "/runtime") || len(m.secrets) != 1 {
		t.Errorf("a missing secret: secrets %v, logs %q", m.secrets, m.logs)
	}
}

func TestOnlyTheReleaseTestVMTakesStagingCertificates(t *testing.T) {
	for role, expected := range map[string]string{
		"sealed-go-linux-vm":              "",
		"sealed-go-linux-release-test-vm": "TS_DEBUG_ACME_DIRECTORY_URL=https://acme-staging-v02.api.letsencrypt.org/directory\n",
	} {
		m := installFakeMachine(t)
		fetchInstanceRole = func() (string, bool) { return role, true }
		path := "/sealed-go-linux-vm/"
		if role == "sealed-go-linux-release-test-vm" {
			path = "/sealed-go-linux-release-test/"
		}
		m.awsAnswers[`ssm AmazonSSM.GetParametersByPath {"Path":"`+path+`"}`] = `{"Parameters":[]}`
		for key, value := range map[string]string{
			"domain": "test.example", "acme-email": "a@test.example", "website-alias-domains": "www.test.example", "mail-alias-domains": ",",
			"mail-user": "test", "dkim-selector": "test", "relay-host": "relay.test.example", "relay-username": "RELEASETESTRELAYUSER",
			"mta-sts-mode": "testing", "mta-sts-max-age": "86400",
		} {
			m.awsAnswers[`ssm AmazonSSM.GetParameter {"Name":"`+path+key+`","WithDecryption":true}`] = `{"Parameter":{"Value":"` + value + `"}}`
		}
		// The boot stops later, at the secrets that the fake's secret store lacks.
		BootConfiguration("/state", "/run/boot-configuration")
		if written, ok := m.files["/run/tailscaled-environment/environment"]; !ok || written != expected {
			t.Errorf("role %s wrote %q, %v, want %q; logs %q", role, written, ok, expected, m.logs)
		}
	}
}

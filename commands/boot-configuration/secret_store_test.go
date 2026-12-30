package main

import (
	"strings"
	"testing"
)

func TestIsSecretStoreKey(t *testing.T) {
	for key, want := range map[string]bool{"a": true, "A9": true, "mail-password-hash": true, "key-laptop.1_x": true, "": false, ".hidden": false, "-a": false,
		"_a": false, "a/b": false, "../a": false, "a b": false, "a\n": false, "ü": false, "a\x00": false} {
		if IsSecretStoreKey(key) != want {
			t.Errorf("IsSecretStoreKey(%q) = %v, want %v", key, !want, want)
		}
	}
}

func TestStorePendingSecrets(t *testing.T) {
	m := installFakeMachine(t)
	if !StorePendingSecrets("/store", `{"mail-password-hash":"$2a$12$x","relay-password":"p\nq"}`) {
		t.Fatalf("logs %v", m.logs)
	}
	if m.files["/store/mail-password-hash"] != "$2a$12$x" || m.files["/store/relay-password"] != "p\nq" || len(m.files) != 2 {
		t.Errorf("files %v", m.files)
	}
	if !StorePendingSecrets("/store", `{}`) || len(m.files) != 2 {
		t.Error("an empty object changed the store")
	}
	const validKey, validSecret = "fixture-key", "first-secret"
	const validOpening = `{"` + validKey + `":"` + validSecret
	const validPrefix = validOpening + `"`
	cases := []struct {
		pending       string
		keysAndValues []string
	}{
		{validPrefix + `,"../x":"second-secret"}`, []string{"../x", "second-secret"}},
		{validPrefix + `,".hidden":"second-secret"}`, []string{".hidden", "second-secret"}},
		{validPrefix + `,"a/b":"second-secret"}`, []string{"a/b", "second-secret"}},
		{validPrefix + `,"bad-entry":2468}`, []string{"bad-entry", "2468"}},
		{validPrefix + `,"bad-entry":null}`, []string{"bad-entry", "null"}},
		{validPrefix + `,"bad-entry":["array-secret"]}`, []string{"bad-entry", "array-secret"}},
		{validPrefix + `,"":"second-secret"}`, []string{"second-secret"}},
		{`[]`, nil},
		{`"scalar-secret"`, []string{"scalar-secret"}},
		{`null`, nil},
		{validPrefix, nil},
		{validPrefix + `} trailing-text`, []string{"trailing-text"}},
		{validOpening + "\xff\"}", nil},
	}
	for _, c := range cases {
		m := installFakeMachine(t)
		if StorePendingSecrets("/store", c.pending) {
			t.Errorf("StorePendingSecrets accepted %q", c.pending)
		}
		if len(m.writes) != 0 {
			t.Errorf("%q wrote %v before it refused", c.pending, m.writes)
		}
		if len(m.logs) != 1 {
			t.Errorf("%q logged %q, want one refusal", c.pending, m.logs)
		}
		for _, line := range m.logs {
			for _, text := range append([]string{c.pending, validKey, validSecret}, c.keysAndValues...) {
				if strings.Contains(line, text) {
					t.Errorf("the message quotes %q from %q: %q", text, c.pending, line)
				}
			}
		}
	}
}

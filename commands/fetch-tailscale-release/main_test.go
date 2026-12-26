package main

import (
	"crypto/ed25519"
	"encoding/pem"
	"os"
	"testing"
)

func TestVerifyUnderAnyKeyTakesOnlyABundledKeysSignature(t *testing.T) {
	t.Chdir(t.TempDir())
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("signature", ed25519.Sign(private, []byte("message")), 0o600); err != nil {
		t.Fatal(err)
	}
	block := func(key []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "ROOT PUBLIC KEY", Bytes: key}) }
	for name, test := range map[string]struct {
		bundle  []byte
		message string
		passes  bool
	}{
		"second key":      {append(block(other), block(public)...), "message", true},
		"other key":       {block(other), "message", false},
		"changed message": {block(public), "massage", false},
		"short key":       {block(public[1:]), "message", false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := verifyUnderAnyKey(test.bundle, []byte(test.message), "signature"); (err == nil) != test.passes {
				t.Errorf("returned %v", err)
			}
		})
	}
}

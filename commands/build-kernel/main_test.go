package main

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckFragment(t *testing.T) {
	configuration := writeFile(t, "CONFIG_CFI=y\n# CONFIG_RUST is not set\nCONFIG_KEY=\"\"\n")
	if err := checkFragment(configuration, writeFile(t, "# A comment.\nCONFIG_CFI=y\n# CONFIG_RUST is not set\n# CONFIG_ABSENT is not set\nCONFIG_KEY=\"\"\n")); err != nil {
		t.Error(err)
	}
	for _, fragment := range []string{"CONFIG_MODULE_SIG=y\n", "CONFIG_CFI=m\n", "# CONFIG_CFI is not set\n"} {
		if err := checkFragment(configuration, writeFile(t, fragment)); err == nil {
			t.Errorf("checkFragment accepted %q", fragment)
		}
	}
}

func TestCheckVersion(t *testing.T) {
	makefile := func(sublevel, extra string) string {
		return "# SPDX\nVERSION = 7\nPATCHLEVEL = 3\nSUBLEVEL = " + sublevel + "\nEXTRAVERSION =" + extra + "\nNAME = x\n"
	}
	for _, test := range []struct {
		makefile, release string
		fails             bool
	}{
		{makefile("11", ""), "7.3.11", false},
		{makefile("0", ""), "7.3", false},
		{makefile("10", ""), "7.3.11", true},
		{makefile("11", " -rc1"), "7.3.11", true},
	} {
		if err := checkVersion(test.makefile, releasePattern.FindStringSubmatch(test.release)); (err != nil) != test.fails {
			t.Errorf("%s: %v", test.release, err)
		}
	}
}

func TestKeepCertificateAloneDropsTheKeyInsideTheTree(t *testing.T) {
	tree, outside := t.TempDir(), t.TempDir()+"/file"
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")})
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("certificate")})
	both := append(slices.Clone(key), certificate...)
	if err := errors.Join(os.WriteFile(tree+"/signing_key.pem", both, 0o600), os.WriteFile(tree+"/key.pem", key, 0o600),
		os.WriteFile(outside, both, 0o600), os.Symlink(outside, tree+"/link.pem")); err != nil {
		t.Fatal(err)
	}
	if err := keepCertificateAlone(tree, "signing_key.pem"); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(tree + "/signing_key.pem"); err != nil || !slices.Equal(content, certificate) {
		t.Errorf("kept %q, %v", content, err)
	}
	for _, name := range []string{"key.pem", "link.pem"} {
		if err := keepCertificateAlone(tree, name); err == nil {
			t.Errorf("%s passed", name)
		}
	}
	if content, err := os.ReadFile(outside); err != nil || !slices.Equal(content, both) {
		t.Errorf("wrote outside the tree: %q, %v", content, err)
	}
}

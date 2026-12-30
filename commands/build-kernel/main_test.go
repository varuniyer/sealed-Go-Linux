package main

import (
	"encoding/pem"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"commands/kconfig"
)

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

func TestConfigureTurnsModulesOffBeforeTheFragmentCheck(t *testing.T) {
	for _, test := range []struct {
		fragment string
		fails    bool
	}{
		{"CONFIG_DRIVER=y\n# CONFIG_UNUSED is not set\n", false},
		{"CONFIG_DRIVER=m\n", true},
	} {
		configuration := t.TempDir() + "/.config"
		fragment := t.TempDir() + "/fragment"
		if err := errors.Join(os.WriteFile(configuration, []byte("CONFIG_UPSTREAM_MODULE=m\nCONFIG_DRIVER=m\nCONFIG_UNUSED=y\n"), 0o644),
			os.WriteFile(fragment, []byte(test.fragment), 0o644)); err != nil {
			t.Fatal(err)
		}
		var targets []string
		// The stand-in for make leaves each option off that the configuration builds as a module, as mod2noconfig does.
		err := configure(func(commandLine ...string) error {
			target := commandLine[len(commandLine)-1]
			targets = append(targets, target)
			if !slices.Equal(commandLine[:len(commandLine)-1], kconfig.MakeLLVM) || target != "mod2noconfig" {
				return nil
			}
			merged, err := os.ReadFile(configuration)
			if err != nil {
				return err
			}
			var kept []string
			for _, line := range strings.Split(string(merged), "\n") {
				if !strings.HasSuffix(line, "=m") {
					kept = append(kept, line)
				}
			}
			return os.WriteFile(configuration, []byte(strings.Join(kept, "\n")), 0o644)
		}, configuration, fragment)
		if (err != nil) != test.fails {
			t.Errorf("%q: %v", test.fragment, err)
		}
		if !slices.Equal(targets, []string{"olddefconfig", "mod2noconfig"}) {
			t.Errorf("%q: make ran %q", test.fragment, targets)
		}
		if resolved, err := os.ReadFile(configuration); err != nil || strings.Contains(string(resolved), "=m") {
			t.Errorf("%q: the configuration keeps a module: %q, %v", test.fragment, resolved, err)
		}
	}
}

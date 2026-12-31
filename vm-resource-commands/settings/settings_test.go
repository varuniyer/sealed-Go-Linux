package settings

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestReadsRepositorySettings(t *testing.T) {
	settings, failure := Load("../../settings.toml")
	if failure != "" {
		t.Fatal(failure)
	}
	content, err := os.ReadFile("../../settings.toml")
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"DOMAIN": strconv.Quote(settings.Domain), "REPOSITORY": strconv.Quote(settings.Repository), "GITHUB_REPOSITORY": strconv.Quote(settings.GitHubRepository),
		"WEBSITE_ALIAS_DOMAINS": `["` + strings.Join(settings.WebsiteAliasDomains, `", "`) + `"]`,
	} {
		if line := key + " = " + value; !strings.Contains(string(content), "\n"+line+"\n") {
			t.Errorf("Load gave a value for %s that the file lacks: %s", key, line)
		}
	}
}

func TestLoadRefusesInvalidSettings(t *testing.T) {
	content, err := os.ReadFile("../../settings.toml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		// value is the TOML text that takes the place of the key's value, and an empty one removes the key.
		name, key, want, value string
	}{
		{"repeated key", "REGION", "line ", "\"a\"\nREGION = \"b\""},
		{"wrong type", "DOMAIN", "takes a string", "7"},
		{"unknown key", "UNKNOWN_SETTING", "is an unknown setting", `"x"`},
		{"missing string", "DOMAIN", "missing or empty", ""},
		{"empty string", "ACME_EMAIL", "missing or empty", `""`},
		{"zero count", "VM_BOOT_VOLUME_SIZE", "below 1", "0"},
		{"missing agent key hash", "TCPAIR_AGENT_PUBLIC_KEY_SHA256", "missing or empty", ""},
		{"missing list", "MAIL_ALIAS_DOMAINS", "is missing", ""},
		{"empty list item", "MAIL_ALIAS_DOMAINS", "holds an empty item", `[""]`},
		{"repeated list item", "MAIL_ALIAS_DOMAINS", "twice", `["x.example.org", "x.example.org"]`},
		{"empty website alias domains", "WEBSITE_ALIAS_DOMAINS", "redirect site takes at least one domain", "[]"},
		{"invalid MTA-STS mode", "MTA_STS_MODE", "RFC 8461", `"invalid"`},
		{"MTA-STS max age over RFC 8461's", "MTA_STS_MAX_AGE", "RFC 8461", "31557601"},
		{"build path under VM path", "BUILD_PARAMETER_PATH", "BUILD_PARAMETER_PATH and VM_PARAMETER_PATH", `"/sealed-go-linux-vm/build/"`},
		{"VM path under build path", "VM_PARAMETER_PATH", "BUILD_PARAMETER_PATH and VM_PARAMETER_PATH", `"/sealed-go-linux-build/vm/"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := regexp.MustCompile("(?m)^"+tc.key+" = .*\n").ReplaceAllString(string(content), "")
			if tc.value != "" {
				changed += tc.key + " = " + tc.value + "\n"
			}
			path := filepath.Join(t.TempDir(), "settings.toml")
			if err := os.WriteFile(path, []byte(changed), 0600); err != nil {
				t.Fatal(err)
			}
			if _, failure := Load(path); !strings.Contains(failure, tc.key) || !strings.Contains(failure, tc.want) {
				t.Errorf("Load returned %q, want %s and %s", failure, tc.key, tc.want)
			}
		})
	}
}

package settings

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadGivesEachSettingAsText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.toml")
	for _, test := range []struct {
		toml, failure string
		settings      map[string]string
	}{
		{"# one\nNAME = \"vm\" # two\nBYTES = 1_024\nDOMAINS = [\"a.example\", \"b.example\"]\n", "", map[string]string{"NAME": "vm", "BYTES": "1024", "DOMAINS": "a.example, b.example"}},
		{"NAME = \"vm\"\nNAME = \"b\"\n", "settings.toml: line 2: NAME is defined twice", nil},
		{"NAME = true\n", "settings.toml holds a value of a type other than string, integer, or array of strings", nil},
	} {
		if err := os.WriteFile(path, []byte(test.toml), 0o644); err != nil {
			t.Fatal(err)
		}
		settings, err := Read(path)
		if !maps.Equal(settings, test.settings) || (err == nil) != (test.failure == "") || err != nil && !strings.HasSuffix(err.Error(), test.failure) {
			t.Errorf("Read of %q returned %v and the error %v", test.toml, settings, err)
		}
	}
}

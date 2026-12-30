package kconfig

import (
	"os"
	"path/filepath"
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

func TestMergeReplacesEachStatedOption(t *testing.T) {
	configuration := "# A comment\nCONFIG_A=y\nCONFIG_AB=y\n# CONFIG_B is not set\nCONFIG_C=m\n"
	fragment := "# CONFIG_A is not set\nCONFIG_B=y\n"
	want := "# A comment\nCONFIG_AB=y\nCONFIG_C=m\n# CONFIG_A is not set\nCONFIG_B=y\n"
	if got := merge(configuration, fragment); got != want {
		t.Errorf("merge = %q", got)
	}
}

func TestCheckFragment(t *testing.T) {
	configuration := writeFile(t, "CONFIG_CFI=y\n# CONFIG_RUST is not set\nCONFIG_KEY=\"\"\n")
	if err := CheckFragment(configuration, writeFile(t, "# A comment.\nCONFIG_CFI=y\n# CONFIG_RUST is not set\n# CONFIG_ABSENT is not set\nCONFIG_KEY=\"\"\n")); err != nil {
		t.Error(err)
	}
	for _, fragment := range []string{"CONFIG_MODULE_SIG=y\n", "CONFIG_CFI=m\n", "# CONFIG_CFI is not set\n"} {
		if err := CheckFragment(configuration, writeFile(t, fragment)); err == nil {
			t.Errorf("CheckFragment accepted %q", fragment)
		}
	}
}

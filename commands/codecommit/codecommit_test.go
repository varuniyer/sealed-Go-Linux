package codecommit

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"commands/execute"
)

func TestCloneKeepsTheCredentialOutOfTheCommandLines(t *testing.T) {
	saved := execute.Run
	t.Cleanup(func() { execute.Run = saved })
	var commands []*exec.Cmd
	execute.Run = func(command *exec.Cmd) error {
		commands = append(commands, command)
		if command.Args[0] == "aws" {
			io.WriteString(command.Stdout, "username=u\npassword=p\n")
		}
		return nil
	}
	if err := Clone("r", []string{"website=site"}); err != nil {
		t.Fatal(err)
	}
	clone := commands[len(commands)-1]
	if !slices.Contains(clone.Env, "GIT_CONFIG_VALUE_0=Authorization: Basic dTpw") || strings.Contains(strings.Join(clone.Args, " "), "dTpw") {
		t.Errorf("ran %q with the environment %q", clone.Args, clone.Env)
	}
}

func TestReplaceModulesNamesTheClonesBesideEachClone(t *testing.T) {
	const pinned = "module example.com/owner/server\n\ngo 1.27\n\nrequire (\n\texample.com/other/absent v1.3.1\n\texample.com/owner/library v0.0.0-1-a\n)\n"
	const single = "module other\n\nrequire example.com/owner/library v0.0.0-1-a\n"
	const replaced = single + "\nreplace example.com/owner/library => ../library\n"
	const short = "module short\n\nrequire library v0.0.0\n\nreplace library => ../library\n"
	const line = "\nreplace example.com/owner/library => ../library\n"
	directory := t.TempDir()
	expected := map[string]string{}
	for name, contents := range map[string][2]string{"pinned": {pinned, pinned + line}, "single": {single, single + line}, "replaced": {replaced, replaced},
		"short": {short, short}, "library": {"module example.com/owner/library\n", "module example.com/owner/library\n"}} {
		clone := filepath.Join(directory, name)
		if err := os.Mkdir(clone, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clone, "go.mod"), []byte(contents[0]), 0o644); err != nil {
			t.Fatal(err)
		}
		expected[clone] = contents[1]
	}
	if err := ReplaceModules(directory); err != nil {
		t.Fatal(err)
	}
	for clone, want := range expected {
		if held, err := os.ReadFile(filepath.Join(clone, "go.mod")); err != nil || string(held) != want {
			t.Errorf("The go.mod of %s holds %q with the error %v, and the test expected %q.", clone, held, err, want)
		}
	}
}

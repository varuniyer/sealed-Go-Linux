package main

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

func TestStartLinksTheProjectWhereGoModNamesItBeforeItCompilesBuildImage(t *testing.T) {
	module, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	_, replacement, found := strings.Cut(string(module), "replace github.com/varuniyer/EROFS-verity-image => ")
	if !found {
		t.Fatal("go.mod replaces EROFS-verity-image with no directory")
	}
	replacement, _, _ = strings.Cut(replacement, "\n")
	commandsDirectory := filepath.Join(t.TempDir(), "sealed-Go-Linux/commands")
	if err := os.MkdirAll(commandsDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(commandsDirectory)
	saved := execute.Run
	t.Cleanup(func() { execute.Run = saved })
	var clone, linkedAtCompile string
	execute.Run = func(command *exec.Cmd) error {
		switch {
		case command.Args[0] == "aws":
			io.WriteString(command.Stdout, "username=u\npassword=p\n")
		case command.Args[0] == "git":
			clone = command.Args[len(command.Args)-1]
		case slices.Contains(command.Args, "./build-image"):
			linkedAtCompile, _ = os.Readlink(filepath.Join(commandsDirectory, replacement))
		}
		return nil
	}
	if err := start([]string{"r", "project-sources/erofs-verity-image=project"}); err != nil {
		t.Fatal(err)
	}
	// The clones stand under /root, where the repository's clone stands too.
	if want, _ := filepath.Rel("/root", clone); linkedAtCompile != want {
		t.Errorf("%s led to %q when build-image compiled, and the project's clone is %s", replacement, linkedAtCompile, clone)
	}
}

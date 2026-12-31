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

func TestStartLinksEachCloneWhereGoModNamesItBeforeItCompilesBuildImage(t *testing.T) {
	goMod, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	replacements := map[string]string{}
	for module, clone := range map[string]string{"github.com/varuniyer/EROFS-verity-image": "erofs-verity-image", "TOML-to-JSON": "TOML-to-JSON"} {
		_, replacement, found := strings.Cut(string(goMod), "replace "+module+" => ")
		if !found {
			t.Fatalf("go.mod replaces %s with no directory", module)
		}
		replacements[clone], _, _ = strings.Cut(replacement, "\n")
	}
	commandsDirectory := filepath.Join(t.TempDir(), "sealed-Go-Linux/commands")
	if err := os.MkdirAll(commandsDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(commandsDirectory)
	saved := execute.Run
	t.Cleanup(func() { execute.Run = saved })
	clones, linkedAtCompile := map[string]string{}, map[string]string{}
	execute.Run = func(command *exec.Cmd) error {
		switch {
		case command.Args[0] == "aws":
			io.WriteString(command.Stdout, "username=u\npassword=p\n")
		case command.Args[0] == "git":
			clone := command.Args[len(command.Args)-1]
			clones[filepath.Base(clone)] = clone
			directory := filepath.Join("..", "project-sources", filepath.Base(clone))
			if err := os.MkdirAll(directory, 0o755); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(directory, "go.mod"), []byte("module m\n\nrequire example.com/TOML-to-JSON v1.0.0\n"), 0o644)
		case slices.Contains(command.Args, "./build-image"):
			for clone, replacement := range replacements {
				linkedAtCompile[clone], _ = os.Readlink(filepath.Join(commandsDirectory, replacement))
			}
		}
		return nil
	}
	if err := start([]string{"r", "project-sources/erofs-verity-image=project", "project-sources/TOML-to-JSON=library"}); err != nil {
		t.Fatal(err)
	}
	project, err := os.ReadFile("project-sources/erofs-verity-image/go.mod")
	if err != nil || !strings.HasSuffix(string(project), "\nreplace example.com/TOML-to-JSON => ../TOML-to-JSON\n") {
		t.Errorf("The project's go.mod holds %q with the error %v.", project, err)
	}
	// The clones stand under /root, where the repository's clone stands too.
	for clone, replacement := range replacements {
		if want, _ := filepath.Rel("/root", clones[clone]); linkedAtCompile[clone] != want {
			t.Errorf("%s led to %q when build-image compiled, and the clone is %q", replacement, linkedAtCompile[clone], clones[clone])
		}
	}
}

// Command start-build is the program that a build instance's user data runs from commands/ with the Go release
// that go-version names. Its arguments are the region and the repositories to clone, and it runs build-image.
package main

import (
	"errors"
	"os"
	"os/exec"

	"commands/codecommit"
	"commands/execute"
)

const buildImage = "/usr/local/bin/build-image"

func start(arguments []string) error {
	if len(arguments) < 2 {
		return errors.New("usage: start-build <region> <directory>=<repository> ...")
	}
	if err := codecommit.Clone(arguments[0], arguments[1:]); err != nil {
		return err
	}
	// The repository's root is the build context, where the user data installed the release of go-version.
	if err := os.Chdir(".."); err != nil {
		return err
	}
	if err := codecommit.ReplaceModules("project-sources"); err != nil {
		return err
	}
	// commands/go.mod names both checkouts beside the repository's, and build-image imports their packages.
	for clone, checkout := range map[string]string{"erofs-verity-image": "EROFS-verity-image", "TOML-to-JSON": "TOML-to-JSON"} {
		if err := os.Symlink("project-sources/"+clone, "../"+checkout); err != nil {
			return err
		}
	}
	compile := exec.Command(execute.GoDirectory+"/go", "-C", "commands", "build", "-trimpath", "-o", buildImage, "./build-image")
	compile.Env = execute.GoEnvironment()
	if err := execute.Run(compile); err != nil {
		return err
	}
	compileSignedGoBuild := exec.Command(execute.GoDirectory+"/go", "-C", "../signed-go-build", "build", "-trimpath", "-o", "/usr/local/bin/signed-go-build", ".")
	compileSignedGoBuild.Env = execute.GoEnvironment()
	if err := execute.Run(compileSignedGoBuild); err != nil {
		return err
	}
	return execute.Run(exec.Command(buildImage))
}

func main() {
	if err := start(os.Args[1:]); err != nil {
		os.Stderr.WriteString("start-build: " + err.Error() + "\n")
		os.Exit(1)
	}
}

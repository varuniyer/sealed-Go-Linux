package main

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"commands/execute"
)

func TestBuildCompilesOnlyAfterTheTestsPassUnderTheNewestRelease(t *testing.T) {
	savedNewest, savedRun := newest, execute.Run
	t.Cleanup(func() { newest, execute.Run = savedNewest, savedRun })
	newest = func() (string, error) { return "go1.99.0", nil }
	for name, fails := range map[string]bool{"passing": false, "failing": true} {
		t.Run(name, func(t *testing.T) {
			var steps []string
			execute.Run = func(command *exec.Cmd) error {
				steps = append(steps, command.Args[3])
				if !slices.Contains(command.Env, "GOTOOLCHAIN=go1.99.0") || !slices.Contains(command.Env, "GOSUMDB=sum.golang.org") {
					t.Errorf("%s ran without the release or the checksum database", strings.Join(command.Args, " "))
				}
				if fails && command.Args[3] == "test" {
					return errors.New("the tests failed")
				}
				return nil
			}
			err := build(context.Background())
			if (err != nil) != fails || slices.Contains(steps, "build") == fails {
				t.Errorf("returned %v after %q", err, steps)
			}
		})
	}
}

// Package golang installs upstream's Go.
package golang

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"commands/execute"
	"commands/fetch"

	"signed-go-build/gpgv"
)

// Install unpacks upstream's arm64 Go of the version into /go, and accepts its archive only under Google's
// signature, whose key signingKey holds.
func Install(version, signingKey string) error {
	if strings.Contains(version, "/") {
		return errors.New(version + " must name a Go release")
	}
	directory, err := os.MkdirTemp("", "go")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	archive := filepath.Join(directory, version+".linux-arm64.tar.gz")
	url := "https://go.dev/dl/" + filepath.Base(archive)
	if err := fetch.ToDirectory(directory, url, url+".asc"); err != nil {
		return err
	}
	if err := gpgv.Detached(signingKey, archive+".asc", archive); err != nil {
		return err
	}
	return execute.Run(exec.Command("tar", "-xzf", archive, "-C", "/"))
}

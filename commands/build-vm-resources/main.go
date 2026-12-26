// Command build-vm-resources compiles the vm-resources binary with the newest Go release and writes it to the
// repository's root, once vet and the module's tests pass. It runs from commands/, as in
// go -C commands run ./build-vm-resources.
package main

import (
	"context"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"commands/execute"
	"commands/golang"
)

var newest = golang.FetchNewest

func build(ctx context.Context) error {
	version, err := newest()
	if err != nil {
		return err
	}
	// The go command downloads another release as a module, which it verifies against Go's checksum database. These
	// keep the machine's Go settings from turning that check, or go.sum's, aside.
	environment := append(os.Environ(), "GOENV=off", "GOFLAGS=", "GOPRIVATE=", "GONOPROXY=", "GONOSUMDB=", "GOINSECURE=",
		"GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org", "GOTOOLCHAIN="+version, "CGO_ENABLED=0")
	for _, arguments := range [][]string{
		{"vet", "./..."},
		{"test", "./..."},
		{"build", "-mod=readonly", "-trimpath", "-o", "../vm-resources", "./cmd/vm-resources"},
	} {
		command := exec.CommandContext(ctx, "go", append([]string{"-C", "../vm-resource-commands"}, arguments...)...)
		command.Env = environment
		if err := execute.Run(command); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := build(ctx); err != nil {
		os.Stderr.WriteString("build-vm-resources: " + err.Error() + "\n")
		os.Exit(1)
	}
}

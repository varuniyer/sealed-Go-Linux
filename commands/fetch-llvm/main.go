// Command fetch-llvm unpacks into /llvm the kernel.org LLVM toolchain of the version that llvm_version names, which
// it accepts only under its builder's signature, in the kernel-toolchain stage.
package main

import (
	"errors"
	"os"
	"os/exec"
	"regexp"

	"commands/execute"
	"commands/kconfig"
	"commands/signed"
)

func fetchLLVM(version string) error {
	// The pattern keeps the argument from naming another directory of the server.
	if !regexp.MustCompile(`\A[0-9]+\.[0-9]+\.[0-9]+\z`).MatchString(version) {
		return errors.New(version + " must name an LLVM release")
	}
	directory, err := os.MkdirTemp("", "llvm")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	tar, err := signed.Tar("/signing-keys/llvm.asc", "https://mirrors.edge.kernel.org/pub/tools/llvm/files/llvm-"+version+"-aarch64.tar.xz", directory)
	if err != nil {
		return err
	}
	if err := os.Mkdir(kconfig.LLVMDirectory, 0o755); err != nil {
		return err
	}
	return execute.Run(exec.Command("tar", "-xf", tar, "-C", kconfig.LLVMDirectory, "--strip-components=1", "--no-same-owner"))
}

func main() {
	// A stage's command expands no argument on its command line, so llvm_version arrives in the environment.
	if err := fetchLLVM(os.Getenv("llvm_version")); err != nil {
		os.Stderr.WriteString("fetch-llvm: " + err.Error() + "\n")
		os.Exit(1)
	}
}

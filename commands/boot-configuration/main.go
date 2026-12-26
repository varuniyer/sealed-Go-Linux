// Command boot-configuration renders each service's configuration and secrets at a boot.
package main

import (
	"os"

	"commands"
	"commands/stdio"
)

func main() {
	stateDirectory, runtimeDirectory := os.Getenv("STATE_DIRECTORY"), os.Getenv("RUNTIME_DIRECTORY")
	if len(os.Args) != 1 || stateDirectory == "" || runtimeDirectory == "" {
		stdio.ExitUsage("boot-configuration, with STATE_DIRECTORY and RUNTIME_DIRECTORY set")
	}
	if !commands.BootConfiguration(stateDirectory, runtimeDirectory) {
		os.Exit(1)
	}
}

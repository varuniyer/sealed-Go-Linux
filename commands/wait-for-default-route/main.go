// Command wait-for-default-route waits until the VM has a default route.
package main

import (
	"os"

	"commands"
	"commands/stdio"
)

func main() {
	if len(os.Args) != 1 {
		stdio.ExitUsage("wait-for-default-route")
	}
	if !commands.WaitForDefaultRoute() {
		os.Exit(1)
	}
}

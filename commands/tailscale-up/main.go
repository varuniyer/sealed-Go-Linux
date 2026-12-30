// Command tailscale-up joins the tailnet and publishes the servers' ports.
package main

import (
	"os"

	"commands"
	"commands/stdio"
)

func main() {
	if len(os.Args) != 1 {
		stdio.ExitUsage("tailscale-up")
	}
	commands.InstallRunCommand()
	if !commands.TailscaleUp() {
		os.Exit(1)
	}
}

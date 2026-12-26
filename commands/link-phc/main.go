// Command link-phc links the ENA network device's clock at the path that PHC-clock-sync reads.
package main

import (
	"os"

	"commands"
	"commands/stdio"
)

func main() {
	if len(os.Args) != 1 {
		stdio.ExitUsage("link-phc")
	}
	if !commands.LinkPhc() {
		os.Exit(1)
	}
}

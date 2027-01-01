package machine

import (
	"os/exec"
	"strings"
)

// Git runs git in directory and returns its output without the last newline. Its failure holds what git printed.
func Git(directory string, arguments ...string) (string, string) {
	output, err := exec.CommandContext(signalContext, "git", append([]string{"-C", directory}, arguments...)...).CombinedOutput()
	if err != nil {
		return "", "git in " + directory + " failed: " + err.Error() + ": " + strings.TrimSpace(string(output))
	}
	return strings.TrimSuffix(string(output), "\n"), ""
}

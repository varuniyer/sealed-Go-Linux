// Package buildstage starts the build-stage program on a build instance.
package buildstage

const program = "/usr/local/bin/build-stage"

// StagesDirectory holds the assembled stages, under the repository's root.
const StagesDirectory = "stages"

// CompileCommands returns the command lines that compile build-stage and the confined init that it runs each command under,
// from the repository's root, where confinedSources is confined's clone.
func CompileCommands(goCommand, confinedSources string) [][]string {
	return [][]string{
		{goCommand, "-C", "build-stage", "build", "-o", program, "."},
		{goCommand, "-C", confinedSources + "/init", "build", "-o", "/usr/local/bin/confined-init", "."},
	}
}

// CommandLine runs build-stage in a transient scope with a delegated cgroup of its own. A stage's command shares the
// instance's network, so the scope denies IMDS, whose credentials sign releases. A scope's command inherits the
// caller's standard streams, which SELinux denies PID 1 when a service of the instance's user data holds them.
func CommandLine(arguments ...string) []string {
	return append([]string{"systemd-run", "--quiet", "--collect", "--scope", "-p", "Delegate=yes",
		"-p", "IPAddressDeny=169.254.169.254 fd00:ec2::254", program, "-work", StagesDirectory}, arguments...)
}

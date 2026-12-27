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

// CommandLine runs build-stage in a transient scope with a delegated cgroup of its own, which denies private and
// link-local addresses, IMDS's among them, and admits the resolver on loopback. A scope takes the caller's standard
// streams, which SELinux denies PID 1 when a service of the instance's user data holds them.
func CommandLine(arguments ...string) []string {
	return append([]string{"systemd-run", "--quiet", "--collect", "--scope", "-p", "Delegate=yes",
		"-p", "IPAddressDeny=10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10", program, "-work", StagesDirectory}, arguments...)
}

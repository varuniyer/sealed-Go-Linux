package main

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"commands"
)

// makeDirectory makes the directory and its missing parents, and sets its mode, whether or not it
// existed. An ID of -1 keeps the directory's own.
func makeDirectory(path string, mode uint32, user, group int) error {
	if err := os.MkdirAll(path, 0o755); err != nil {
		return err
	}
	if err := os.Chown(path, user, group); err != nil {
		return err
	}
	// syscall.Chmod sets the sticky bit of mode as written, which os.Chmod's FileMode does not.
	if err := syscall.Chmod(path, mode); err != nil {
		return &fs.PathError{Op: "chmod", Path: path, Err: err}
	}
	return nil
}

// chownTree sets the owner of the tree at path to the user and group, each symbolic link itself and not its target.
func chownTree(path string, user, group int) error {
	return walkTree(path, func(directory int, name string, pathBytes []byte, _ uint32) error {
		if err := syscall.Fchownat(directory, name, user, group, atSymlinkNoFollow); err != nil {
			return treePathError("fchownat", pathBytes, err)
		}
		return nil
	})
}

// makeVarDirectories makes what programs expect under /var, which the first boot finds empty, and the services' directories.
func makeVarDirectories() error {
	// The policy gives the directories of /run types of their own, as it does /var's.
	relabeled := []string{"/var"}
	for _, directory := range []struct {
		path        string
		mode        uint32
		user, group int
	}{
		{"/var/lib", 0o755, -1, -1},
		{"/run/caddy", 0o755, -1, -1},
		{"/run/tailscaled-environment", 0o755, -1, -1},
		{"/var/lib/boot-configuration", 0o700, -1, -1},
		{"/run/boot-configuration", 0o700, -1, -1},
		// Each service's path lists name its directory before the service starts, so these exist before
		// boot-configuration and tailscale-up fill them.
		{"/run/david", 0o755, -1, -1},
		{"/run/solomail", 0o755, -1, -1},
		{"/run/diskey", 0o755, -1, -1},
		{"/run/diskey-certificate", 0o755, -1, -1},
		// tailscaled owns its state and its socket's directory, which the root scripts that connect to the
		// socket can enter. Its group alone enters the directory of the sockets that confined makes for the servers.
		{"/run/tailscale", 0o755, tailscaleID, tailscaleID},
		{"/var/lib/tailscale", 0o700, tailscaleID, tailscaleID},
		{"/run/tailnet-backends", 0o710, -1, tailscaleID},
		{"/var/lib/caddy", 0o700, -1, -1},
		// caddy's group alone enters the directory of the socket that confined makes for solomail's MTA-STS listener.
		{"/run/caddy-backends", 0o710, -1, caddyID},
		// Only root, which update runs as, reaches the socket of release-fetcher in this directory.
		{"/run/release-fetcher", 0o700, -1, -1},
		// solomail's group alone enters the directory of the socket on which report-server takes its mail.
		{"/run/report-deliveries", 0o710, -1, commands.SolomailUser},
	} {
		if err := makeDirectory(directory.path, directory.mode, directory.user, directory.group); err != nil {
			return err
		}
		if strings.HasPrefix(directory.path, "/run/") {
			relabeled = append(relabeled, directory.path)
		}
	}
	// Every boot sets the owners and labels, so an image update that changes the SELinux policy leaves each file readable.
	if err := chownTree("/var/lib/tailscale", tailscaleID, tailscaleID); err != nil {
		return err
	}
	if err := chownTree("/var/lib/caddy", caddyID, caddyID); err != nil {
		return err
	}
	if !relabelTrees(relabeled...) {
		return errors.New("relabeling /var and the directories of /run failed")
	}
	return nil
}

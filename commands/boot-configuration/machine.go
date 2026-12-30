package main

import (
	"errors"
	"io/fs"
	"os"
	"time"

	"commands"
)

// The functions of this file are the program's whole contact with the machine, and its tests replace each of them.

var now = time.Now

var instanceMetadata = commands.InstanceMetadata

var send = commands.Send

var readFile = func(path string) (string, bool) {
	data, err := os.ReadFile(path)
	return string(data), err == nil
}

var writeFile = func(path string, text string) bool {
	return os.WriteFile(path, []byte(text), 0o666) == nil
}

var rename = func(from string, to string) bool {
	return os.Rename(from, to) == nil
}

var logLine = func(text string) {
	os.Stderr.WriteString(text + "\n")
}

var writeStdout = func(text string) bool {
	_, err := os.Stdout.WriteString(text)
	return err == nil
}

var fileExists = func(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// installSecretFile replaces path with a new file of mode 0400 that holds contents and belongs to the
// user and group numbered owner.
var installSecretFile = func(path string, contents string, owner int) bool {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	_, writeErr := file.WriteString(contents)
	// The chmod of a file that another user owns requires CAP_FOWNER.
	return errors.Join(writeErr, file.Chown(owner, owner), file.Chmod(0o400), file.Close()) == nil
}

// A new file outlasts a power loss only once both it and its directory are on the disk.
var syncDirectory = func(path string) bool {
	entries, err := os.ReadDir(path)
	if err != nil {
		return false
	}
	paths := []string{path}
	for _, entry := range entries {
		paths = append(paths, path+"/"+entry.Name())
	}
	for _, synced := range paths {
		file, err := os.Open(synced)
		if err != nil {
			return false
		}
		if errors.Join(file.Sync(), file.Close()) != nil {
			logLine("Writing " + synced + " to the disk failed.")
			return false
		}
	}
	return true
}

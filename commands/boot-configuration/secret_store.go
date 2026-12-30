package main

import (
	"regexp"

	"commands"
)

// secretStoreKey is a letter or a digit followed by letters, digits, ".", "_", and "-", so it holds
// no "/" and begins with no ".".
var secretStoreKey = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]*\z`)

// IsSecretStoreKey reports whether key names a file in the secret store.
func IsSecretStoreKey(key string) bool {
	return secretStoreKey.MatchString(key)
}

// StorePendingSecrets stores each member of pending, a JSON object of strings, in the file of the
// secret store's directory that its key names. It checks every member before it writes a file.
func StorePendingSecrets(directory string, pending string) bool {
	start, ok := commands.DocumentStart(pending)
	var entries []commands.Entry
	if ok {
		entries, ok = commands.ReadEntries(pending, start)
	}
	for _, entry := range entries {
		_, isString := commands.StringAt(pending, entry.Start)
		if ok = IsSecretStoreKey(entry.Key) && isString; !ok {
			break
		}
	}
	if !ok {
		logLine("pending-secrets is no JSON object of strings whose keys each match " + secretStoreKey.String() + ".")
		return false
	}
	for _, entry := range entries {
		value, _ := commands.StringAt(pending, entry.Start)
		// A new file beside the stored one takes its place by rename, so a reader sees the old file or the
		// new one.
		path := directory + "/" + entry.Key
		if !writeFile(path+".new", value) || !rename(path+".new", path) {
			return false
		}
	}
	return true
}

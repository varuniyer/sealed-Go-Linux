package resources

import (
	"bytes"
	"commands/passwordhash"
	"encoding/base64"
	"strconv"
	"strings"
	"vm-resources/machine"
	"vm-resources/parameters"
	"vm-resources/prompt"
)

// mailPasswordLabel returns the prompt for the password that SoloMail checks for the mail user.
func mailPasswordLabel(mailUser string, domain string) string {
	return "Mail password for " + mailUser + "@" + domain
}

// davidPasswordLabel returns the prompt for the password that DAVid checks under the mail user's name.
func davidPasswordLabel(mailUser string) string {
	return "DAVid password for " + mailUser
}

// readDistinctPassword returns the password typed at label once same reports false for it. While
// same reports that it is the other server's password, it prints why and asks again.
func readDistinctPassword(label string, same func(password string) bool) (string, string) {
	for {
		password, failure := prompt.ReadPassword(label)
		if failure != "" || !same(password) {
			return password, failure
		}
		machine.WriteTerminal("The mail password and the DAVid password must differ.")
	}
}

// isHashOf reports whether hash, in either form that passwordhash.Format writes, is a
// PBKDF2-HMAC-SHA-256 hash of password.
func isHashOf(hash string, password string) bool {
	fields := strings.Split(strings.TrimPrefix(hash, "$"), "$")
	if len(fields) != 4 {
		return false
	}
	iterations, iterationsErr := strconv.Atoi(strings.TrimPrefix(fields[1], "i="))
	salt, saltErr := base64.RawStdEncoding.DecodeString(fields[2])
	stored, storedErr := base64.RawStdEncoding.DecodeString(fields[3])
	if iterationsErr != nil || saltErr != nil || storedErr != nil {
		return false
	}
	derived, ok := machine.PBKDF2SHA256(password, salt, iterations, len(stored))
	return ok && bytes.Equal(derived, stored)
}

// addPasswordHash adds a PBKDF2-HMAC-SHA-256 hash of password to secrets under key, unless the pending
// hash under key matches password, since each new hash takes a new salt.
func addPasswordHash(secrets []machine.KeyValue, pending []machine.KeyValue, key string, password string) ([]machine.KeyValue, string) {
	if hash, found := valueOf(pending, key); found && isHashOf(hash, password) {
		return secrets, ""
	}
	salt, made := machine.RandomBytes(16)
	derived, ok := machine.PBKDF2SHA256(password, salt, passwordhash.Iterations, 32)
	if !made || !ok {
		return secrets, "the password could not be hashed"
	}
	return append(secrets, machine.KeyValue{Key: key, Value: passwordhash.Format(key == parameters.MailPasswordHashSecret, salt, derived)}), ""
}

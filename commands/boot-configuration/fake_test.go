package main

import "testing"

// fakeMachine stands in for the functions of machine.go and the signed call, and records what the code under test
// does to them.
type fakeMachine struct {
	files       map[string]string
	logs        []string
	stdout      string
	awsAnswers  map[string]string
	awsRequests []string
	writes      []string
	secrets     map[string]int
	synced      []string
}

// installFakeMachine replaces the functions of machine.go and awsAPI for one test, in which the instance role is
// the deployment's VM's.
func installFakeMachine(t *testing.T) *fakeMachine {
	t.Helper()
	m := &fakeMachine{files: map[string]string{}, awsAnswers: map[string]string{}, secrets: map[string]int{}}
	savedReadFile, savedWriteFile, savedRename, savedLogLine, savedWriteStdout := readFile, writeFile, rename, logLine, writeStdout
	savedExists, savedInstall, savedSync, savedAwsAPI, savedInstanceRole := fileExists, installSecretFile, syncDirectory, awsAPI, fetchInstanceRole
	t.Cleanup(func() {
		readFile, writeFile, rename, logLine, writeStdout = savedReadFile, savedWriteFile, savedRename, savedLogLine, savedWriteStdout
		fileExists, installSecretFile, syncDirectory, awsAPI, fetchInstanceRole = savedExists, savedInstall, savedSync, savedAwsAPI, savedInstanceRole
	})
	readFile = func(path string) (string, bool) {
		content, ok := m.files[path]
		return content, ok
	}
	writeFile = func(path string, text string) bool {
		m.files[path] = text
		m.writes = append(m.writes, path)
		return true
	}
	rename = func(from string, to string) bool {
		content, ok := m.files[from]
		if ok {
			m.files[to] = content
			delete(m.files, from)
		}
		return ok
	}
	logLine = func(text string) { m.logs = append(m.logs, text) }
	writeStdout = func(text string) bool {
		m.stdout += text
		return true
	}
	fileExists = func(path string) bool { _, ok := m.files[path]; return ok }
	installSecretFile = func(path string, contents string, owner int) bool {
		m.files[path], m.secrets[path] = contents, owner
		return true
	}
	syncDirectory = func(path string) bool { m.synced = append(m.synced, path); return true }
	fetchInstanceRole = func() (string, bool) { return "sealed-go-linux-vm", true }
	awsAPI = func(service string, target string, request string) (string, bool) {
		m.awsRequests = append(m.awsRequests, service+" "+target+" "+request)
		answer, ok := m.awsAnswers[service+" "+target+" "+request]
		return answer, ok
	}
	return m
}

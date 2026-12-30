package commands

import (
	"math/rand"
	"sort"
	"strings"
	"testing"
)

func randomDigits(random *rand.Rand, n int) string {
	var digits strings.Builder
	for i := 0; i < n; i++ {
		digits.WriteByte(byte('0' + random.Intn(10)))
	}
	return digits.String()
}

// fakeMachine stands in for every function of io.go and records what the code under test does to it.
type fakeMachine struct {
	files      map[string]string
	unreadable map[string]bool
	logs       []string
}

// installFakeMachine replaces the functions of io.go for one test.
func installFakeMachine(t *testing.T) *fakeMachine {
	t.Helper()
	m := &fakeMachine{files: map[string]string{}, unreadable: map[string]bool{}}
	savedReadFile, savedLogLine, savedListDirectory := readFile, logLine, listDirectory
	t.Cleanup(func() { readFile, logLine, listDirectory = savedReadFile, savedLogLine, savedListDirectory })
	readFile = func(path string) (string, bool) {
		content, ok := m.files[path]
		return content, ok && !m.unreadable[path]
	}
	logLine = func(text string) { m.logs = append(m.logs, text) }
	listDirectory = func(path string) ([]string, bool) {
		var names []string
		for file := range m.files {
			if strings.HasPrefix(file, path+"/") && !strings.Contains(file[len(path)+1:], "/") {
				names = append(names, file[len(path)+1:])
			}
		}
		sort.Strings(names)
		return names, true
	}
	return m
}

// Package kconfig holds what the kernel builds share: the merging and the check of configuration fragments and the
// make command.
package kconfig

import (
	"fmt"
	"os"
	"strings"
)

// LLVMDirectory holds the kernel.org toolchain that fetch-llvm unpacks, and MakeLLVM is the make command that
// builds with it.
const LLVMDirectory = "/llvm"

var MakeLLVM = []string{"make", "LLVM=" + LLVMDirectory + "/bin/"}

// Option returns the option that a line sets or leaves off, as in CONFIG_X=y or # CONFIG_X is not set.
func Option(line string) (string, bool) {
	if name, _, set := strings.Cut(line, "="); set && strings.HasPrefix(name, "CONFIG_") {
		return name, true
	}
	if rest, found := strings.CutPrefix(line, "# CONFIG_"); found {
		if name, off := strings.CutSuffix(rest, " is not set"); off {
			return "CONFIG_" + name, true
		}
	}
	return "", false
}

// merge returns the configuration without its lines for the fragment's options, with the fragment appended.
func merge(configuration, fragment string) string {
	inFragment := map[string]bool{}
	for _, line := range strings.Split(fragment, "\n") {
		if name, ok := Option(line); ok {
			inFragment[name] = true
		}
	}
	var merged strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(configuration, "\n"), "\n") {
		if name, ok := Option(line); !ok || !inFragment[name] {
			merged.WriteString(line + "\n")
		}
	}
	merged.WriteString(fragment)
	return merged.String()
}

func MergeFiles(configurationFile, fragmentFile, outputFile string) error {
	configuration, err := os.ReadFile(configurationFile)
	if err != nil {
		return err
	}
	fragment, err := os.ReadFile(fragmentFile)
	if err != nil {
		return err
	}
	return os.WriteFile(outputFile, []byte(merge(string(configuration), string(fragment))), 0o644)
}

// CheckFragment fails unless the configuration holds each option of the fragment, where "is not set" also holds
// for an option that the configuration lacks.
func CheckFragment(configurationFile, fragmentFile string) error {
	configuration, err := os.ReadFile(configurationFile)
	if err != nil {
		return err
	}
	fragment, err := os.ReadFile(fragmentFile)
	if err != nil {
		return err
	}
	held := map[string]string{}
	for _, line := range strings.Split(string(configuration), "\n") {
		if name, value, set := strings.Cut(line, "="); set {
			held[name] = value
		}
	}
	for _, line := range strings.Split(string(fragment), "\n") {
		name, stated := Option(line)
		if !stated {
			continue
		}
		current, present := held[name]
		if _, value, set := strings.Cut(line, "="); set {
			if !present || current != value {
				return fmt.Errorf("the configuration holds %s=%s in place of %s", name, current, value)
			}
		} else if present {
			return fmt.Errorf("the configuration sets %s, which the fragment leaves off", name)
		}
	}
	return nil
}

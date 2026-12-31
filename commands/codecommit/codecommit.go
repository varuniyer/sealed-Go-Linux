// Package codecommit clones the CodeCommit repositories that an instance of the build takes its sources from.
package codecommit

import (
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"commands/execute"
)

// Clone clones main of each CodeCommit repository, given as <directory>=<repository>, into the directory under /root.
// The credential reaches git in its environment, so it stays off command lines.
func Clone(region string, repositories []string) error {
	host := "git-codecommit." + region + ".amazonaws.com"
	for _, argument := range repositories {
		directory, repository, found := strings.Cut(argument, "=")
		if !found || directory == "" || repository == "" {
			return errors.New(argument + " must be <directory>=<repository>")
		}
		path := "v1/repos/" + repository
		// git runs a configured credential helper through a shell, so this calls the AWS CLI's helper itself.
		helper := exec.Command("aws", "codecommit", "credential-helper", "get")
		helper.Stdin = strings.NewReader("protocol=https\nhost=" + host + "\npath=" + path + "\n\n")
		answer, err := execute.Output(helper)
		if err != nil {
			return err
		}
		fields := map[string]string{}
		for _, line := range strings.Split(answer, "\n") {
			if name, value, found := strings.Cut(line, "="); found {
				fields[name] = value
			}
		}
		if fields["username"] == "" || fields["password"] == "" {
			return errors.New("the credential helper gave an empty username or password")
		}
		clone := exec.Command("git", "clone", "-q", "--branch", "main", "https://"+host+"/"+path, filepath.Join("/root", directory))
		clone.Env = append(os.Environ(), "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic "+
			base64.StdEncoding.EncodeToString([]byte(fields["username"]+":"+fields["password"])))
		if err := execute.Run(clone); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceModules keeps the compile of each clone in the directory on the CodeCommit sources of the modules cloned there.
// A go.mod that go install accepts names such a module at a commit of its GitHub repository.
func ReplaceModules(directory string) error {
	files, err := filepath.Glob(directory + "/*/go.mod")
	if err != nil {
		return err
	}
	requirement := regexp.MustCompile(`(?m)^(?:require)?[ \t]+(\S+/([^/\s]+)) v\S+`)
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		text := string(content)
		for _, required := range requirement.FindAllStringSubmatch(text, -1) {
			module, name := required[1], required[2]
			if _, err := os.Stat(filepath.Join(directory, name, "go.mod")); err == nil && !strings.Contains(text, module+" =>") {
				text += "\nreplace " + module + " => ../" + name + "\n"
			}
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Command generate-confined-configuration runs in the confined-configuration stage. It builds confined's generator
// and writes to /confined.json the configuration that the generator derives from /sources/confined.toml, which it
// first converts to JSON and fills with the values that settings.toml gives.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	tomltojson "TOML-to-JSON"
	"commands"
	"commands/execute"
	"commands/settings"
)

const (
	sources            = "/sources"
	generatorDirectory = "/generator"
)

func generate() (err error) {
	environment := execute.GoEnvironment()
	build := exec.Command(execute.GoDirectory+"/go", "-C", sources+"/project-sources/confined/generator", "build", "-o", generatorDirectory+"/",
		"./go-system-calls", "./allowed-system-calls", "./generate-configuration")
	build.Env = environment
	if err := execute.Run(build); err != nil {
		return err
	}
	committed, err := os.ReadFile(sources + "/confined.toml")
	if err != nil {
		return err
	}
	converted, err := tomltojson.Convert(committed)
	if err != nil {
		return fmt.Errorf("confined.toml: %w", err)
	}
	deploymentSettings, err := settings.Read(sources + "/settings.toml")
	if err != nil {
		return err
	}
	filled, ok := commands.FillSettings(string(converted), deploymentSettings)
	if !ok {
		return errors.New("confined.toml names a setting that settings.toml lacks")
	}
	// The generator reads each path of the configuration from the configuration file's directory.
	configurationFile := sources + "/confined.json"
	if err := os.WriteFile(configurationFile, []byte(filled), 0o644); err != nil {
		return err
	}
	generated, err := os.Create("/confined.json")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, generated.Close()) }()
	configuration := exec.Command(generatorDirectory+"/generate-configuration", configurationFile)
	configuration.Env, configuration.Stdout = append(environment, "GOFLAGS=-trimpath", "GOPROXY=off"), generated
	return execute.Run(configuration)
}

func main() {
	if err := generate(); err != nil {
		os.Stderr.WriteString("generate-confined-configuration: " + err.Error() + "\n")
		os.Exit(1)
	}
}

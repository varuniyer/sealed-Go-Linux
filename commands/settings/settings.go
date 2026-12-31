// Package settings reads settings.toml for the programs of commands/.
package settings

import (
	"fmt"
	"os"

	tomltojson "TOML-to-JSON"

	"commands"
)

// Read returns each setting of the file at path as the text that commands.Settings gives it.
func Read(path string) (map[string]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	converted, err := tomltojson.Convert(content)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	settings, ok := commands.Settings(string(converted))
	if !ok {
		return nil, fmt.Errorf("%s holds a value of a type other than string, integer, or array of strings", path)
	}
	return settings, nil
}

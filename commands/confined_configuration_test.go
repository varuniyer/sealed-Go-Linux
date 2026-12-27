package commands

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// In confined.json, only the services that secretPaths names beside a path list it, a directory above it, or a
// file below it.
func TestConfinedPathListsKeepSecretsFromOtherServices(t *testing.T) {
	text, err := os.ReadFile("../confined.json")
	if err != nil {
		t.Fatal(err)
	}
	var configuration struct {
		Services []map[string]any `json:"services"`
	}
	if err := json.Unmarshal(text, &configuration); err != nil {
		t.Fatal(err)
	}
	// Root reads each root-owned file, so user numbers alone leave these open to a service that runs as root.
	secretPaths := map[string][]string{
		"/var/lib/boot-configuration": {"boot-configuration"},
		"/var/lib/tailscale":          {"tailscaled"},
		"/var/lib/caddy":              {"caddy"},
		"/var/lib/solomail":           {"solomail"},
		"/var/lib/david":              {"david"},
		"/var/lib/gologdb":            {"gologdb"},
		"/var/lib/report-server":      {"report-server"},
		"/run/david":                  {"boot-configuration", "david"},
		"/run/solomail":               {"boot-configuration", "solomail"},
		"/run/gologdb":                {"boot-configuration", "gologdb"},
		"/run/gologdb-certificate":    {"tailscale-up", "gologdb"},
		"/run/boot-configuration":     {"boot-configuration", "tailscale-up"},
		"/run/tailscale":              {"tailscaled", "tailscale-up"},
		"/run/tailnet-backends":       {"tailscaled"},
		"/run/report-deliveries":      {"solomail"},
		"/run/release-fetcher":        {"update"},
		"/dev/mapper":                 nil,
		"/dev/dm-0":                   nil,
	}
	within := func(path, directory string) bool { return path == directory || strings.HasPrefix(path, directory+"/") }
	for _, service := range configuration.Services {
		name := service["name"].(string)
		var listed []string
		for _, list := range []string{"read_paths", "write_paths", "execute_paths", "connect_unix_paths", "devices"} {
			entries, _ := service[list].([]any)
			for _, entry := range entries {
				listed = append(listed, entry.(string))
			}
		}
		for _, path := range listed {
			for secret, readers := range secretPaths {
				if (within(path, secret) || within(secret, path)) && !slices.Contains(readers, name) {
					t.Errorf("%s lists %s, which reaches %s", name, path, secret)
				}
			}
		}
	}
}

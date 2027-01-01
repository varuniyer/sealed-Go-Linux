package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	tomltojson "TOML-to-JSON"
)

func readConfiguration(t *testing.T, configuration any) {
	committed, err := os.ReadFile("../../confined.toml")
	if err != nil {
		t.Fatal(err)
	}
	converted, err := tomltojson.Convert(committed)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(converted, configuration); err != nil {
		t.Fatal(err)
	}
}

// In confined.toml, only the services that secretPaths names beside a path list it, a directory above it, or a
// file below it.
func TestConfinedPathListsKeepSecretsFromOtherServices(t *testing.T) {
	var configuration struct {
		Services []map[string]any `json:"services"`
	}
	readConfiguration(t, &configuration)
	// Root reads each root-owned file, so user numbers alone leave these open to a service that runs as root.
	secretPaths := map[string][]string{
		"/var/lib/boot-configuration": {"boot-configuration"},
		"/var/lib/tailscale":          {"tailscaled"},
		"/var/lib/httpsd":             {"httpsd"},
		"/var/lib/solomail":           {"solomail"},
		"/var/lib/david":              {"david"},
		"/var/lib/diskey":             {"diskey"},
		"/var/lib/report-server":      {"report-server"},
		"/var/lib/tcpair":             {"tcpair"},
		"/run/david":                  {"boot-configuration", "david"},
		"/run/solomail":               {"boot-configuration", "solomail"},
		"/run/diskey":                 {"boot-configuration", "diskey"},
		"/run/diskey-certificate":     {"tailscale-up", "diskey"},
		"/run/boot-configuration":     {"boot-configuration", "tailscale-up"},
		"/run/tailscale":              {"tailscaled", "tailscale-up"},
		"/run/tailnet-backends":       {"tailscaled"},
		"/run/httpsd-backends":        {"httpsd"},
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

// Each service's selinux_context names the domain that selinux/confined.fc's label of its program leads to.
func TestConfinedSELinuxContextsMatchFileContexts(t *testing.T) {
	var configuration struct {
		Services []struct {
			Name           string   `json:"name"`
			Command        []string `json:"command"`
			SELinuxContext string   `json:"selinux_context"`
		} `json:"services"`
	}
	readConfiguration(t, &configuration)
	fileContexts, err := os.ReadFile("../../selinux/confined.fc")
	if err != nil {
		t.Fatal(err)
	}
	programs := map[string]string{}
	for _, line := range strings.Split(string(fileContexts), "\n") {
		if fields := strings.Fields(line); len(fields) == 3 && fields[1] == "--" {
			programs[fields[0]] = fields[2]
		}
	}
	domains := map[string]bool{}
	for _, service := range configuration.Services {
		// These stay in init_t. The list is the test's own, so that a service that lacks a context by mistake fails.
		if slices.Contains([]string{"network", "boot-configuration", "tailscale-up"}, service.Name) {
			continue
		}
		domain, ok := strings.CutSuffix(strings.TrimPrefix(service.SELinuxContext, "system_u:system_r:"), "_t:s0")
		if !ok || domains[domain] {
			t.Errorf("%s needs a domain of its own, and has the context %q", service.Name, service.SELinuxContext)
		}
		domains[domain] = true
		if want := "gen_context(system_u:object_r:" + domain + "_exec_t,s0)"; programs[service.Command[0]] != want {
			t.Errorf("selinux/confined.fc labels %s %q, not %s", service.Command[0], programs[service.Command[0]], want)
		}
	}
}

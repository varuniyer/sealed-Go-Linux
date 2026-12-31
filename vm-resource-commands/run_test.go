package resources

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"vm-resources/machine"
	"vm-resources/settings"
)

func useRunAccount(t *testing.T, account *fakeAccount) {
	t.Helper()
	directory := t.TempDir()
	content, err := os.ReadFile("settings.json")
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal(content, &settings); err != nil {
		t.Fatal(err)
	}
	settings["DOMAIN"] = account.settings.Domain
	content, err = json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "settings.json"), content, 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(directory)
	account.environment()
}

func TestRunCreatesEachCodeCommitRepositoryOnce(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	if status := Run([]string{"create-codecommit-repositories"}); status != 0 {
		t.Fatalf("create-codecommit-repositories returned %d", status)
	}
	s := account.settings
	want := []string{s.Repository, s.WebsiteRepository, s.ConfinedRepository, s.DavidRepository, s.SolomailRepository, s.DiskeyRepository, s.PHCClockSyncRepository, s.ErofsVerityImageRepository, s.TCPairRepository, s.DNS01CertificatesRepository, s.GoCIChecksRepository, s.PBKDF2PasswordsRepository, s.TOMLToJSONRepository, s.SignedGoBuildRepository}
	slices.Sort(want)
	if repositories := slices.Sorted(maps.Keys(account.repositories)); !slices.Equal(repositories, want) {
		t.Errorf("create-codecommit-repositories created %v", repositories)
	}
	if writes := account.writes(0); !slices.Equal(writes, slices.Repeat([]string{"CodeCommit.CreateRepository"}, len(want))) {
		t.Errorf("the command wrote %v", writes)
	}
	calls := len(account.aws.Calls)
	if status := Run([]string{"create-codecommit-repositories"}); status != 0 || len(account.writes(calls)) != 0 {
		t.Errorf("the rerun returned %d and wrote %v", status, account.writes(calls))
	}
}

func TestRunReservesTheAddressOnce(t *testing.T) {
	account := newFakeAccount(t)
	account.addresses = nil
	useRunAccount(t, account)
	var log bytes.Buffer
	machine.UseLog(&log)
	if status := Run([]string{"reserve-address"}); status != 0 || len(account.addresses) != 1 || log.String() != "reserve-address allocated 192.0.2.8 as sealed-go-linux-ip.\n" {
		t.Fatalf("reserve-address returned %d, addresses %v, log %q", status, account.addresses, log.String())
	}
	calls := len(account.aws.Calls)
	if status := Run([]string{"reserve-address"}); status != 0 || len(account.writes(calls)) != 0 {
		t.Errorf("the rerun returned %d and wrote %v", status, account.writes(calls))
	}
}

func TestRunPrintsTheRegion(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	stdout, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = stdout
	t.Cleanup(func() { os.Stdout = original; stdout.Close() })
	status := Run([]string{"region"})
	printed, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatal(err)
	}
	if status != 0 || string(printed) != "us-east-2\n" || len(account.aws.Calls) != 0 {
		t.Errorf("region returned %d, printed %q, and called AWS %v", status, printed, account.aws.Calls)
	}
}

func TestRunRemovesBootSecretsOnlyOnceTheConsoleShowsThem(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	account.parameters[account.settings.VMParameterPath+"pending-secrets"] = fakeParameter{value: `{"boot-request":"0123"}`}
	account.instances = []*fakeInstance{{id: "i-existing", name: "sealed-go-linux-vm", state: "running"}}
	account.console = "boot-configuration: stored boot request 4567\n"
	var log bytes.Buffer
	machine.UseLog(&log)
	if status := Run([]string{"remove-boot-secrets"}); status != 1 || !strings.Contains(log.String(), "holds no line") || len(account.writes(0)) != 0 {
		t.Fatalf("remove-boot-secrets returned %d, log %q, writes %v", status, log.String(), account.writes(0))
	}
	account.console += "boot-configuration: stored boot request 0123\n"
	if status := Run([]string{"remove-boot-secrets"}); status != 0 || !slices.Equal(account.writes(0), []string{"SSM.DeleteParameters"}) || account.parameter("pending-secrets") != "" {
		t.Errorf("remove-boot-secrets returned %d, writes %v", status, account.writes(0))
	}
	calls := len(account.aws.Calls)
	if status := Run([]string{"remove-boot-secrets"}); status != 0 || len(account.writes(calls)) != 0 {
		t.Errorf("the rerun returned %d and wrote %v", status, account.writes(calls))
	}
}

func TestRunStoresTheGitHubTokenOnce(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	machine.UseTerminal(func(string, bool) (string, string) { return "github-token-value", "" })
	name := account.settings.BuildParameterPath + account.settings.GitHubTokenParameter
	if status := Run([]string{"set-github-token"}); status != 0 || account.parameters[name].value != "github-token-value" {
		t.Fatalf("set-github-token returned %d, stored %q", status, account.parameters[name].value)
	}
	calls := len(account.aws.Calls)
	if status := Run([]string{"set-github-token"}); status != 0 || len(account.writes(calls)) != 0 {
		t.Errorf("the rerun returned %d and wrote %v", status, account.writes(calls))
	}
}

func TestRunStoresEachReleaseTestTailscaleKey(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	for command, parameter := range map[string]string{
		"set-release-test-tailscale-key":           account.settings.ReleaseTestTailscaleKeyParameter,
		"set-release-test-ephemeral-tailscale-key": account.settings.ReleaseTestEphemeralTailscaleKeyParameter,
	} {
		machine.UseTerminal(func(string, bool) (string, string) { return command, "" })
		name := account.settings.BuildParameterPath + parameter
		// The command runs before the first provision, on an account whose key is deleted.
		delete(account.parameters, name)
		if status := Run([]string{command}); status != 0 || account.parameters[name].value != command {
			t.Fatalf("%s returned %d, stored %q", command, status, account.parameters[name].value)
		}
	}
}

func TestRunChangesTheDavidPasswordAlone(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	loaded, failure := settings.Load("settings.json")
	if failure != "" {
		t.Fatal(failure)
	}
	account.settings.MailUser = loaded.MailUser
	account.answers["DAVid password for "+loaded.MailUser] = "david password"
	account.instances = []*fakeInstance{{id: "i-existing", name: "sealed-go-linux-vm", state: "running"}}
	account.storedSecrets = map[string]string{}
	if status := Run([]string{"change-david-password"}); status != 0 || !hashMatches(t, account.storedSecrets, "david-password-hash", "david password") ||
		!slices.Equal(slices.Sorted(maps.Keys(account.storedSecrets)), []string{"boot-request", "david-password-hash"}) || account.parameter("pending-secrets") != "" {
		t.Fatalf("change-david-password returned %d, the VM stored %v, pending %q", status, account.storedSecrets, account.parameter("pending-secrets"))
	}
	calls := len(account.aws.Calls)
	if status := Run([]string{"change-david-password"}); status != 0 || len(account.writes(calls)) != 0 {
		t.Errorf("the rerun returned %d and wrote %v", status, account.writes(calls))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

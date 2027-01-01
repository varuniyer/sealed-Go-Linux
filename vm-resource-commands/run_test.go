package resources

import (
	"bytes"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"vm-resources/machine"
	"vm-resources/settings"
)

func useRunAccount(t *testing.T, account *fakeAccount) {
	t.Helper()
	directory := t.TempDir()
	content, err := os.ReadFile("settings.toml")
	if err != nil {
		t.Fatal(err)
	}
	content = regexp.MustCompile(`(?m)^DOMAIN = .*`).ReplaceAll(content, []byte(`DOMAIN = "`+account.settings.Domain+`"`))
	if err := os.WriteFile(filepath.Join(directory, "settings.toml"), content, 0600); err != nil {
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
	want := []string{s.Repository, s.WebsiteRepository, s.ConfinedRepository, s.DavidRepository, s.SolomailRepository, s.DiskeyRepository, s.PHCClockSyncRepository, s.ErofsVerityImageRepository, s.TCPairRepository, s.HttpsdRepository, s.DNS01CertificatesRepository, s.GoCIChecksRepository, s.PBKDF2PasswordsRepository, s.TOMLToJSONRepository, s.SignedGoBuildRepository}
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

// runForOutput runs a command and returns its status and what it printed on standard output.
func runForOutput(t *testing.T, command string) (int, string) {
	t.Helper()
	stdout, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = stdout
	t.Cleanup(func() { os.Stdout = original; stdout.Close() })
	status := Run([]string{command})
	printed, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatal(err)
	}
	return status, string(printed)
}

func TestRunPrintsTheRegion(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	status, printed := runForOutput(t, "region")
	if status != 0 || printed != "us-east-2\n" || len(account.aws.Calls) != 0 {
		t.Errorf("region returned %d, printed %q, and called AWS %v", status, printed, account.aws.Calls)
	}
}

func TestRunPrintsEachServicesAddress(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	machine.UseTailnetNames(func(host string) string { return host + ".example.ts.net" })
	t.Cleanup(func() { machine.UseTailnetNames(nil) })
	status, printed := runForOutput(t, "service-addresses")
	if status != 0 ||
		!slices.EqualFunc(strings.Split(strings.TrimSpace(printed), "\n"), []string{"solomail.example.ts.net:993", "solomail.example.ts.net:465", "https://solomail.example.ts.net/", "https://david.example.ts.net/", "https://david.example.ts.net/files", "diskey.example.ts.net:7001"}, strings.HasSuffix) {
		t.Errorf("service-addresses returned %d and printed %q", status, printed)
	}
}

func TestRunSetsThePushURLsOfEachCheckoutOnce(t *testing.T) {
	account := newFakeAccount(t)
	useRunAccount(t, account)
	git := func(checkout string, arguments ...string) string {
		output, failure := machine.Git(checkout, arguments...)
		if failure != "" {
			t.Fatal(failure)
		}
		return output
	}
	// The command reaches the checkouts beside the one it runs in, so the test runs it one directory down.
	for _, name := range []string{"this", account.settings.DavidRepository} {
		git(".", "init", "-q", name)
		git(name, "remote", "add", "origin", "git@github.com:o/"+name+".git")
	}
	if err := os.Rename("settings.toml", "this/settings.toml"); err != nil {
		t.Fatal(err)
	}
	t.Chdir("this")
	for range 2 {
		if status := Run([]string{"set-push-urls"}); status != 0 {
			t.Fatalf("set-push-urls returned %d", status)
		}
		for checkout, names := range map[string][2]string{".": {"this", account.settings.Repository}, "../" + account.settings.DavidRepository: {account.settings.DavidRepository, account.settings.DavidRepository}} {
			codeCommitEndpoint := "https://git-codecommit.us-east-2.amazonaws.com"
			if urls := git(checkout, "remote", "get-url", "--push", "--all", "origin"); urls != "git@github.com:o/"+names[0]+".git\n"+codeCommitEndpoint+"/v1/repos/"+names[1] {
				t.Errorf("%s pushes to %q", checkout, urls)
			}
			if helper := git(checkout, "config", "--local", "credential."+codeCommitEndpoint+".helper"); helper != "!aws codecommit credential-helper $@" || git(checkout, "config", "--local", "credential."+codeCommitEndpoint+".UseHttpPath") != "true" {
				t.Errorf("%s takes the credential helper %q", checkout, helper)
			}
		}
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
	loaded, failure := settings.Load("settings.toml")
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

package resources

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"vm-resources/certificates"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// putValues returns the values of each PutParameter call since index, by key below the VM's path,
// in call order.
func putValues(account *fakeAccount, index int) ([]string, map[string]string) {
	var order []string
	values := map[string]string{}
	for _, call := range account.aws.Calls[index:] {
		if request, isPut := call.Request.(*ssm.PutParameterInput); isPut {
			if key, inVMPath := strings.CutPrefix(aws.ToString(request.Name), account.settings.VMParameterPath); inVMPath {
				order = append(order, key)
				values[key] = aws.ToString(request.Value)
			}
		}
	}
	return order, values
}

// hashMatches reports whether secrets holds under key a PBKDF2-HMAC-SHA-256 hash of password, in
// the form "pbkdf2-sha256$<n>$<salt>$<key>", with solomail's "$" and "i=" for the mail password.
func hashMatches(t *testing.T, secrets map[string]string, key string, password string) bool {
	t.Helper()
	fields := strings.Split(strings.TrimPrefix(secrets[key], "$"), "$")
	if len(fields) != 4 || fields[0] != "pbkdf2-sha256" {
		return false
	}
	iterations, iterationsErr := strconv.Atoi(strings.TrimPrefix(fields[1], "i="))
	salt, saltErr := base64.RawStdEncoding.DecodeString(fields[2])
	stored, storedErr := base64.RawStdEncoding.DecodeString(fields[3])
	if iterationsErr != nil || saltErr != nil || storedErr != nil {
		return false
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(stored))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(derived, stored)
}

func decodePEM(t *testing.T, value string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		t.Fatalf("no PEM block in %q", value)
	}
	return block.Bytes
}

func provisioned(t *testing.T) *fakeAccount {
	t.Helper()
	account := newFakeAccount(t)
	if failure := account.environment().provision(); failure != "" {
		t.Fatal(failure)
	}
	return account
}

func TestChangeRelayPasswordRotatesTheSESAccessKey(t *testing.T) {
	account := provisioned(t)
	calls := len(account.aws.Calls)
	if failure := account.environment().changeRelayPassword(); failure != "" {
		t.Fatal(failure)
	}
	order, values := putValues(account, calls)
	password := certificates.SESSMTPPassword("secret-of-AKIAFAKEKEY000000002", "us-east-2")
	if !slices.Equal(order, []string{"relay-username", "pending-secrets"}) || values["relay-username"] != "AKIAFAKEKEY000000002" || !strings.Contains(values["pending-secrets"], password) {
		t.Errorf("writes %v of %v", order, values)
	}
	if writes := account.writes(calls); !slices.Contains(writes, "EC2.RebootInstances") || account.parameter("pending-secrets") != "" || account.storedSecrets["relay-password"] != password {
		t.Errorf("writes %v, pending secrets left %q, the VM stored %q", writes, account.parameter("pending-secrets"), account.storedSecrets["relay-password"])
	}
	if !slices.Equal(account.smtpKeyIDs, []string{"AKIAFAKEKEY000000002"}) || !strings.Contains(account.smtpPolicy, "arn:aws:ses:us-east-2:") || !strings.Contains(account.smtpPolicy, "*@example.org") {
		t.Errorf("the IAM user holds keys %v under the policy %s", account.smtpKeyIDs, account.smtpPolicy)
	}
}

func TestChangeDiskeyJobKeysSendsTheVMNewKeys(t *testing.T) {
	account := provisioned(t)
	earlier := account.storedSecrets["diskey-server-keys"]
	calls := len(account.aws.Calls)
	if failure := account.environment().changeDiskeyJobKeys(); failure != "" {
		t.Fatal(failure)
	}
	if order, _ := putValues(account, calls); !slices.Equal(order, []string{"pending-secrets"}) || !slices.Contains(account.writes(calls), "EC2.RebootInstances") {
		t.Errorf("writes %v", account.writes(calls))
	}
	if stored := account.storedSecrets["diskey-server-keys"]; !strings.HasPrefix(earlier, "server-keys ") || !strings.HasPrefix(stored, "server-keys ") || stored == earlier || account.parameter("pending-secrets") != "" {
		t.Errorf("the VM stored new keys as %v, pending secrets left %q", stored != earlier, account.parameter("pending-secrets"))
	}
}

func TestChangeMailPasswordReplacesStalePending(t *testing.T) {
	account := provisioned(t)
	stale, failure := addPasswordHash(nil, nil, "mail-password-hash", "stopped run's password")
	if failure != "" {
		t.Fatal(failure)
	}
	account.parameters[account.settings.VMParameterPath+"pending-secrets"] = fakeParameter{value: fmt.Sprintf(`{"mail-password-hash":%q}`, stale[0].Value)}
	account.mailAccepted = true
	davidHash := account.storedSecrets["david-password-hash"]
	if failure := account.environment().changeMailPassword(); failure != "" {
		t.Fatal(failure)
	}
	if !hashMatches(t, account.storedSecrets, "mail-password-hash", "mail password") || account.storedSecrets["david-password-hash"] != davidHash || account.parameter("pending-secrets") != "" {
		t.Errorf("the VM stored %v, pending %q", account.storedSecrets, account.parameter("pending-secrets"))
	}
}

func TestChangeMailPassword(t *testing.T) {
	account := provisioned(t)
	account.mailAccepted = true
	calls := len(account.aws.Calls)
	if failure := account.environment().changeMailPassword(); failure != "" {
		t.Fatal(failure)
	}
	if writes := account.writes(calls); len(writes) != 0 {
		t.Errorf("a password that solomail accepts led to %v", writes)
	}
	account.mailAccepted = false
	if failure := account.environment().changeMailPassword(); failure != "" {
		t.Fatal(failure)
	}
	order, values := putValues(account, calls)
	var secrets map[string]string
	json.Unmarshal([]byte(values["pending-secrets"]), &secrets)
	if !slices.Equal(order, []string{"pending-secrets"}) || !hashMatches(t, secrets, "mail-password-hash", "mail password") || secrets["boot-request"] == "" ||
		!slices.Contains(account.writes(calls), "EC2.RebootInstances") || account.parameter("pending-secrets") != "" {
		t.Errorf("writes %v of %v", account.writes(calls), values)
	}
	if keys := slices.Sorted(maps.Keys(secrets)); !slices.Equal(keys, []string{"boot-request", "mail-password-hash"}) || !slices.Equal(account.logins, []string{"solomail", "solomail"}) {
		t.Errorf("change-mail-password sent %v and logged in to %v", keys, account.logins)
	}
}

func TestChangeDavidPassword(t *testing.T) {
	account := provisioned(t)
	calls := len(account.aws.Calls)
	if failure := account.environment().changeDavidPassword(); failure != "" {
		t.Fatal(failure)
	}
	if writes := account.writes(calls); len(writes) != 0 {
		t.Errorf("a password that david accepts led to %v", writes)
	}
	mailHash := account.storedSecrets["mail-password-hash"]
	account.answers["DAVid password for mailbox"] = "new david password"
	if failure := account.environment().changeDavidPassword(); failure != "" {
		t.Fatal(failure)
	}
	order, values := putValues(account, calls)
	var secrets map[string]string
	json.Unmarshal([]byte(values["pending-secrets"]), &secrets)
	if keys := slices.Sorted(maps.Keys(secrets)); !slices.Equal(order, []string{"pending-secrets"}) || !slices.Equal(keys, []string{"boot-request", "david-password-hash"}) ||
		!hashMatches(t, secrets, "david-password-hash", "new david password") || !strings.HasPrefix(secrets["david-password-hash"], "pbkdf2-sha256$600000$") {
		t.Errorf("writes %v of %v", order, values)
	}
	if writes := account.writes(calls); !slices.Contains(writes, "EC2.RebootInstances") || account.parameter("pending-secrets") != "" ||
		account.storedSecrets["david-password-hash"] != secrets["david-password-hash"] || account.storedSecrets["mail-password-hash"] != mailHash {
		t.Errorf("writes %v, pending secrets left %q, the VM stored %v", writes, account.parameter("pending-secrets"), account.storedSecrets)
	}
	calls = len(account.aws.Calls)
	if failure := account.environment().changeDavidPassword(); failure != "" || len(account.writes(calls)) != 0 {
		t.Errorf("the rerun gave %q and wrote %v", failure, account.writes(calls))
	}
	if !slices.Equal(account.logins, []string{"david", "david", "david"}) {
		t.Errorf("change-david-password logged in to %v", account.logins)
	}
}

// A run that stopped after it wrote its hash left the hash pending. The rerun keeps a pending hash
// of the typed password, replaces one of another password, and reboots without asking DAVid.
func TestChangeDavidPasswordFinishesAStoppedRun(t *testing.T) {
	for name, stoppedPassword := range map[string]string{"the typed password": "new david password", "another password": "stopped run's password"} {
		t.Run(name, func(t *testing.T) {
			account := provisioned(t)
			stopped, failure := addPasswordHash(nil, nil, "david-password-hash", stoppedPassword)
			if failure != "" {
				t.Fatal(failure)
			}
			account.parameters[account.settings.VMParameterPath+"pending-secrets"] = fakeParameter{value: fmt.Sprintf(`{"boot-request":"0123","david-password-hash":%q}`, stopped[0].Value)}
			account.answers["DAVid password for mailbox"] = "new david password"
			calls := len(account.aws.Calls)
			if failure := account.environment().changeDavidPassword(); failure != "" {
				t.Fatal(failure)
			}
			stored := account.storedSecrets["david-password-hash"]
			if !hashMatches(t, account.storedSecrets, "david-password-hash", "new david password") || (stored == stopped[0].Value) != (stoppedPassword == "new david password") {
				t.Errorf("the VM stored %q after the stopped run's %q", stored, stopped[0].Value)
			}
			if writes := account.writes(calls); !slices.Contains(writes, "EC2.RebootInstances") || account.parameter("pending-secrets") != "" || len(account.logins) != 0 {
				t.Errorf("writes %v, pending secrets left %q, logins %v", writes, account.parameter("pending-secrets"), account.logins)
			}
		})
	}
}

// While a stopped run's hash of the other password is pending, each command asks again for that
// password before it logs in to a server, and then takes one that differs. Its rerun changes nothing.
func TestChangePasswordRefusesThePendingOtherPassword(t *testing.T) {
	for _, tc := range []struct {
		name, label, key, otherKey, server string
		change                             func(environment) string
	}{
		{"change-david-password", "DAVid password for mailbox", "david-password-hash", "mail-password-hash", "david", environment.changeDavidPassword},
		{"change-mail-password", "Mail password for mailbox@example.org", "mail-password-hash", "david-password-hash", "solomail", environment.changeMailPassword},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := provisioned(t)
			other, failure := addPasswordHash(nil, nil, tc.otherKey, "the other server's new password")
			if failure != "" {
				t.Fatal(failure)
			}
			account.parameters[account.settings.VMParameterPath+"pending-secrets"] = fakeParameter{value: fmt.Sprintf(`{%q:%q}`, tc.otherKey, other[0].Value)}
			account.firstAnswers = map[string]string{tc.label: "the other server's new password"}
			account.answers[tc.label] = "a password of its own"
			prompts := len(account.prompts)
			if failure := tc.change(account.environment()); failure != "" {
				t.Fatal(failure)
			}
			if asked := account.prompts[prompts:]; !slices.Equal(asked, []string{tc.label, tc.label}) || !slices.Equal(account.logins, []string{tc.server}) {
				t.Errorf("%s asked %v and logged in to %v", tc.name, asked, account.logins)
			}
			if !hashMatches(t, account.storedSecrets, tc.key, "a password of its own") || account.storedSecrets[tc.otherKey] != other[0].Value || account.parameter("pending-secrets") != "" {
				t.Errorf("the VM stored %v, pending %q", account.storedSecrets, account.parameter("pending-secrets"))
			}
			account.mailAccepted = true
			calls := len(account.aws.Calls)
			if failure := tc.change(account.environment()); failure != "" || len(account.writes(calls)) != 0 {
				t.Errorf("the rerun gave %q and wrote %v", failure, account.writes(calls))
			}
		})
	}
}

// A rerun of provision while the VM exists waits for the boot request that the first run sent, and
// changes nothing once the boot secrets are gone.
func TestProvisionFinishesAStoppedWait(t *testing.T) {
	account := provisioned(t)
	calls := len(account.aws.Calls)
	if failure := account.environment().provision(); failure != "" || len(account.writes(calls)) != 0 {
		t.Fatalf("the rerun gave %q and wrote %v", failure, account.writes(calls))
	}
	account.parameters[account.settings.VMParameterPath+"pending-secrets"] = fakeParameter{value: `{"boot-request":"0123","tailscale-auth-key":"k"}`}
	account.console += "boot-configuration: stored boot request 0123\n"
	if failure := account.environment().provision(); failure != "" || !slices.Equal(account.writes(calls), []string{"SSM.DeleteParameters"}) {
		t.Errorf("the rerun of a stopped run gave %q and wrote %v", failure, account.writes(calls))
	}
}

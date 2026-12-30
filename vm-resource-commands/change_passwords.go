package resources

import (
	"commands"
	"vm-resources/certificates"
	"vm-resources/machine"
	"vm-resources/parameters"
)

// changePassword sends the VM a new hash, under key, of the password typed at label and reboots
// it, unless accepts reports that the VM's server takes it and no hash is pending under key. It
// asks again for a password whose hash is pending under otherKey, the other server's.
func (env environment) changePassword(label string, key string, otherKey string, accepts func(password string) (bool, string)) string {
	vmInstanceID, failure := env.requireVM()
	if failure != "" {
		return failure
	}
	pending, failure := parameters.FetchPendingSecrets(env.settings.VMParameterPath)
	if failure != "" {
		return failure
	}
	// The VM alone holds a stored hash, and a password goes only to its own server, so a pending
	// hash is all of the other password that the command can compare.
	password, failure := readDistinctPassword(label, func(password string) bool {
		otherHash, otherPending := valueOf(pending, otherKey)
		return otherPending && isHashOf(otherHash, password)
	})
	if failure != "" {
		return failure
	}
	if _, hashPending := valueOf(pending, key); !hashPending {
		accepted, failure := accepts(password)
		if failure != "" || accepted {
			return failure
		}
	}
	secrets, failure := addPasswordHash(nil, pending, key, password)
	if failure != "" {
		return failure
	}
	return env.rebootVM(vmInstanceID, secrets)
}

// changeMailPassword changes the password that solomail checks, which an IMAP login shows.
func (env environment) changeMailPassword() string {
	s := env.settings
	return env.changePassword(mailPasswordLabel(s.MailUser, s.Domain), parameters.MailPasswordHashSecret, parameters.DavidPasswordHashSecret, func(password string) (bool, string) {
		return machine.MailAccepts("solomail", s.MailUser, password)
	})
}

// changeDavidPassword changes the password that DAVid checks for the mail user's name.
func (env environment) changeDavidPassword() string {
	s := env.settings
	return env.changePassword(davidPasswordLabel(s.MailUser), parameters.DavidPasswordHashSecret, parameters.MailPasswordHashSecret, func(password string) (bool, string) {
		return machine.DavidAccepts("david", s.MailUser, password)
	})
}

// addDiskeyServerKeys adds the server's half of new keys for Diskey's port for jobs to secrets, and prints the jobs'
// half, which the output alone holds. A caller prints it before it sends the VM the other half.
func addDiskeyServerKeys(secrets []machine.KeyValue) ([]machine.KeyValue, string) {
	serverKeys, jobKeys, made := certificates.CreateDiskeyJobsPortKeys()
	if !made {
		return secrets, "certificates: the keys of diskey's port for jobs could not be made"
	}
	machine.WriteStdout(jobKeys + "\n")
	machine.Log("vm-resources printed the job-keys line, which every job takes as its secret and nothing else stores.")
	return append(secrets, machine.KeyValue{Key: commands.DiskeyServerKeysSecret, Value: serverKeys}), ""
}

// changeDiskeyJobKeys gives the VM and the jobs new keys, which ends the access of every holder of the earlier line.
func (env environment) changeDiskeyJobKeys() string {
	vmInstanceID, failure := env.requireVM()
	if failure != "" {
		return failure
	}
	secrets, failure := addDiskeyServerKeys(nil)
	if failure != "" {
		return failure
	}
	return env.rebootVM(vmInstanceID, secrets)
}

// smtpUserName names the IAM user whose access key logs solomail in to SES's SMTP interface.
const smtpUserName = "sealed-go-linux-ses-smtp"

// newRelayLogin gives smtpUserName one new access key, which replaces the user's earlier keys, and
// returns the key's ID with the relay password that SES derives from its secret. The user may send
// only as an address at the domain, through the domain's SES identity.
func (env environment) newRelayLogin() (string, string, string) {
	accountID, failure := machine.AccountID()
	if failure != "" {
		return "", "", failure
	}
	region := machine.Region()
	key, failure := machine.CreateSMTPAccessKey(smtpUserName, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ses:SendRawEmail","Resource":"arn:aws:ses:`+region+`:`+accountID+
		`:identity/`+env.settings.Domain+`","Condition":{"StringLike":{"ses:FromAddress":"*@`+env.settings.Domain+`"}}}]}`)
	if failure != "" {
		return "", "", failure
	}
	return key.ID, certificates.SESSMTPPassword(key.Secret, region), ""
}

// changeRelayPassword gives the VM a new SES login and reboots it. While a relay password is
// pending, a stopped run's login is the one it sends, so a rerun makes no second key.
func (env environment) changeRelayPassword() string {
	path := env.settings.VMParameterPath
	vmInstanceID, failure := env.requireVM()
	if failure != "" {
		return failure
	}
	pending, failure := parameters.FetchPendingSecrets(path)
	if failure != "" {
		return failure
	}
	var secrets []machine.KeyValue
	if _, relayPending := valueOf(pending, parameters.RelayPasswordSecret); !relayPending {
		username, password, failure := env.newRelayLogin()
		if failure != "" {
			return failure
		}
		// The username comes first, so a run that stops before the pending secret leaves no pending
		// password that pairs with the old username.
		stored, _, failure := parameters.Fetch(path, parameters.RelayUsername)
		if failure != "" {
			return failure
		}
		_, failure = putIfChanged(path, []machine.KeyValue{{Key: parameters.RelayUsername, Value: stored}},
			[]machine.KeyValue{{Key: parameters.RelayUsername, Value: username}})
		if failure != "" {
			return failure
		}
		secrets = []machine.KeyValue{{Key: parameters.RelayPasswordSecret, Value: password}}
	}
	return env.rebootVM(vmInstanceID, secrets)
}

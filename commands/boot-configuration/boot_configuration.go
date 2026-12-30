package main

import (
	"slices"
	"strings"

	"commands"
)

// fetchMatchingParameter returns the Parameter Store value of key and fails unless the whole value
// matches the pattern that patternName names. Caddy and mail senders parse the files that hold the value.
func fetchMatchingParameter(key string, patternName string) (string, bool) {
	answer, ok := readParameterValue(key)
	if !ok {
		return "", false
	}
	pattern, _ := commands.ValuePattern(patternName)
	value, ok := commands.MatchingValue(pattern, answer)
	if !ok {
		logLine("The Parameter Store value of " + key + " must match ^(" + pattern + ")$.")
	}
	return value, ok
}

// fetchWord returns the Parameter Store value of key and fails unless it is one run of printable
// characters, so it stays one line of an arguments file.
func fetchWord(key string) (string, bool) {
	answer, ok := readParameterValue(key)
	if !ok {
		return "", false
	}
	value, ok := commands.MatchingValue("[!-~]+", answer)
	if !ok {
		logLine("The parameter " + key + " is not one word.")
	}
	return value, ok
}

// BootConfiguration stores the pending secrets in the secret store, stateDirectory, and writes the
// files that the services read from Parameter Store's values and the secret store.
func BootConfiguration(stateDirectory string, runtimeDirectory string) bool {
	keys, ok := listParameterKeys()
	if !ok {
		return false
	}
	// The vm-resources commands remove pending-secrets from Parameter Store once a boot has stored
	// it, so each boot stores the pending secrets and reads them from the secret store. A key that
	// pending-secrets lacks keeps its stored value.
	if slices.Contains(keys, "pending-secrets") {
		pending, ok := readParameterValue("pending-secrets")
		if !ok || !StorePendingSecrets(stateDirectory, pending) || !syncDirectory(stateDirectory) {
			return false
		}
	}
	// The command that rebooted the VM waits on the console for its token, and then removes the
	// pending secrets from Parameter Store.
	if fileExists(stateDirectory + "/boot-request") {
		bootRequest, ok := readFile(stateDirectory + "/boot-request")
		if !ok || !writeStdout("stored boot request "+strings.TrimRight(bootRequest, "\n")+"\n") {
			return false
		}
	}

	domain, ok := fetchMatchingParameter("domain", "hostname")
	if !ok {
		return false
	}
	acmeEmail, ok := fetchMatchingParameter("acme-email", "email-address")
	if !ok {
		return false
	}
	websiteAliasDomains, ok := fetchMatchingParameter("website-alias-domains", "hostname-list")
	if !ok {
		return false
	}
	// An empty list of mail alias domains is stored as ",". Caddy serves the MTA-STS policy under
	// mta-sts.<alias> for each mail alias domain.
	mailAliasDomains, ok := fetchMatchingParameter("mail-alias-domains", "mail-alias-domains")
	if !ok {
		return false
	}
	mtaSTSAliasNames := ""
	recipients := domain
	if mailAliasDomains != "," {
		mtaSTSAliasNames = "mta-sts." + strings.ReplaceAll(mailAliasDomains, ", ", " mta-sts.")
		recipients += ", " + mailAliasDomains
	}
	publishesPGPKey := commands.PublishesPGPKey("/", fileExists)
	// Caddy reads this file with --envfile and fills the Caddyfile's {$VAR} placeholders from it.
	caddyEnvironment := "DOMAIN=" + domain + "\nACME_EMAIL=" + acmeEmail + "\nWEBSITE_ALIAS_DOMAINS=" + strings.ReplaceAll(websiteAliasDomains, ",", " ") + "\nMTA_STS_ALIAS_NAMES=" + mtaSTSAliasNames + "\nOPENPGPKEY_NAME="
	if publishesPGPKey {
		caddyEnvironment += commands.PGPKeyNameOf(domain)
	}
	if !writeFile("/run/caddy/environment", caddyEnvironment+"\n") {
		logLine("Writing /run/caddy/environment failed.")
		return false
	}

	// TS_DEBUG_ENV_FILE in /etc/confined.json names this file for tailscaled. Only the release test VM's instance role
	// selects Let's Encrypt's staging service. Each boot test starts from an empty /var and asks for new certificates
	// of the same names, and production limits how often it issues them for one set of names.
	parameterPath, ok := vmParameterPath()
	if !ok {
		return false
	}
	tailscaledEnvironment := ""
	if parameterPath == commands.ReleaseTestPath {
		tailscaledEnvironment = "TS_DEBUG_ACME_DIRECTORY_URL=https://acme-staging-v02.api.letsencrypt.org/directory\n"
	}
	if !writeFile("/run/tailscaled-environment/environment", tailscaledEnvironment) {
		logLine("Writing /run/tailscaled-environment/environment failed.")
		return false
	}

	// confined appends each line of a service's arguments file to its command as one argument.
	mailUser, ok := fetchWord("mail-user")
	if !ok {
		return false
	}
	dkimSelector, ok := fetchWord("dkim-selector")
	if !ok {
		return false
	}
	relayHost, ok := fetchMatchingParameter("relay-host", "hostname")
	if !ok {
		return false
	}
	relayUsername, ok := fetchMatchingParameter("relay-username", "access-key-id")
	if !ok {
		return false
	}
	mtaSTSMode, ok := fetchWord("mta-sts-mode")
	if !ok {
		return false
	}
	mtaSTSMaxAge, ok := fetchWord("mta-sts-max-age")
	if !ok {
		return false
	}
	solomailArguments := []string{"-hostname", "mail." + domain, "-recipients", recipients, "-user", mailUser, "-relay", relayHost + ":465",
		"-relay-user", relayUsername, "-dkim-domain", domain, "-dkim-selector", dkimSelector,
		"-mta-sts-mode", mtaSTSMode, "-mta-sts-max-age", mtaSTSMaxAge,
		"-delivery-socket", "/run/report-deliveries/socket", "-report-addresses", commands.ReportAddressOf(domain)}
	if publishesPGPKey {
		solomailArguments = append(solomailArguments, "-pgp-public-key", "/"+commands.PGPPublicKeyFile)
	}
	// A VM whose secret store lacks the keys serves diskey to the tailnet alone. fd/4 is the socket of port 7002.
	var diskeyArguments []string
	servesJobs := fileExists(stateDirectory + "/" + commands.DiskeyServerKeysSecret)
	if servesJobs {
		diskeyArguments = []string{"-jobs-listen", "fd/4", "-server-keys", "/run/diskey/server-keys"}
	}
	for _, file := range []struct {
		name      string
		arguments []string
	}{
		{"david-arguments", []string{"-user", mailUser}},
		{"diskey-arguments", diskeyArguments},
		{"solomail-arguments", solomailArguments},
	} {
		content := ""
		for _, argument := range file.arguments {
			content += argument + "\n"
		}
		if !writeFile(runtimeDirectory+"/"+file.name, content) {
			logLine("Writing " + file.name + " failed.")
			return false
		}
	}

	// giveSecret copies the secret of the secret store to destination, which only owner reads.
	giveSecret := func(secret string, owner int, destination string) bool {
		contents, ok := readFile(stateDirectory + "/" + secret)
		ok = ok && installSecretFile(destination, contents, owner)
		if !ok {
			logLine("Copying the secret " + secret + " to " + destination + " failed.")
		}
		return ok
	}
	// 2003 is david's user and group number.
	if !(giveSecret("david-password-hash", 2003, "/run/david/password-hash") &&
		giveSecret("mail-password-hash", commands.SolomailUser, "/run/solomail/password-hash") &&
		giveSecret("relay-password", commands.SolomailUser, "/run/solomail/relay-password") &&
		giveSecret("dkim-key", commands.SolomailUser, "/run/solomail/dkim-key.pem") &&
		giveSecret("desec-token", commands.SolomailUser, "/run/solomail/desec-token") &&
		giveSecret("diskey-admin-password-hash", commands.DiskeyUser, "/run/diskey/admin-password-hash") &&
		(!servesJobs || giveSecret(commands.DiskeyServerKeysSecret, commands.DiskeyUser, "/run/diskey/server-keys"))) {
		return false
	}
	// TailscaleUp needs the key only until the VM has joined, so a boot without one goes on.
	return !fileExists(stateDirectory+"/tailscale-auth-key") || giveSecret("tailscale-auth-key", 0, commands.TailscaleAuthKey)
}

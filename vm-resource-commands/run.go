// Package resources holds the commands of vm-resources. Each runs one operator task, and a rerun
// with unchanged arguments, settings, and secrets changes nothing.
package resources

import (
	"slices"
	"strconv"
	"strings"
	"vm-resources/awsconfig"
	"vm-resources/desec"
	"vm-resources/machine"
	"vm-resources/parameters"
	"vm-resources/prompt"
	"vm-resources/settings"
)

// command is one command's name, the usage of its arguments, what it does, and the function that runs it
// with the arguments after its name and returns its failure.
type command struct {
	name    string
	usage   string
	summary string
	run     func(arguments []string) string
}

const noArgumentsFailure = "the command takes no arguments"

// noArguments returns the run function of a command that takes no arguments and runs method on its
// environment.
func noArguments(method func(environment) string) func([]string) string {
	return func(arguments []string) string {
		if len(arguments) > 0 {
			return noArgumentsFailure
		}
		env, failure := loadEnvironment()
		if failure != "" {
			return failure
		}
		return method(env)
	}
}

// commandTable lists the commands in the order of their names, which usageText prints and Run
// dispatches by.
var commandTable = []command{
	{name: "apply-settings", summary: "Make the running deployment match settings.toml and infrastructure.yaml, and reboot the VM when it writes a parameter that differed", run: noArguments(environment.applySettings)},
	{name: "change-david-password", summary: "Send the VM a new DAVid password, and reboot it", run: noArguments(environment.changeDavidPassword)},
	{name: "change-diskey-job-keys", summary: "Send the VM new keys for Diskey's port for jobs, print the job-keys line, and reboot the VM", run: noArguments(environment.changeDiskeyJobKeys)},
	{name: "change-mail-password", summary: "Send the VM a new mail password, and reboot it", run: noArguments(environment.changeMailPassword)},
	{name: "change-relay-password", summary: "Give the VM a new SES login, and reboot it", run: noArguments(environment.changeRelayPassword)},
	{name: "create-codecommit-repositories", summary: "Create this repository's, the website's, and the projects' CodeCommit repositories", run: func(arguments []string) string {
		// The CodeCommit repositories that builds clone stay outside the stack, so
		// the operator can push before the first provision.
		if len(arguments) > 0 {
			return noArgumentsFailure
		}
		deploymentSettings, failure := loadSettingsAndAWS()
		if failure != "" {
			return failure
		}
		names := deploymentSettings.CodeCommitRepositories()
		for i := 0; i < len(names); i++ {
			found, failure := machine.GetRepository(names[i])
			if failure != "" {
				return failure
			}
			if !found {
				failure = machine.CreateRepository(names[i])
				if failure != "" {
					return failure
				}
				machine.Log("create-codecommit-repositories created the CodeCommit repository " + names[i] + ".")
			}
		}
		return ""
	}},
	{name: "create-ses-identity", summary: "Create the SES identity of <DOMAIN> and publish the DNS records that it needs", run: func(arguments []string) string {
		// SES holds the identity's DKIM tokens, so no typed value reaches a command line. Easy DKIM's
		// CNAME records point into the zone that SES names, and the MAIL FROM domain's MX and SPF records
		// let SPF align with <DOMAIN> for DMARC.
		if len(arguments) > 0 {
			return noArgumentsFailure
		}
		env, failure := loadEnvironment()
		if failure != "" {
			return failure
		}
		region, failure := awsconfig.Configure()
		if failure != "" {
			return failure
		}
		domain := env.settings.Domain
		mailFromDomain := "bounce." + domain
		identity, found, failure := machine.GetEmailIdentity(domain)
		if failure != "" {
			return failure
		}
		if !found {
			failure = machine.CreateEmailIdentity(domain)
			if failure != "" {
				return failure
			}
			machine.Log("create-ses-identity created the SES identity " + domain + " in " + region + ".")
			identity, _, failure = machine.GetEmailIdentity(domain)
			if failure != "" {
				return failure
			}
		}
		if len(identity.DKIMTokens) == 0 || identity.DKIMZone == nil {
			return "the SES identity of " + domain + " holds no Easy DKIM tokens, so it signs with a key that only SES holds, which this command cannot publish"
		}
		if identity.MailFromDomain == nil || *identity.MailFromDomain != mailFromDomain {
			failure = machine.PutEmailIdentityMailFromDomain(domain, mailFromDomain)
			if failure != "" {
				return failure
			}
			machine.Log("create-ses-identity set the MAIL FROM domain of " + domain + " to " + mailFromDomain + ".")
		}
		tokenManagementToken, failure := prompt.ReadDesecToken()
		if failure != "" {
			return failure
		}
		return env.withRunToken("create-ses-identity", tokenManagementToken, func(runToken desec.RunToken) string {
			var rrsets []plannedRRset
			for _, token := range identity.DKIMTokens {
				rrsets = appendRRset(rrsets, token+"._domainkey."+domain, "CNAME", token+"."+*identity.DKIMZone+".")
			}
			// SES accepts exactly one MX record at the MAIL FROM domain.
			rrsets = appendRRset(rrsets, mailFromDomain, "MX", "10 feedback-smtp."+region+".amazonses.com.")
			rrsets = appendSPF(rrsets, mailFromDomain, "v=spf1 include:amazonses.com ~all")
			_, written, failure := writeRRsets(runToken, rrsets)
			if failure != "" {
				return failure
			}
			if written {
				machine.Log("create-ses-identity wrote the SES records of " + domain + ".")
			} else {
				machine.Log("The SES records of " + domain + " are unchanged.")
			}
			return ""
		})
	}},
	{name: "deprovision", summary: "Remove everything provision made, the VM and its data included, once the operator confirms", run: noArguments(environment.deprovision)},
	{name: "provision", summary: "Create the deployment and its VM while no VM exists", run: noArguments(environment.provision)},
	{name: "region", summary: "Print the AWS region that settings.toml names", run: func(arguments []string) string {
		// region lets a shell that runs the AWS CLI take the region from settings.toml alone.
		if len(arguments) > 0 {
			return noArgumentsFailure
		}
		region, failure := awsconfig.Configure()
		if failure != "" {
			return failure
		}
		machine.WriteStdout(region + "\n")
		return ""
	}},
	{name: "remove-boot-secrets", summary: "Remove the boot secrets once the VM's console shows that a boot stored them", run: noArguments(func(env environment) string {
		path := env.settings.VMParameterPath
		pending, failure := parameters.FetchPendingSecrets(path)
		if failure != "" || len(pending) == 0 {
			return failure
		}
		vmInstanceID, failure := env.requireVM()
		if failure != "" {
			return failure
		}
		bootRequest, requested := valueOf(pending, parameters.BootRequestSecret)
		stored := false
		if requested {
			stored, failure = bootRequestStored(vmInstanceID, bootRequest)
			if failure != "" {
				return failure
			}
		}
		if !stored {
			return "the VM's console output holds no line from a boot that stored the boot secrets. Run again the command that stopped: provision waits for the VM's first boot, and change-david-password, change-diskey-job-keys, change-mail-password, and change-relay-password reboot the VM and remove them after its next boot (see README)"
		}
		return parameters.Delete(path, []string{parameters.PendingSecrets})
	})},
	{name: "request-ses-production-access", summary: "Ask AWS to lift the SES sandbox's limits once SES has verified the identity of <DOMAIN>", run: noArguments(func(env environment) string {
		// AWS leaves a request unchanged while it reviews it, and it names a verified identity as the
		// way to get a request approved faster, so the command asks once SES has verified the identity.
		region, failure := awsconfig.Configure()
		if failure != "" {
			return failure
		}
		account, failure := machine.GetEmailAccount()
		if failure != "" {
			return failure
		}
		if account.ProductionAccess {
			machine.Log("SES in " + region + " already lifts the sandbox's limits.")
			return ""
		}
		if account.ReviewStatus != nil {
			switch *account.ReviewStatus {
			case "PENDING":
				machine.Log("AWS is reviewing the request for SES in " + region + ".")
				return ""
			case "DENIED", "FAILED":
				return "AWS ended its review of the request for SES in " + region + " as " + *account.ReviewStatus + ", so this command stops without sending a second request"
			}
		}
		domain := env.settings.Domain
		identity, found, failure := machine.GetEmailIdentity(domain)
		if failure != "" {
			return failure
		}
		if !found || !identity.Verified {
			return "SES has not verified an identity for " + domain + " in " + region + ". Run create-ses-identity, and run this command again once SES verifies the identity"
		}
		failure = machine.RequestProductionAccess("https://" + domain)
		if failure != "" {
			return failure
		}
		machine.Log("request-ses-production-access asked AWS to lift the sandbox's limits for SES in " + region + ". AWS answers within 96 hours.")
		return ""
	})},
	{name: "reserve-address", summary: "Allocate the VM's Elastic IP address", run: func(arguments []string) string {
		// The address stays this account's across reprovisioning, so DNS never names an address that
		// AWS can give another account.
		if len(arguments) > 0 {
			return noArgumentsFailure
		}
		_, failure := awsconfig.Configure()
		if failure != "" {
			return failure
		}
		addresses, failure := machine.DescribeAddressesNamed(addressName)
		if failure != "" {
			return failure
		}
		if len(addresses) > 1 {
			return strconv.Itoa(len(addresses)) + " Elastic IP addresses are named " + addressName
		}
		if len(addresses) == 1 {
			return ""
		}
		publicIP, failure := machine.AllocateAddress(addressName)
		if failure != "" {
			return failure
		}
		machine.Log("reserve-address allocated " + publicIP + " as " + addressName + ".")
		return ""
	}},
	{name: "service-addresses", summary: "Print the address of each service that answers this machine's tailnet", run: func(arguments []string) string {
		if len(arguments) > 0 {
			return noArgumentsFailure
		}
		names := map[string]string{}
		for _, host := range []string{"solomail", "david", "diskey"} {
			name, failure := machine.TailnetName(host)
			if failure != "" {
				return failure
			}
			names[host] = name
		}
		machine.WriteStdout("IMAP                    " + names["solomail"] + ":993\n" +
			"Submission              " + names["solomail"] + ":465\n" +
			"Mail reports            https://" + names["solomail"] + "/\n" +
			"Calendars and contacts  https://" + names["david"] + "/\n" +
			"Files                   https://" + names["david"] + "/files\n" +
			"Diskey                  " + names["diskey"] + ":7001\n")
		return ""
	}},
	{name: "set-push-urls", summary: "Have git push in this checkout and in those beside it reach GitHub and CodeCommit", run: func(arguments []string) string {
		if len(arguments) > 0 {
			return noArgumentsFailure
		}
		deploymentSettings, failure := settings.Load("settings.toml")
		if failure != "" {
			return failure
		}
		codeCommitEndpoint := "https://git-codecommit." + deploymentSettings.Region + ".amazonaws.com"
		for _, repository := range deploymentSettings.CodeCommitRepositories() {
			checkout := "../" + repository
			if repository == deploymentSettings.Repository {
				checkout = "."
			}
			listed, failure := machine.Git(checkout, "remote", "get-url", "--push", "--all", "origin")
			if failure != "" {
				machine.Log("set-push-urls passes over " + repository + ". " + failure)
				continue
			}
			gitCommands := [][]string{{"config", "credential." + codeCommitEndpoint + ".helper", "!aws codecommit credential-helper $@"}, {"config", "credential." + codeCommitEndpoint + ".UseHttpPath", "true"}}
			codeCommitURL := codeCommitEndpoint + "/v1/repos/" + repository
			if pushURLs := strings.Split(listed, "\n"); !slices.Contains(pushURLs, codeCommitURL) {
				// A configured push URL replaces the fetch URL for pushes, so the fetch URL becomes a push URL too.
				if len(pushURLs) == 1 {
					gitCommands = append(gitCommands, []string{"remote", "set-url", "--push", "origin", pushURLs[0]})
				}
				gitCommands = append(gitCommands, []string{"remote", "set-url", "--add", "--push", "origin", codeCommitURL})
			}
			for _, gitArguments := range gitCommands {
				if _, failure := machine.Git(checkout, gitArguments...); failure != "" {
					return failure
				}
			}
		}
		return ""
	}},
	{name: "set-release-test-tailscale-key", summary: "Store the Tailscale auth key of the release test's update VM", run: noArguments(func(env environment) string {
		return storeTailscaleKey(env.settings.BuildParameterPath, env.settings.ReleaseTestTailscaleKeyParameter, "reusable auth key of the release test's tailnet")
	})},
	{name: "set-release-test-ephemeral-tailscale-key", summary: "Store the ephemeral Tailscale auth key of the release test's other nodes", run: noArguments(func(env environment) string {
		return storeTailscaleKey(env.settings.BuildParameterPath, env.settings.ReleaseTestEphemeralTailscaleKeyParameter, "reusable, ephemeral auth key of the release test's tailnet")
	})},
}

func storeTailscaleKey(path, key, label string) string {
	secret, failure := prompt.ReadTailscaleKey(label)
	if failure != "" {
		return failure
	}
	stored, _, failure := parameters.Fetch(path, key)
	if failure != "" || stored == secret {
		return failure
	}
	return parameters.Put(path, key, secret, true)
}

// usageText returns the usage of vm-resources, with one line for each command.
func usageText() string {
	usage := "Usage: ./vm-resources <command> [arguments]\n\nCommands:"
	for i := 0; i < len(commandTable); i++ {
		line := commandTable[i].name
		if commandTable[i].usage != "" {
			line = line + " " + commandTable[i].usage
		}
		for len(line) < 40 {
			line = line + " "
		}
		usage = usage + "\n  " + line + " " + commandTable[i].summary
	}
	return usage
}

// Run runs the command that arguments name, with the arguments after its name, and returns the
// exit status of the process. Each command returns through its deferred cleanup when a signal
// arrives.
func Run(arguments []string) int {
	if len(arguments) == 1 && (arguments[0] == "help" || arguments[0] == "-h" || arguments[0] == "--help") {
		machine.WriteStdout(usageText() + "\n")
		return 0
	}
	if len(arguments) < 1 {
		machine.Log(usageText())
		return 2
	}
	for i := 0; i < len(commandTable); i++ {
		if commandTable[i].name == arguments[0] {
			failure := commandTable[i].run(arguments[1:])
			if failure != "" {
				machine.Log("vm-resources " + arguments[0] + ": " + failure)
				return 1
			}
			return 0
		}
	}
	machine.Log("vm-resources has no command " + strconv.Quote(arguments[0]) + ".")
	machine.Log(usageText())
	return 2
}

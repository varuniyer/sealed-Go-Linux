package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"signed-go-build/sigv4"

	"commands"
)

var fetchInstanceRole = func() (string, bool) {
	fetchMetadata, ok := instanceMetadata()
	if !ok {
		return "", false
	}
	role, ok := fetchMetadata("iam/security-credentials/")
	return strings.TrimRight(role, "\n"), ok
}

// awsAPI calls the action target of the AWS service whose endpoint prefix is service with the JSON
// request, as the VM's instance role, and returns the response.
var awsAPI = func(service string, target string, request string) (string, bool) {
	fetchMetadata, ok := instanceMetadata()
	if !ok {
		return "", false
	}
	region, ok := fetchMetadata("placement/region")
	if !ok {
		return "", false
	}
	role, ok := fetchInstanceRole()
	if !ok {
		return "", false
	}
	answer, ok := fetchMetadata("iam/security-credentials/" + role)
	if !ok {
		return "", false
	}
	accessKeyID, secretAccessKey, sessionToken, ok := roleCredentials(answer)
	if !ok {
		logLine("IMDS's answer holds no usable credentials of the role.")
		return "", false
	}
	httpRequest, err := http.NewRequest("POST", "https://"+service+"."+region+".amazonaws.com/", strings.NewReader(request))
	if err != nil {
		logLine("The request for " + target + " failed: " + err.Error())
		return "", false
	}
	// Signature Version 4 signs a header's value without its outer spaces.
	signed := map[string]string{"host": httpRequest.URL.Host}
	for name, value := range map[string]string{
		"content-type":         "application/x-amz-json-1.1",
		"x-amz-date":           now().UTC().Format("20060102T150405Z"),
		"x-amz-security-token": sessionToken,
		"x-amz-target":         target,
	} {
		httpRequest.Header.Set(name, value)
		signed[name] = strings.TrimSpace(value)
	}
	requestSHA256 := sha256.Sum256([]byte(request))
	httpRequest.Header.Set("Authorization", sigv4.Authorization(accessKeyID, secretAccessKey, region, service, "POST", "/", hex.EncodeToString(requestSHA256[:]), signed))
	return send(target, httpRequest)
}

// vmParameterPath returns the Parameter Store path of the VM's keys, which its instance role selects: the
// deployment's VM, or the VM that tests a release before it is published, which runs the same image.
func vmParameterPath() (string, bool) {
	role, ok := fetchInstanceRole()
	if role == commands.ReleaseTestName {
		return commands.ReleaseTestPath, ok
	}
	// The vm-resources commands write the deployment's keys under this path.
	return "/sealed-go-linux-vm/", ok
}

// roleCredentials returns the role's credentials in answer, IMDS's JSON object with AccessKeyId,
// SecretAccessKey, and Token, and fails unless each is a printable string.
func roleCredentials(answer string) (accessKeyID string, secretAccessKey string, sessionToken string, ok bool) {
	start, ok := commands.DocumentStart(answer)
	if !ok {
		return "", "", "", false
	}
	accessKeyID, ok = commands.MemberTextAt(answer, start, "AccessKeyId")
	if !ok || !isPrintable(accessKeyID) {
		return "", "", "", false
	}
	secretAccessKey, ok = commands.MemberTextAt(answer, start, "SecretAccessKey")
	if !ok || !isPrintable(secretAccessKey) {
		return "", "", "", false
	}
	sessionToken, ok = commands.MemberTextAt(answer, start, "Token")
	if !ok || !isPrintable(sessionToken) {
		return "", "", "", false
	}
	return accessKeyID, secretAccessKey, sessionToken, true
}

// isPrintable reports whether text is printable ASCII, which AppendQuoted writes as a JSON string
// of the same text.
func isPrintable(text string) bool {
	return !strings.ContainsFunc(text, func(r rune) bool { return r < 0x20 || r > 0x7E })
}

func quote(text string) string {
	return string(commands.AppendQuoted(nil, text))
}

func readParameterValue(key string) (string, bool) {
	path, ok := vmParameterPath()
	if !ok {
		return "", false
	}
	answer, ok := awsAPI("ssm", "AmazonSSM.GetParameter", "{\"Name\":"+quote(path+key)+",\"WithDecryption\":true}")
	if !ok {
		return "", false
	}
	start, ok := commands.DocumentStart(answer)
	if !ok {
		logLine("Parameter Store's answer is no JSON object.")
		return "", false
	}
	parameter, ok := commands.MemberValue(answer, start, "Parameter")
	if !ok {
		logLine("Parameter Store's answer holds no parameter.")
		return "", false
	}
	value, ok := commands.MemberTextAt(answer, parameter, "Value")
	if !ok {
		logLine("Parameter Store's answer holds no value.")
	}
	return value, ok
}

func listParameterKeys() ([]string, bool) {
	// Parameter Store lists at most ten parameters for each call, and NextToken names the next page.
	path, ok := vmParameterPath()
	if !ok {
		return nil, false
	}
	var names []string
	request := "{\"Path\":" + quote(path) + "}"
	for {
		page, ok := awsAPI("ssm", "AmazonSSM.GetParametersByPath", request)
		if !ok {
			return nil, false
		}
		start, ok := commands.DocumentStart(page)
		if !ok {
			logLine("Parameter Store's page is no JSON object.")
			return nil, false
		}
		parameters, ok := commands.MemberValue(page, start, "Parameters")
		if !ok {
			logLine("Parameter Store's page holds no parameters.")
			return nil, false
		}
		items, ok := commands.ItemStarts(page, parameters)
		if !ok {
			logLine("Parameter Store's parameters are no JSON array.")
			return nil, false
		}
		for _, item := range items {
			name, ok := commands.MemberTextAt(page, item, "Name")
			if !ok {
				logLine("A parameter of Parameter Store's page has no name.")
				return nil, false
			}
			names = append(names, strings.TrimPrefix(name, path))
		}
		next, found := commands.MemberValue(page, start, "NextToken")
		if !found || page[next] == 'n' {
			return names, true
		}
		token, ok := commands.StringAt(page, next)
		if !ok {
			logLine("Parameter Store's NextToken is no string.")
			return nil, false
		}
		request = "{\"Path\":" + quote(path) + ",\"NextToken\":" + quote(token) + "}"
	}
}

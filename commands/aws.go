package commands

import (
	"net/http"
	"strconv"
)

// imdsURL names the instance metadata service, an address that confined.json's packet filter restricts.
const imdsURL = "http://169.254.169.254/latest"

// Send sends request and returns the body of a successful answer. It logs any other outcome, and
// purpose names the request in that line, because a header can hold a secret.
func Send(purpose string, request *http.Request) (string, bool) {
	status, body, err := httpSend(request)
	if err != nil {
		logLine(purpose + " failed: " + err.Error())
		return "", false
	}
	if status < 200 || status >= 300 {
		logLine(purpose + " answered HTTP status " + strconv.Itoa(status) + ".")
		return "", false
	}
	return body, true
}

// InstanceMetadata returns a function that reads a path under IMDS's meta-data with one session token.
func InstanceMetadata() (func(path string) (string, bool), bool) {
	tokenRequest, err := http.NewRequest("PUT", imdsURL+"/api/token", nil)
	if err != nil {
		return nil, false
	}
	tokenRequest.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	token, ok := Send("The request for an IMDS token", tokenRequest)
	return func(path string) (string, bool) {
		metadataRequest, err := http.NewRequest("GET", imdsURL+"/meta-data/"+path, nil)
		if err != nil {
			return "", false
		}
		metadataRequest.Header.Set("X-aws-ec2-metadata-token", token)
		return Send("The IMDS request for "+path, metadataRequest)
	}, ok
}

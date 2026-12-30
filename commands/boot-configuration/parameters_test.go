package main

import (
	"io"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestFetchParameterOneKey(t *testing.T) {
	m := installFakeMachine(t)
	m.awsAnswers[`ssm AmazonSSM.GetParameter {"Name":"/sealed-go-linux-vm/domain","WithDecryption":true}`] = `{"Parameter":{"Name":"/sealed-go-linux-vm/domain","Value":"example.org\nline"}}`
	if value, ok := readParameterValue("domain"); !ok || value != "example.org\nline" {
		t.Errorf("value %q, logs %v, requests %v", value, m.logs, m.awsRequests)
	}
	for _, answer := range []string{`[`, `{}`, `{"Parameter":{}}`, `{"Parameter":{"Value":1}}`} {
		m := installFakeMachine(t)
		m.awsAnswers[`ssm AmazonSSM.GetParameter {"Name":"/sealed-go-linux-vm/k","WithDecryption":true}`] = answer
		if _, ok := readParameterValue("k"); ok {
			t.Errorf("readParameterValue accepted the answer %q", answer)
		}
	}
	installFakeMachine(t)
	if _, ok := readParameterValue("k"); ok {
		t.Error("readParameterValue succeeded when the call failed")
	}
}

func TestListParameterKeysReadsEveryPage(t *testing.T) {
	m := installFakeMachine(t)
	m.awsAnswers[`ssm AmazonSSM.GetParametersByPath {"Path":"/sealed-go-linux-vm/"}`] = `{"Parameters":[{"Name":"/sealed-go-linux-vm/b"},{"Name":"/sealed-go-linux-vm/a"}],"NextToken":"t\"1"}`
	m.awsAnswers[`ssm AmazonSSM.GetParametersByPath {"Path":"/sealed-go-linux-vm/","NextToken":"t\"1"}`] = `{"Parameters":[{"Name":"/sealed-go-linux-vm/c"}],"NextToken":null}`
	if keys, ok := listParameterKeys(); !ok || !slices.Equal(keys, []string{"b", "a", "c"}) || len(m.awsRequests) != 2 {
		t.Errorf("keys %q, requests %v, logs %v", keys, m.awsRequests, m.logs)
	}
	bad := []string{`[`, `{}`, `{"Parameters":{}}`, `{"Parameters":[{}]}`, `{"Parameters":[],"NextToken":1}`}
	for _, page := range bad {
		m := installFakeMachine(t)
		m.awsAnswers[`ssm AmazonSSM.GetParametersByPath {"Path":"/sealed-go-linux-vm/"}`] = page
		if _, ok := listParameterKeys(); ok {
			t.Errorf("listParameterKeys accepted the page %q", page)
		}
	}
	m = installFakeMachine(t)
	m.awsAnswers[`ssm AmazonSSM.GetParametersByPath {"Path":"/sealed-go-linux-vm/"}`] = `{"Parameters":[]}`
	if keys, ok := listParameterKeys(); !ok || len(keys) != 0 {
		t.Errorf("an empty page gives %q", keys)
	}
}

func TestParameterPathFollowsTheRole(t *testing.T) {
	m := installFakeMachine(t)
	fetchInstanceRole = func() (string, bool) { return "sealed-go-linux-release-test-vm", true }
	m.awsAnswers[`ssm AmazonSSM.GetParameter {"Name":"/sealed-go-linux-release-test/domain","WithDecryption":true}`] = `{"Parameter":{"Value":"test.example"}}`
	if value, ok := readParameterValue("domain"); !ok || value != "test.example" {
		t.Errorf("readParameterValue = %q, %v", value, ok)
	}
}

// Each expected signature is curl 8.21.0's, from --aws-sigv4 'aws:amz:us-east-2:ssm' for the same request.
func TestAwsAPISignsItsRequestsAsCurlDoes(t *testing.T) {
	// installFakeMachine replaces awsAPI and fetchInstanceRole, which this test calls.
	signedAPI, instanceRole := awsAPI, fetchInstanceRole
	m := installFakeMachine(t)
	awsAPI, fetchInstanceRole = signedAPI, instanceRole
	savedNow, savedMetadata, savedSend := now, instanceMetadata, send
	t.Cleanup(func() { now, instanceMetadata, send = savedNow, savedMetadata, savedSend })
	now = func() time.Time { return time.Date(2026, 12, 23, 12, 28, 59, 0, time.UTC) }
	instanceMetadata = func() (func(path string) (string, bool), bool) {
		return func(path string) (string, bool) {
			answer, ok := map[string]string{
				"placement/region":          "us-east-2",
				"iam/security-credentials/": "sealed-go-linux-vm\n",
				// Signature Version 4 signs a value without its outer spaces, so each signature is the one of tok==.
				"iam/security-credentials/sealed-go-linux-vm": `{"AccessKeyId":"ASIAFAKE","SecretAccessKey":"s3cr+/et","Token":" tok== "}`,
			}[path]
			return answer, ok
		}, true
	}
	accepted := true
	var purpose, sent string
	var header http.Header
	send = func(sendPurpose string, request *http.Request) (string, bool) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		purpose, sent, header = sendPurpose, request.Method+" "+request.URL.String()+" "+string(body), request.Header
		return "answer", accepted
	}
	for _, c := range []struct{ target, request, signature string }{
		{"AmazonSSM.GetParameter", `{"Name":"/sealed-go-linux-vm/domain","WithDecryption":true}`, "2c934fe89ce2de1cbf54cff48032f6f66e9f802c9ae983b512d41d020f8ba2ce"},
		{"AmazonSSM.GetParametersByPath", `{"Path":"/sealed-go-linux-vm/"}`, "110e162d32b26541be5432b55c860c21600a96888e2df4412c40566cad8db9e2"},
		{"AmazonSSM.GetParametersByPath", `{"Path":"/sealed-go-linux-vm/","NextToken":"t\"1"}`, "8d30c710c2c08831204755d7ed5183bcd4fd762b450485578642971fa0573048"},
	} {
		answer, ok := awsAPI("ssm", c.target, c.request)
		if !ok || answer != "answer" || purpose != c.target || sent != "POST https://ssm.us-east-2.amazonaws.com/ "+c.request {
			t.Errorf("%s: answer %q, %v, purpose %q, sent %q, logs %q", c.target, answer, ok, purpose, sent, m.logs)
		}
		want := http.Header{}
		for name, value := range map[string]string{
			"Content-Type": "application/x-amz-json-1.1", "X-Amz-Date": "20261223T122859Z", "X-Amz-Security-Token": " tok== ", "X-Amz-Target": c.target,
			"Authorization": "AWS4-HMAC-SHA256 Credential=ASIAFAKE/20261223/us-east-2/ssm/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=" + c.signature,
		} {
			want.Set(name, value)
		}
		if !maps.EqualFunc(header, want, slices.Equal[[]string]) {
			t.Errorf("%s: headers %v, want %v", c.target, header, want)
		}
	}
	accepted = false
	if _, ok := awsAPI("ssm", "AmazonSSM.GetParameter", "{}"); ok {
		t.Error("awsAPI passed a call that send refused")
	}
	instanceMetadata = func() (func(path string) (string, bool), bool) {
		return func(path string) (string, bool) {
			answer, ok := map[string]string{"placement/region": "us-east-2", "iam/security-credentials/": "r", "iam/security-credentials/r": `{"AccessKeyId":"A","SecretAccessKey":"S"}`}[path]
			return answer, ok
		}, true
	}
	if _, ok := awsAPI("ssm", "AmazonSSM.GetParameter", "{}"); ok || m.logs[len(m.logs)-1] != "IMDS's answer holds no usable credentials of the role." {
		t.Errorf("credentials without a token: %v, logs %q", ok, m.logs)
	}
}

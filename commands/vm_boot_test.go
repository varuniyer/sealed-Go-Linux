package commands

import (
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeBoot records what a step or service of the boot does beyond what fakeMachine records.
type fakeBoot struct {
	*fakeMachine
	commands []string
	// failing holds how many more times a command line that starts with each key fails.
	failing map[string]int
	outputs map[string]string
	secrets map[string]int
	owners  map[string]int
	links   map[string]string
	clock   time.Time
	synced  []string
}

func installFakeBoot(t *testing.T) *fakeBoot {
	t.Helper()
	m := &fakeBoot{fakeMachine: installFakeMachine(t), failing: map[string]int{}, outputs: map[string]string{}, secrets: map[string]int{}, owners: map[string]int{}, links: map[string]string{}}
	savedNow, savedPause, savedRun, savedOutput := now, pause, runCommand, commandOutput
	savedExists, savedHolds, savedInstall := fileExists, fileHoldsBytes, installSecretFile
	savedOwner, savedSymlink, savedSync, savedSend := changeOwner, symlink, syncDirectory, httpSend
	t.Cleanup(func() {
		now, pause, runCommand, commandOutput = savedNow, savedPause, savedRun, savedOutput
		fileExists, fileHoldsBytes, installSecretFile = savedExists, savedHolds, savedInstall
		changeOwner, symlink, syncDirectory, httpSend = savedOwner, savedSymlink, savedSync, savedSend
	})
	now = func() time.Time { return m.clock }
	pause = func(d time.Duration) { m.clock = m.clock.Add(d) }
	run := func(commandLine []string) bool {
		line := strings.Join(commandLine, " ")
		m.commands = append(m.commands, line)
		for prefix, left := range m.failing {
			if strings.HasPrefix(line, prefix) && left > 0 {
				m.failing[prefix]--
				return false
			}
		}
		return true
	}
	runCommand = run
	commandOutput = func(commandLine []string) (string, bool) {
		ok := run(commandLine)
		return m.outputs[strings.Join(commandLine[2:], " ")], ok
	}
	fileExists = func(path string) bool { _, ok := m.files[path]; return ok }
	fileHoldsBytes = func(path string) bool { return m.files[path] != "" }
	installSecretFile = func(path string, contents string, owner int) bool {
		m.files[path], m.secrets[path] = contents, owner
		return true
	}
	changeOwner = func(path string, owner int) bool { m.owners[path] = owner; return true }
	symlink = func(target string, path string) bool { m.links[path] = target; return true }
	syncDirectory = func(path string) bool { m.synced = append(m.synced, path); return true }
	return m
}

func TestOnlyInstallRunCommandAssignsTheFunctionsThatStartAProgram(t *testing.T) {
	m := installFakeMachine(t)
	if runCommand != nil || commandOutput != nil {
		t.Fatal("The package assigns runCommand or commandOutput at its start.")
	}
	t.Cleanup(func() { runCommand, commandOutput = nil, nil })
	InstallRunCommand()
	// The test's own program prints the name of this test under the argument and runs none.
	itself := []string{os.Args[0], "-test.list=^" + t.Name() + "$"}
	if output, ok := commandOutput(itself); !ok || output != t.Name()+"\n" {
		t.Errorf("commandOutput returned %q, %v", output, ok)
	}
	if !runCommand(itself) || len(m.logs) != 0 {
		t.Errorf("runCommand failed or logged %q", m.logs)
	}
	if runCommand([]string{t.TempDir() + "/missing"}) || len(m.logs) != 1 {
		t.Errorf("a missing program passed or logged %q", m.logs)
	}
}

func TestTailscaleUp(t *testing.T) {
	for _, c := range []struct {
		state, key string
		withKey    bool
	}{{"NeedsLogin", "k", true}, {"Running", "k", false}, {"NeedsLogin", "", false}} {
		m := installFakeBoot(t)
		m.files[tailscaleAuthKey] = c.key
		m.outputs["status --json --peers=false"] = `{"BackendState": "` + c.state + `", "MagicDNSSuffix": "tail1.ts.net"}`
		cli := "/usr/bin/tailscale --socket=/run/tailscale/tailscaled.sock "
		m.failing = map[string]int{cli + "status": 1, cli + "up": 1, cli + "cert": 2}
		if !TailscaleUp() {
			t.Fatalf("logs %v", m.logs)
		}
		up := cli + "up --accept-dns=false --netfilter-mode=off --hostname=sealed-go-linux-vm --timeout=30s"
		if c.withKey {
			up += " --auth-key=file:" + tailscaleAuthKey
		}
		status := cli + "status --json --peers=false"
		cert := cli + "cert --cert-file=/run/diskey-certificate/certificate.pem --key-file=/run/diskey-certificate/key.pem diskey.tail1.ts.net"
		want := []string{status, status, up, status, up,
			cli + "serve --service=svc:david --https=443 unix:/run/tailnet-backends/david",
			cli + "serve --service=svc:solomail --tls-terminated-tcp=465 unix:/run/tailnet-backends/submission",
			cli + "serve --service=svc:solomail --tls-terminated-tcp=993 unix:/run/tailnet-backends/imap",
			cli + "serve --service=svc:solomail --https=443 unix:/run/tailnet-backends/reports",
			cli + "serve --service=svc:diskey --tcp=7001 unix:/run/tailnet-backends/diskey",
			status, cert, cert, cert}
		if !slices.Equal(m.commands, want) || m.owners["/run/diskey-certificate/key.pem"] != 2004 || m.clock.Sub(time.Time{}) != 2*5*time.Second+2*time.Minute {
			t.Errorf("state %s: commands %q, owners %v, waited %v", c.state, m.commands, m.owners, m.clock.Sub(time.Time{}))
		}
	}
	m := installFakeBoot(t)
	m.outputs["status --json --peers=false"] = `{"BackendState":"Running"}`
	if TailscaleUp() {
		t.Error("a status without a MagicDNS suffix was accepted")
	}
	m = installFakeBoot(t)
	m.failing["/usr/bin/tailscale --socket=/run/tailscale/tailscaled.sock serve"] = 1
	if TailscaleUp() || len(m.owners) != 0 {
		t.Error("a failed serve was accepted")
	}
}

func TestWaitForDefaultRoute(t *testing.T) {
	header := "Iface\tDestination\tGateway\n"
	m := installFakeBoot(t)
	m.files["/proc/net/route"] = header + "eth0\t00001FAC\t00000000\n"
	pause = func(d time.Duration) {
		m.clock = m.clock.Add(d)
		m.files["/proc/net/route"] = header + "eth0\t00000000\t01001FAC\n"
	}
	if !WaitForDefaultRoute() {
		t.Errorf("logs %v", m.logs)
	}
	m = installFakeBoot(t)
	m.files["/proc/net/route"] = header
	if WaitForDefaultRoute() || m.clock.Sub(time.Time{}) != 90*time.Second {
		t.Errorf("waited %v without a default route", m.clock.Sub(time.Time{}))
	}
}

func TestLinkPhc(t *testing.T) {
	m := installFakeBoot(t)
	m.files["/sys/class/ptp/ptp0/clock_name"] = "kvm\n"
	// listDirectory of the fake lists files alone, so the test adds each clock's directory as a file.
	m.files["/sys/class/ptp/ptp0"] = ""
	pause = func(time.Duration) {
		m.files["/sys/class/ptp/ptp1"] = ""
		m.files["/sys/class/ptp/ptp1/clock_name"] = "ena-ptp-05\n"
	}
	// 2010 is the user of phc-clock-sync in confined.json.
	if !LinkPhc() || m.links["/dev/ptp_ena"] != "ptp1" || m.owners["/dev/ptp1"] != 2010 {
		t.Errorf("links %v, owners %v, logs %v", m.links, m.owners, m.logs)
	}
}

// The expected header is curl 8.21.0's, from --aws-sigv4 'aws:amz:us-east-2:ssm' for the same request.
func TestAuthorizationAgreesWithCurl(t *testing.T) {
	got := authorization("ASIAFAKE", "s3cr+/et", "us-east-2", "ssm", [][2]string{
		{"content-type", "application/x-amz-json-1.1"}, {"host", "ssm.us-east-2.amazonaws.com"}, {"x-amz-date", "20261223T122859Z"},
		{"x-amz-security-token", "tok=="}, {"x-amz-target", "AmazonSSM.GetParameter"}},
		`{"Name":"/sealed-go-linux-vm/domain","WithDecryption":true}`)
	want := "AWS4-HMAC-SHA256 Credential=ASIAFAKE/20261223/us-east-2/ssm/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=2c934fe89ce2de1cbf54cff48032f6f66e9f802c9ae983b512d41d020f8ba2ce"
	if got != want {
		t.Errorf("authorization = %q, want %q", got, want)
	}
}

func TestAwsAPI(t *testing.T) {
	// installFakeMachine, which installFakeBoot calls, replaces awsAPI, which this test calls.
	signedAPI := awsAPI
	m := installFakeBoot(t)
	awsAPI = signedAPI
	var requests []string
	status := 200
	httpSend = func(request *http.Request) (int, string, error) {
		body := ""
		if request.Body != nil {
			data, _ := io.ReadAll(request.Body)
			body = string(data)
		}
		requests = append(requests, request.Method+" "+request.URL.String())
		switch request.URL.Path {
		case "/latest/api/token":
			return 200, "imds-token", nil
		case "/latest/meta-data/placement/region":
			return 200, "us-east-2", nil
		case "/latest/meta-data/iam/security-credentials/":
			return 200, "sealed-go-linux-vm\n", nil
		case "/latest/meta-data/iam/security-credentials/sealed-go-linux-vm":
			return 200, `{"AccessKeyId":"A","SecretAccessKey":"S","Token":"T"}`, nil
		}
		if body != "{}" || request.Header.Get("x-amz-target") != "Target" || !strings.Contains(request.Header.Get("Authorization"), "/us-east-2/ssm/aws4_request,") {
			t.Errorf("request %v %q", request.Header, body)
		}
		return status, "answer", nil
	}
	if answer, ok := awsAPI("ssm", "Target", "{}"); !ok || answer != "answer" || requests[len(requests)-1] != "POST https://ssm.us-east-2.amazonaws.com/" {
		t.Errorf("answer %q, requests %v, logs %v", answer, requests, m.logs)
	}
	status = 400
	if _, ok := awsAPI("ssm", "Target", "{}"); ok || m.logs[len(m.logs)-1] != "Target answered HTTP status 400." {
		t.Errorf("a refused call: logs %q", m.logs)
	}
}

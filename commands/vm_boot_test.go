package commands

import (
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
	owners  map[string]int
	links   map[string]string
	clock   time.Time
}

func installFakeBoot(t *testing.T) *fakeBoot {
	t.Helper()
	m := &fakeBoot{fakeMachine: installFakeMachine(t), failing: map[string]int{}, outputs: map[string]string{}, owners: map[string]int{}, links: map[string]string{}}
	savedNow, savedPause, savedRun, savedOutput := now, pause, runCommand, commandOutput
	savedHolds, savedOwner, savedSymlink, savedSend := fileHoldsBytes, changeOwner, symlink, httpSend
	t.Cleanup(func() {
		now, pause, runCommand, commandOutput = savedNow, savedPause, savedRun, savedOutput
		fileHoldsBytes, changeOwner, symlink, httpSend = savedHolds, savedOwner, savedSymlink, savedSend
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
	fileHoldsBytes = func(path string) bool { return m.files[path] != "" }
	changeOwner = func(path string, owner int) bool { m.owners[path] = owner; return true }
	symlink = func(target string, path string) bool { m.links[path] = target; return true }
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
		m.files[TailscaleAuthKey] = c.key
		m.outputs["status --json --peers=false"] = `{"BackendState": "` + c.state + `", "MagicDNSSuffix": "tail1.ts.net"}`
		cli := "/usr/bin/tailscale --socket=/run/tailscale/tailscaled.sock "
		m.failing = map[string]int{cli + "status": 1, cli + "up": 1, cli + "cert": 2}
		if !TailscaleUp() {
			t.Fatalf("logs %v", m.logs)
		}
		up := cli + "up --accept-dns=false --netfilter-mode=off --hostname=sealed-go-linux-vm --timeout=30s"
		if c.withKey {
			up += " --auth-key=file:" + TailscaleAuthKey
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

func TestInstanceMetadataSendsItsTokenAndSendLogsARefusal(t *testing.T) {
	m := installFakeBoot(t)
	httpSend = func(request *http.Request) (int, string, error) {
		if request.Method == "PUT" && request.URL.String() == "http://169.254.169.254/latest/api/token" && request.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "60" {
			return 200, "imds-token", nil
		}
		if request.Method != "GET" || request.URL.String() != "http://169.254.169.254/latest/meta-data/placement/region" || request.Header.Get("X-aws-ec2-metadata-token") != "imds-token" {
			t.Errorf("request %s %s %v", request.Method, request.URL, request.Header)
		}
		return 200, "us-east-2", nil
	}
	fetchMetadata, ok := InstanceMetadata()
	if region, read := fetchMetadata("placement/region"); !ok || !read || region != "us-east-2" || len(m.logs) != 0 {
		t.Errorf("region %q, %v, %v, logs %q", region, ok, read, m.logs)
	}
	httpSend = func(*http.Request) (int, string, error) { return 400, "refused", nil }
	request, err := http.NewRequest("POST", "https://ssm.us-east-2.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := Send("Target", request); ok || len(m.logs) != 1 || m.logs[0] != "Target answered HTTP status 400." {
		t.Errorf("a refused call: %v, logs %q", ok, m.logs)
	}
}

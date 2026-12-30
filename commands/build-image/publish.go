package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"commands/versionlist"

	"github.com/varuniyer/EROFS-verity-image/uefivars"
)

// publish uploads the release's files to its own directory and then moves latest, so latest names only files that
// the bucket holds. The release bucket refuses to replace a release's object, and the test bucket takes the files
// of a candidate again after a failed test.
func (b *build) publish(bucket string, release int) error {
	var onlyNew []string
	if bucket == b.releaseBucket {
		onlyNew = []string{"--if-none-match", "*"}
	}
	for _, file := range []string{"image", "kernel", "signed-pcr-policy"} {
		if err := run(append([]string{"aws", "s3api", "put-object", "--bucket", bucket, "--key", "releases/" + strconv.Itoa(release) + "/" + file,
			"--body", releaseDirectory + "/" + file}, onlyNew...)...); err != nil {
			return err
		}
	}
	return run("aws", "s3api", "put-object", "--bucket", bucket, "--key", "latest", "--body", releaseDirectory+"/latest")
}

// removeAMI deregisters the AMI of that name, if one exists, and deletes its snapshot.
func removeAMI(name string) error {
	image, err := capture("aws", "ec2", "describe-images", "--owners", "self", "--filters", "Name=name,Values="+name, "--query", "Images[].[ImageId,BlockDeviceMappings[0].Ebs.SnapshotId]", "--output", "text")
	if err != nil {
		return err
	}
	fields := strings.Fields(image)
	if len(fields) != 2 {
		return nil
	}
	if err := run("aws", "ec2", "deregister-image", "--image-id", fields[0]); err != nil {
		return err
	}
	return run("aws", "ec2", "delete-snapshot", "--snapshot-id", fields[1])
}

// registerAMI registers the snapshot of a release's first disk as an AMI and returns its ID. The Secure Boot
// certificate is the firmware's platform key, key exchange key, and signature database.
func (b *build) registerAMI(name, snapshot string, release int) (string, error) {
	certificate, err := secureBootCertificate()
	if err != nil {
		return "", err
	}
	// The build's role registers only an AMI whose Name tag is VM_AMI_NAME, the release test's candidate included.
	// The GUID names the owner of the firmware's Secure Boot entries, and a fixed one keeps PCR 7 the same for every VM.
	return capture("aws", "ec2", "register-image",
		"--name", name,
		"--architecture", "arm64",
		"--boot-mode", "uefi",
		"--tpm-support", "v2.0",
		"--ena-support",
		"--virtualization-type", "hvm",
		"--root-device-name", "/dev/sda1",
		"--block-device-mappings", "DeviceName=/dev/sda1,Ebs={SnapshotId="+snapshot+",VolumeType=gp3}",
		"--tag-specifications", "ResourceType=image,Tags=[{Key=Name,Value="+b.settings["VM_AMI_NAME"]+"},{Key="+releaseTag+",Value="+strconv.Itoa(release)+"}]",
		"--uefi-data", uefivars.Encode(certificate, "6e0c3a2a-58c5-4b0b-9d2f-7b7a3c1f4e11", time.Now()),
		"--query", "ImageId", "--output", "text")
}

const dependenciesFile = "dependencies.txt"

// runSignedGoBuildWithToken runs signed-go-build under the token that set-github-token stores, which reaches it in its
// environment, and returns false for a deployment without a token.
func (b *build) runSignedGoBuildWithToken(arguments ...string) (bool, error) {
	token, err := capture("aws", "ssm", "get-parameters", "--names", b.settings["BUILD_PARAMETER_PATH"]+b.settings["GITHUB_TOKEN_PARAMETER"], "--with-decryption", "--query", "Parameters[].Value", "--output", "text")
	if err != nil {
		return false, err
	}
	// The query prints nothing where Parameter Store holds no token.
	fields := strings.Fields(token)
	if len(fields) == 0 {
		return false, nil
	}
	if err := os.Setenv("GITHUB_TOKEN", fields[0]); err != nil {
		return false, err
	}
	defer os.Unsetenv("GITHUB_TOKEN")
	return true, run(append([]string{"signed-go-build"}, arguments...)...)
}

// recordCommitStatus records failure, the error that stopped the build or nil, as the status `build` of this
// repository's commit at GitHub. For a deployment whose Parameter Store lacks the token, it returns nil.
func (b *build) recordCommitStatus(failure error) error {
	commit, err := headCommit(".")
	if err != nil {
		return err
	}
	state, description := "success", "The checks passed, and the build published its release."
	switch {
	case errors.Is(failure, errNoPassedVerdict):
		state, description = "failure", "The build publishes only under a passed test verdict that covers its sources."
	case failure != nil:
		state, description = "error", "The build stopped before it finished."
	}
	_, err = b.runSignedGoBuildWithToken("status", "-github", b.settings["GITHUB_REPOSITORY"], "-commit", commit, "-state", state, "-context", "build", "-description", description)
	return err
}

// publishReleaseOfBuild writes the image's dependencies to dependenciesFile and has signed-go-build publish a GitHub
// release.
func (b *build) publishReleaseOfBuild() error {
	tailscaleVersion, err := capture(rootfsTree+"/usr/bin/tailscale", "version")
	if err != nil {
		return err
	}
	// ca-bundle's first line states the version of the module that holds the certificates.
	certificates, err := os.ReadFile(rootfsTree + "/etc/ssl/certs/ca-certificates.crt")
	if err != nil {
		return err
	}
	versionLine, _, _ := strings.Cut(string(certificates), "\n")
	certificatesVersion, ok := strings.CutPrefix(strings.TrimSpace(versionLine), "x509roots/fallback ")
	if !ok {
		return errors.New("ca-certificates.crt must start with its module and version")
	}
	var dependencies strings.Builder
	for _, dependency := range [][2]string{{"Go", b.goVersion}, {"Caddy", b.caddyTag}, {"Tailscale", strings.SplitN(tailscaleVersion, "\n", 2)[0]},
		{"Linux", b.newest.kernel}, {"refpolicy", b.newest.refpolicy}, {"SELinux", b.newest.selinux}, {"CA-certificates", certificatesVersion}} {
		dependencies.WriteString("dependency " + dependency[0] + " " + dependency[1] + "\n")
	}
	builderVersions, err := os.ReadFile(builderTree + versionlist.BuilderFile)
	if err != nil {
		return err
	}
	dependencies.WriteString(versionlist.Line(versionlist.BuilderKeyword, "LLVM", b.newest.llvm) + strings.TrimSpace(string(builderVersions)) + "\n" + b.websiteVersions)
	if err := os.WriteFile(dependenciesFile, []byte(dependencies.String()), 0o644); err != nil {
		return err
	}
	published, err := b.runSignedGoBuildWithToken(append([]string{"release", "-github", b.settings["GITHUB_REPOSITORY"], "-dependencies", dependenciesFile,
		".", "/root/website"}, projectClones()...)...)
	if err == nil && !published {
		fmt.Println("Parameter Store holds no GitHub token, so the build publishes no release.")
	}
	return err
}

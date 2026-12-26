// Command fetch-tailscale-release unpacks the newest stable arm64 release of Tailscale to /tailscale. It accepts the
// archive only under a signing key that a root key in /distsign-roots.pem signed (Tailscale's distsign).
package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"commands"
	"commands/execute"
	"commands/fetch"

	"golang.org/x/crypto/blake2s"
)

const (
	workspace        = "/tmp"
	installDirectory = "/tailscale"
	packagesURL      = "https://pkgs.tailscale.com"
)

// verifyUnderAnyKey succeeds when one key of the PEM bundle, whose blocks each hold a raw Ed25519 key, signed the
// message with the signature.
func verifyUnderAnyKey(keys, message []byte, signatureFile string) error {
	signature, err := os.ReadFile(signatureFile)
	if err != nil {
		return err
	}
	for block, rest := pem.Decode(keys); block != nil; block, rest = pem.Decode(rest) {
		// ed25519.Verify panics on a key of another length.
		if len(block.Bytes) == ed25519.PublicKeySize && ed25519.Verify(block.Bytes, message, signature) {
			return nil
		}
	}
	return fmt.Errorf("no key of the bundle verifies %s", signatureFile)
}

func fetchRelease() error {
	answer, err := fetch.Text(packagesURL + "/stable/?mode=json")
	if err != nil {
		return err
	}
	version, ok := commands.MemberText(answer, "TarballsVersion")
	if !ok {
		return errors.New("Tailscale's answer lacks TarballsVersion")
	}
	version = strings.TrimRight(version, "\n")
	// 1.106 is the first release whose handshake adds ML-KEM-768.
	parts := regexp.MustCompile(`\A([0-9]+)\.([0-9]+)\.[0-9]+\z`).FindStringSubmatch(version)
	var major, minor int
	if parts != nil {
		var majorError, minorError error
		major, majorError = strconv.Atoi(parts[1])
		minor, minorError = strconv.Atoi(parts[2])
		if errors.Join(majorError, minorError) != nil {
			parts = nil
		}
	}
	if parts == nil || major < 1 || major == 1 && minor < 106 {
		return fmt.Errorf("Tailscale %s must be a release from 1.106 on", version)
	}
	name := "tailscale_" + version + "_arm64"
	keysURL, archiveURL := packagesURL+"/distsign.pub", packagesURL+"/stable/"+name+".tgz"
	if err := fetch.ToDirectory(workspace, keysURL, keysURL+".sig", archiveURL, archiveURL+".sig"); err != nil {
		return err
	}
	signingKeys := filepath.Join(workspace, path.Base(keysURL))
	bundle, err := os.ReadFile(signingKeys)
	if err != nil {
		return err
	}
	roots, err := os.ReadFile("/distsign-roots.pem")
	if err != nil {
		return err
	}
	if err := verifyUnderAnyKey(roots, bundle, signingKeys+".sig"); err != nil {
		return err
	}
	archive := filepath.Join(workspace, path.Base(archiveURL))
	// A file's signature covers its BLAKE2s-256 digest and then its length in 8 little-endian bytes.
	digest, err := blake2s.New256(nil)
	if err != nil {
		return err
	}
	file, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer file.Close()
	size, err := io.Copy(digest, file)
	if err != nil {
		return err
	}
	if err := verifyUnderAnyKey(bundle, binary.LittleEndian.AppendUint64(digest.Sum(nil), uint64(size)), archive+".sig"); err != nil {
		return err
	}
	// The signature covers only the contents, so the archive's directory ties them to the version.
	if err := os.Mkdir(installDirectory, 0o755); err != nil {
		return err
	}
	return execute.Run(exec.Command("tar", "-xzf", archive, "-C", installDirectory, "--strip-components=1", "--no-same-owner", name+"/tailscaled", name+"/tailscale"))
}

func main() {
	if err := fetchRelease(); err != nil {
		os.Stderr.WriteString("fetch-tailscale-release: " + err.Error() + "\n")
		os.Exit(1)
	}
}

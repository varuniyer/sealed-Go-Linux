// Package certificates makes the keys and certificates that provision sends the VM or records in
// Parameter Store. Each PEM value carries no final newline, the form the VM's parameters and
// pending secrets hold.
package certificates

import (
	"encoding/base64"
	"encoding/pem"
	"strings"
	"vm-resources/machine"
)

// encodePEM returns der under label as PEM writes it, the BEGIN line, the base64 of der in lines
// of 64 characters, and the END line, with no newline after the END line.
func encodePEM(label string, der []byte) string {
	return strings.TrimSuffix(string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})), "\n")
}

// CreateSecurebootCertificate returns a certificate around the Secure Boot key's public half, in
// DER, signed by a key it discards, because the firmware matches the certificate itself.
func CreateSecurebootCertificate(repository string, publicKeyDER []byte) (string, bool) {
	discarded, _, ok := machine.NewRSA2048Key()
	if !ok {
		return "", false
	}
	der, made := machine.CreateCertificate(machine.CertificateSpec{CommonName: repository + " Secure Boot", ValidDays: 36500}, publicKeyDER, discarded)
	if !made {
		return "", false
	}
	return encodePEM("CERTIFICATE", der), true
}

// CreateDKIMKey returns an RSA 2048 key and its public half's DER in base64, which the DKIM record's
// p= tag holds.
func CreateDKIMKey() (string, string, bool) {
	private, public, ok := machine.NewRSA2048Key()
	if !ok {
		return "", "", false
	}
	return encodePEM("PRIVATE KEY", private), base64.StdEncoding.EncodeToString(public), true
}

// CreateDiskeyJobsPortKeys returns the lines of the server-keys and job-keys files that "diskey make-job-keys" writes.
// Each line starts with its file's name and holds the seed of its own key and the SHA-256 of the other end's public key.
func CreateDiskeyJobsPortKeys() (serverKeys string, jobKeys string, ok bool) {
	serverSeed, serverPublic, serverMade := machine.NewMLDSA65Key()
	authoritySeed, authorityPublic, authorityMade := machine.NewMLDSA65Key()
	if !serverMade || !authorityMade {
		return "", "", false
	}
	line := func(word string, seed []byte, peerPublicKey []byte) string {
		return word + " " + base64.StdEncoding.EncodeToString(seed) + " " + base64.StdEncoding.EncodeToString(machine.SHA256(peerPublicKey))
	}
	return line("server-keys", serverSeed, authorityPublic), line("job-keys", authoritySeed, serverPublic), true
}

// SESSMTPPassword returns the relay password that SES derives from the secret access key of an IAM user
// in region, by AWS's documented chain of HMAC-SHA-256 calls over the date 11111111, the region, ses,
// aws4_request, and SendRawEmail, with version byte 4 before the last digest.
func SESSMTPPassword(secretAccessKey string, region string) string {
	key := []byte("AWS4" + secretAccessKey)
	for _, message := range []string{"11111111", region, "ses", "aws4_request", "SendRawEmail"} {
		key = machine.HMACSHA256(key, []byte(message))
	}
	return base64.StdEncoding.EncodeToString(append([]byte{4}, key...))
}

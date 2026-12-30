package commands

// ReleaseTestName names the release test's VM, its instance role, and its launch template, and ReleaseTestPath
// is the Parameter Store path of that VM's keys.
const ReleaseTestName, ReleaseTestPath = "sealed-go-linux-release-test-vm", "/sealed-go-linux-release-test/"

// Filter is one filter of an EC2 describe call, with one value.
type Filter struct{ Name, Value string }

// SnapshotOwner and SnapshotFilters select the downgrade test's snapshots, and DetachedVolumeFilters its detached volumes.
const SnapshotOwner = "self"

var (
	SnapshotFilters       = []Filter{{"tag:Name", ReleaseTestName}}
	DetachedVolumeFilters = []Filter{{"tag:Name", ReleaseTestName}, {"status", "available"}}
)

// CandidateAMISuffix follows VM_AMI_NAME in the name of the AMI that the release test boots before publication.
const CandidateAMISuffix = "-candidate"

// These constants hold the user and group numbers that /etc/confined.json gives these services, each
// of which receives its own secrets.
const (
	SolomailUser = 2002
	DiskeyUser   = 2004
)

// PGPPublicKeyFile is the optional PGP public key, by its path in the repository and, after a "/", in the image.
// With it, solomail publishes the key through Web Key Directory at openpgpkey.<DOMAIN>.
const PGPPublicKeyFile = "etc/solomail/pgp-public-key.gpg"

// PublishesPGPKey reports whether the tree at root, a checkout or the image, holds PGPPublicKeyFile, as exists tells.
func PublishesPGPKey(root string, exists func(path string) bool) bool {
	return exists(root + PGPPublicKeyFile)
}

// PGPKeyNameOf returns the DNS name under which the domain's PGP public key is published.
func PGPKeyNameOf(domain string) string {
	return "openpgpkey." + domain
}

// ReportAddressOf returns the address that takes the domain's DMARC and TLS reports, which solomail hands
// to report-server.
func ReportAddressOf(domain string) string {
	return "reports@" + domain
}

// TailscaleAuthKey is the path where boot-configuration writes the auth key for TailscaleUp.
const TailscaleAuthKey = "/run/boot-configuration/tailscale-auth-key"

// DiskeyServerKeysSecret names the pending secret that holds the server's half of the keys of diskey's port for jobs.
// A boot without it leaves the port unserved, so a second spelling of the name would fail silently.
const DiskeyServerKeysSecret = "diskey-server-keys"

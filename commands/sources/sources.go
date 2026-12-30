// Package sources names the sources of a test verdict.
package sources

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// SignedGoBuildClone is the clone of signed-go-build on a build instance and on a test instance. The commands and
// EROFS-verity-image import its packages.
const SignedGoBuildClone = "/root/signed-go-build"

// Clones returns the clones whose commits a verdict covers, in the order in which Hash takes their commits: this
// repository's, the projects', and signed-go-build's.
func Clones(projectClones []string) []string {
	return append(append([]string{"."}, projectClones...), SignedGoBuildClone)
}

// Hash returns a digest of the Go release and the commits of the clones, in order. The test instance's verdict names
// it, so a build takes only a verdict on the sources that it builds.
func Hash(goVersion string, commits []string) string {
	sum := sha256.Sum256([]byte(goVersion + "\n" + strings.Join(commits, "\n") + "\n"))
	return hex.EncodeToString(sum[:])
}

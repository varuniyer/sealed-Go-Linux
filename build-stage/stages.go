package main

import (
	"errors"
	"path/filepath"

	"commands"
)

const cgoDisabled = "CGO_ENABLED=0"

// sourceBuilderName names the stage that -source-builder replaces.
const sourceBuilderName = "source-builder"

// sourceBuilderPath is the source-builder stage's PATH, which a fetched tree of it takes too.
const sourceBuilderPath = "/usr/local/bin:/usr/sbin:/usr/bin"

// goEnvironment puts the Go of /go first on the PATH, uses only that local toolchain, and compiles static binaries.
var goEnvironment = []string{"PATH=/go/bin:/usr/local/bin:/usr/sbin:/usr/bin", "GOTOOLCHAIN=local", cgoDisabled}

// The declared stages build the image of sealed-Go-Linux, and the command line names them.
var stages []*stage

func declare(declared *stage) *stage {
	stages = append(stages, declared)
	return declared
}

var goToolset = declare(&stage{name: "go-toolset", base: &baseImage{"registry.access.redhat.com/ubi10/go-toolset:latest", "containers/SIGSTORE-redhat-release3"}})

var goRelease = declare(&stage{name: "go-release", steps: func(r *stageRoot) {
	r.from(goToolset)
	r.copy("/commands/", "commands/")
	// install-go checks Google's signature with signed-go-build's gpgv package, as build-toolchain does in the stage
	// that starts from this one.
	r.copySignedGoBuildPackages("/signed-go-build/", "gpgv")
	r.copy("/", "google-linux-signing-key.pub", "go-version")
	r.run("dnf", "install", "-y", "--setopt=install_weak_deps=False", "gnupg2")
	r.run("go", "-C", "/commands", "run", "./install-go", "/go-version", "/google-linux-signing-key.pub")
}})

var toolchainCompile = declare(&stage{name: "toolchain-compile", steps: func(r *stageRoot) {
	r.from(goRelease)
	r.copy("/commands/", "commands/")
	r.changeDirectory("/commands")
	r.setEnvironment(goEnvironment...)
	r.disconnected = true
	r.run("go", "build", "-trimpath", "-o", "/usr/local/bin/", "./build-toolchain")
}})

var toolchainBootstrap = declare(&stage{name: "toolchain-bootstrap", steps: func(r *stageRoot) {
	r.from(goToolset)
	r.run("dnf", "install", "-y", "--setopt=install_weak_deps=False", "gnupg2", "xz", "diffutils")
}})

var toolchain = declare(&stage{name: "toolchain", argumentNames: []string{"jobs"}, steps: func(r *stageRoot) {
	r.from(toolchainBootstrap)
	r.copyFrom(toolchainCompile, "/usr/local/bin/", "/usr/local/bin/build-toolchain")
	r.copy("/signing-keys/", "signing-keys/")
	r.run("build-toolchain", "cross", "/signing-keys", "/toolchain/sources", "/sysroot", "/toolchain/work")
}})

var caCertificates = declare(&stage{name: "ca-certificates", steps: func(r *stageRoot) {
	r.from(goRelease)
	r.copy("/ca-bundle/", "ca-bundle/")
	r.changeDirectory("/ca-bundle")
	r.setEnvironment(goEnvironment...)
	r.run("go", "get", "golang.org/x/crypto/x509roots/fallback@latest")
	r.run("go", "run", ".", "/ca-certificates.crt")
}})

// build-image runs erofs-verity-image in disk-tools, a writable copy of the builder, which holds the programs that
// make-image and disk start.
var _ = declare(&stage{name: "disk-tools", steps: func(r *stageRoot) {
	r.from(sourceBuilder)
}})

var sourceBuilder = declare(&stage{name: sourceBuilderName, argumentNames: []string{"jobs"}, steps: func(r *stageRoot) {
	r.copyFrom(toolchain, "/", "/sysroot/")
	r.copyFrom(toolchainCompile, "/usr/local/bin/", "/usr/local/bin/build-toolchain")
	r.copyFrom(caCertificates, "/etc/ssl/certs/", "/ca-certificates.crt")
	r.setEnvironment("PATH=" + sourceBuilderPath)
	// The command reads the toolchain stage's sources in place.
	r.step(func() error {
		directory, _, err := r.assemble(toolchain)
		r.binds = append(r.binds, bind{Source: filepath.Join(rootfsDirectory(directory), "/toolchain/sources"), Target: "/toolchain/sources"})
		return err
	})
	r.disconnected = true
	r.run("build-toolchain", "native", "/toolchain/sources", "/toolchain/work")
}})

// copySignedGoBuildPackages copies signed-go-build's module file and the named packages to directory, the place that
// the go.mod of commands/ or of EROFS-verity-image names. The directory then holds packages alone, which
// compile-projects passes over.
func (r *stageRoot) copySignedGoBuildPackages(directory string, packages ...string) {
	r.copy(directory, "signed-go-build/go.mod")
	for _, name := range packages {
		r.copy(directory+name+"/", "signed-go-build/"+name+"/")
	}
}

var commandsCompile = declare(&stage{name: "commands-compile", steps: func(r *stageRoot) {
	r.from(sourceBuilder)
	r.copyFrom(goRelease, "/go", "/go")
	r.copy("/commands/", "commands/")
	// commands/go.mod names EROFS-verity-image as ../../EROFS-verity-image, which from /commands is /EROFS-verity-image.
	// The build context holds the project's clone at project-sources/erofs-verity-image.
	r.copy("/EROFS-verity-image/", "project-sources/erofs-verity-image/")
	r.copySignedGoBuildPackages("/signed-go-build/", "gpgv", "sigv4")
	r.copy("/TOML-to-JSON/", "project-sources/TOML-to-JSON/")
	// The tests of commands/ read confined.toml and selinux/confined.fc beside the module, as in the checkout.
	r.copy("/", "confined.toml")
	r.copy("/selinux/", "selinux/confined.fc")
	r.changeDirectory("/commands")
	r.setEnvironment(goEnvironment...)
	r.run("go", "get", "golang.org/x/crypto@latest")
	r.run("go", "mod", "download")
	r.disconnected = true
	r.run("go", "vet", "./...")
	r.run("go", "test", "./...")
	r.run("go", "build", "-trimpath", "-o", "/usr/local/bin/", "./build-kernel", "./build-site", "./compile-caddy",
		"./compile-projects", "./compile-selinux-policy", "./fetch-llvm", "./fetch-tailscale-release",
		"./generate-confined-configuration", "./make-image-data", "./vm-setup", "./boot-configuration", "./link-phc",
		"./tailscale-up", "./wait-for-default-route")
}})

var _ = declare(&stage{name: "projects-compile", argumentNames: []string{"project"}, steps: func(r *stageRoot) {
	r.from(sourceBuilder)
	r.copyFrom(goRelease, "/go", "/go")
	project, ok := r.arguments["project"]
	r.step(func() error {
		if !ok {
			return errors.New("The stage needs the argument project.")
		}
		return nil
	})
	for _, name := range append([]string{project}, commands.LibraryProjects...) {
		sources := "project-sources/" + name + "/"
		r.copy("/"+sources, sources)
	}
	r.copySignedGoBuildPackages("/project-sources/signed-go-build/", "sigv4")
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/compile-projects")
	r.disconnected = true
	r.run("compile-projects")
}})

var tailscaleRelease = declare(&stage{name: "tailscale-release", steps: func(r *stageRoot) {
	r.from(sourceBuilder)
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/fetch-tailscale-release")
	r.copy("/", "tailscale/distsign-roots.pem")
	r.run("fetch-tailscale-release")
}})

var _ = declare(&stage{name: "site-compile", steps: func(r *stageRoot) {
	r.from(goRelease)
	r.run("dnf", "install", "-y", "--setopt=install_weak_deps=False", "xz")
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/build-site")
	r.copy("/signing-keys/", "signing-keys/texlive.asc")
	r.copy("/website/", "website/")
	r.setEnvironment(goEnvironment...)
	r.setEnvironment("GOBIN=/usr/local/bin", "GOSUMDB=sum.golang.org")
	r.run("go", "install", "github.com/gohugoio/hugo@latest")
	r.changeDirectory("/website")
	r.run("build-site", "/signing-keys/texlive.asc", "/site")
}})

var _ = declare(&stage{name: "caddy-compile", argumentNames: []string{"caddy_tag"}, steps: func(r *stageRoot) {
	r.from(sourceBuilder)
	// compile-caddy runs the release's Go from /go-release.
	r.copyFrom(goRelease, "/go-release", "/go")
	r.copy("/confined-generator/", "project-sources/confined/generator/")
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/compile-caddy")
	r.copy("/", "google-linux-signing-key.pub", "caddy/allowed_signers")
	r.run("compile-caddy")
}})

var kernelToolchain = declare(&stage{name: "kernel-toolchain", argumentNames: []string{"llvm_version"}, steps: func(r *stageRoot) {
	r.from(sourceBuilder)
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/fetch-llvm")
	r.copy("/signing-keys/", "signing-keys/llvm.asc")
	r.run("fetch-llvm")
}})

var _ = declare(&stage{name: "kernel", argumentNames: []string{"kernel_version", "llvm_version"}, steps: func(r *stageRoot) {
	r.from(kernelToolchain)
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/build-kernel")
	r.copy("/kernel/", "kernel/config-fragment")
	r.copy("/signing-keys/", "signing-keys/linux.asc")
	r.run("build-kernel")
}})

var vmResourcesCompile = declare(&stage{name: "vm-resources-compile", steps: func(r *stageRoot) {
	r.from(goToolset)
	// The Go image's own user, whose home holds the sources.
	user := 1001
	r.user = &user
	r.giveTo(user)
	r.copy("/opt/app-root/src/vm-resource-commands/", "vm-resource-commands/")
	r.copy("/opt/app-root/src/commands/", "commands/")
	r.copy("/opt/app-root/TOML-to-JSON/", "project-sources/TOML-to-JSON/")
	r.copy("/opt/app-root/src/", "settings.toml", "infrastructure.yaml")
	r.changeDirectory("/opt/app-root/src/vm-resource-commands")
	r.setEnvironment("GOPATH=/tmp/go", cgoDisabled, "HOME=/tmp")
	r.run("go", "mod", "download")
	r.disconnected = true
	r.run("go", "vet", "./...")
	r.run("go", "test", "./...")
}})

var selinuxPolicy = declare(&stage{name: "selinux-policy", argumentNames: []string{"refpolicy_version", "selinux_version"}, steps: func(r *stageRoot) {
	r.from(sourceBuilder)
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/compile-selinux-policy")
	r.copy("/selinux/", "selinux/")
	r.copy("/signing-keys/", "signing-keys/selinux.asc", "signing-keys/refpolicy.asc")
	r.run("compile-selinux-policy")
	r.disconnected = true
	r.copyFrom(goRelease, "/go", "/go")
	r.copy("/commands/", "commands/")
	r.copy("/etc/selinux/config", "etc/selinux/config")
	r.run("ln", "-s", "/selinux-policy/etc/selinux/refpolicy", "/etc/selinux/refpolicy")
	r.changeDirectory("/commands")
	r.setEnvironment(goEnvironment...)
	r.setEnvironment("REQUIRE_LIBSELINUX_TEST=1")
	r.run("go", "test", "./vm-setup")
}})

var imageData = declare(&stage{name: "image-data", steps: func(r *stageRoot) {
	r.from(sourceBuilder)
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/make-image-data")
	r.disconnected = true
	r.run("make-image-data")
}})

var confinedConfiguration = declare(&stage{name: "confined-configuration", steps: func(r *stageRoot) {
	r.from(sourceBuilder)
	r.copyFrom(goRelease, "/go", "/go")
	r.copy("/sources/project-sources/", "project-sources/")
	r.copySignedGoBuildPackages("/sources/project-sources/signed-go-build/", "sigv4")
	r.copy("/sources/commands/", "commands/")
	r.copySignedGoBuildPackages("/signed-go-build/", "sigv4")
	r.copy("/sources/caddy-binary/", "caddy-binary/caddy-system-calls.list")
	r.copy("/sources/", "confined.toml", "settings.toml")
	r.copyFrom(commandsCompile, "/usr/local/bin/", "/usr/local/bin/generate-confined-configuration")
	r.run("generate-confined-configuration")
}})

var _ = declare(&stage{name: "rootfs", steps: func(r *stageRoot) {
	r.giveTo(0)
	r.copyFrom(imageData, "/", "/image/")
	r.copyFrom(selinuxPolicy, "/", "/selinux-policy/")
	r.copyFrom(caCertificates, "/etc/ssl/certs/", "/ca-certificates.crt")
	r.copy("/etc/", "etc/")
	r.copy("/usr/libexec/", "caddy-binary/caddy")
	r.copy("/usr/libexec/", "project-binaries/")
	r.copyFrom(tailscaleRelease, "/usr/bin/", "/tailscale/")
	r.copyFrom(commandsCompile, "/usr/libexec/", "/usr/local/bin/vm-setup", "/usr/local/bin/boot-configuration",
		"/usr/local/bin/link-phc", "/usr/local/bin/tailscale-up", "/usr/local/bin/wait-for-default-route")
	r.copy("/usr/lib/modules/", "kernel-modules/")
	r.copy("/usr/share/site/", "site/")
	r.copy("/usr/lib/modules-load.d/", "modules-load.d/")
	r.copy("/etc/caddy/Caddyfile", "caddy/Caddyfile")
	r.copyFrom(confinedConfiguration, "/etc/confined.json", "/confined.json")
	r.copy("/etc/erofs-verity-image/", "erofs-verity-image/")
	r.disconnected = true
	r.run("/usr/libexec/vm-setup", "image")
}})

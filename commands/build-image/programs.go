package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"commands"
	"commands/buildstage"
	"commands/sources"
)

const projectBinaries = "project-binaries"

func stage(arguments ...string) error {
	return run(buildstage.CommandLine(append([]string{"-source-builder", builderTree}, arguments...)...)...)
}

func (b *build) llvmArguments() []string {
	return []string{"llvm_version=" + b.newest.llvm}
}

// commandSources returns the Go files of the commands/ directories, which shape what a program of theirs builds.
func commandSources(directories ...string) []string {
	var files []string
	for _, directory := range directories {
		matches, _ := filepath.Glob("commands/" + directory + "/*.go")
		files = append(files, matches...)
	}
	return files
}

// buildKernel restores or builds the kernel's tree, from kernel.org's release that the kernel stage checks under a
// stable maintainer's signature, with kernel.org's LLVM, whose signature the kernel-toolchain stage checks.
func (b *build) buildKernel(rpmCache *cache) error {
	if err := os.Mkdir(kernelTreeDirectory, 0o755); err != nil {
		return err
	}
	// signed-go-build's gpgv package checks the signatures of the kernel's sources.
	gpgvSources, _ := filepath.Glob("signed-go-build/gpgv/*.go")
	keyHash, err := fileHash(b.newest.kernel+"\n"+b.newest.llvm+"\n",
		slices.Concat(commandSources("build-kernel", "fetch-llvm", "kconfig", "signed", "fetch", "execute"), gpgvSources,
			[]string{"kernel/config-fragment", "signing-keys/linux.asc", "signing-keys/llvm.asc"})...)
	if err != nil {
		return err
	}
	fmt.Println("Linux", b.newest.kernel, "builds with LLVM", b.newest.llvm)
	entry := "kernel/" + b.newest.kernel + "/" + keyHash + ".tar"
	if rpmCache.has(entry) {
		return rpmCache.restore(entry, kernelTreeDirectory)
	}
	if err := stage(append([]string{"-output", "/kernel-tree:" + kernelTreeDirectory}, append(b.llvmArguments(), "kernel_version="+b.newest.kernel, "kernel")...)...); err != nil {
		return err
	}
	return rpmCache.store(entry, kernelTreeDirectory)
}

// compilePrograms fills project-binaries/ with each project's programs, and leaves the bucket holding each project's
// entry. A project's key hashes its commit, the library projects' and signed-go-build's commits, the Go release, and
// compile-projects' sources, because go.sum pins every other module that a program holds.
func (b *build) compilePrograms(rpmCache *cache) error {
	if err := os.Mkdir(projectBinaries, 0o755); err != nil {
		return err
	}
	compileHash, err := fileHash("", append(commandSources("compile-projects", "execute"), "commands/programs.go")...)
	if err != nil {
		return err
	}
	var libraryCommits string
	for _, library := range commands.LibraryProjects {
		commit, err := headCommit(projectSourcesDirectory + "/" + library)
		if err != nil {
			return err
		}
		fmt.Println(library, "is at commit", commit)
		libraryCommits += commit + "\n"
	}
	// A project's stage takes signed-go-build's sigv4 package beside the library projects.
	signedGoBuildCommit, err := headCommit(sources.SignedGoBuildClone)
	if err != nil {
		return err
	}
	fmt.Println("signed-go-build is at commit", signedGoBuildCommit)
	for _, clone := range projectClones() {
		project := filepath.Base(clone)
		// A library project compiles into the programs of the projects that import it.
		if slices.Contains(commands.LibraryProjects, project) {
			continue
		}
		commit, err := headCommit(clone)
		if err != nil {
			return err
		}
		fmt.Println(project, "is at commit", commit)
		keyHash, err := fileHash(commit + "\n" + libraryCommits + signedGoBuildCommit + "\n" + b.goVersion + "\n" + compileHash)
		if err != nil {
			return err
		}
		members := []string{"./" + project}
		for _, program := range commands.ExtraPrograms(project) {
			members = append(members, "./"+program)
		}
		entry, buildDirectory := "go/"+project+"/"+keyHash+".tar", "project-builds/"+project
		if rpmCache.has(entry) {
			if err := rpmCache.restore(entry, projectBinaries, members...); err != nil {
				return err
			}
			continue
		}
		if err := stage("-output", "/build:"+buildDirectory, "project="+project, "projects-compile"); err != nil {
			return err
		}
		if err := rpmCache.store(entry, buildDirectory); err != nil {
			return err
		}
		if err := run("cp", "-a", buildDirectory+"/.", projectBinaries); err != nil {
			return err
		}
	}
	return nil
}

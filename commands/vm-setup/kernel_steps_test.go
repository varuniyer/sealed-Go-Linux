package main

import (
	"slices"
	"strings"
	"testing"
)

// installFakeFiles replaces readFile and listDirectory with fakes over a set of files, and records the logged lines.
func installFakeFiles(t *testing.T) (map[string]string, *[]string) {
	t.Helper()
	files, logs := map[string]string{}, &[]string{}
	savedRead, savedList, savedLog := readFile, listDirectory, logLine
	t.Cleanup(func() { readFile, listDirectory, logLine = savedRead, savedList, savedLog })
	readFile = func(path string) (string, bool) { content, found := files[path]; return content, found }
	listDirectory = func(directory string) ([]string, bool) {
		var names []string
		for path := range files {
			if name, found := strings.CutPrefix(path, directory+"/"); found && !strings.Contains(name, "/") {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		return names, true
	}
	logLine = func(text string) { *logs = append(*logs, text) }
	return files, logs
}

func TestLoadModules(t *testing.T) {
	files, logs := installFakeFiles(t)
	var loaded []string
	saved := loadModule
	t.Cleanup(func() { loadModule = saved })
	loadModule = func(path string) bool { loaded = append(loaded, path); return true }
	files["/proc/sys/kernel/osrelease"] = "7\n"
	files["/usr/lib/modules/7/modules.dep"] = "k/dm-crypt.ko.xz: k/dm-mod.ko.xz\nk/dm-mod.ko.xz:\nk/vfat.ko.xz: k/fat.ko.xz\nk/fat.ko.xz:\nk/unused.ko.xz:\n"
	files["/usr/lib/modules/7/modules.builtin"] = "k/ext4.ko\n"
	files["/load/b.conf"] = "# comment\n\nvfat\n"
	files["/load/a.conf"] = "dm_crypt\next4\ndm_mod"
	files["/load/c.txt"] = "unused\n"
	want := []string{"/usr/lib/modules/7/k/dm-mod.ko.xz", "/usr/lib/modules/7/k/dm-crypt.ko.xz", "/usr/lib/modules/7/k/fat.ko.xz", "/usr/lib/modules/7/k/vfat.ko.xz"}
	if !loadModules("/load") || !slices.Equal(loaded, want) {
		t.Errorf("loaded %q, logs %v", loaded, *logs)
	}
	// A kernel with each listed driver built in loads nothing, as one that stops module loading at its start needs.
	files, logs = installFakeFiles(t)
	loaded = nil
	files["/proc/sys/kernel/osrelease"] = "7\n"
	files["/usr/lib/modules/7/modules.dep"] = ""
	files["/usr/lib/modules/7/modules.builtin"] = "kernel/drivers/md/dm-mod.ko\nkernel/fs/ext4/ext4.ko\nkernel/fs/nls/nls_cp437.ko\n"
	files["/load/a.conf"] = "dm_mod\next4\nnls_cp437\n"
	if !loadModules("/load") || len(loaded) != 0 {
		t.Errorf("with each module built in: loaded %q, logs %v", loaded, *logs)
	}
	for name, list := range map[string]string{"only a comment": "# only a comment\n", "a missing module": "missing\n"} {
		files, logs = installFakeFiles(t)
		loaded = nil
		files["/proc/sys/kernel/osrelease"] = "7\n"
		files["/usr/lib/modules/7/modules.dep"] = "k/dm-mod.ko.xz:\n"
		files["/usr/lib/modules/7/modules.builtin"] = ""
		files["/load/a.conf"] = list
		if loadModules("/load") || len(loaded) != 0 {
			t.Errorf("%s: loaded %q", name, loaded)
		}
	}
}

func TestLoadPolicy(t *testing.T) {
	saved := writeAtOnce
	t.Cleanup(func() { writeAtOnce = saved })
	for name, test := range map[string]struct {
		configuration, enforce string
		want                   []string
	}{
		"an enforcing configuration and kernel": {"SELINUX=enforcing\nSELINUXTYPE=refpolicy\n", "1", []string{selinuxfs + "/load=policy 34"}},
		"a permissive configuration":            {"SELINUX=permissive\nSELINUXTYPE=refpolicy\n", "1", nil},
		"a disabled configuration":              {"SELINUX=disabled\nSELINUXTYPE=refpolicy\n", "1", nil},
		"a permissive kernel":                   {"SELINUX=enforcing\nSELINUXTYPE=refpolicy\n", "0", nil},
	} {
		files, logs := installFakeFiles(t)
		var written []string
		writeAtOnce = func(path string, content string) bool { written = append(written, path+"="+content); return true }
		files["/etc/selinux/config"] = test.configuration
		files[selinuxfs+"/enforce"] = test.enforce
		files[selinuxfs+"/policyvers"] = "34"
		for _, version := range []string{"33", "34", "35"} {
			files["/etc/selinux/refpolicy/policy/policy."+version] = "policy " + version
		}
		if loadPolicy() != (test.want != nil) || !slices.Equal(written, test.want) {
			t.Errorf("%s: wrote %q, logs %q", name, written, *logs)
		}
	}
}

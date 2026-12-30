package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// statusAt returns the status of the file that name names in the open directory, a symbolic link's own.
func statusAt(t *testing.T, directory int, name string) syscall.Stat_t {
	t.Helper()
	var status syscall.Stat_t
	pointer, err := syscall.BytePtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_FSTATAT, uintptr(directory), uintptr(unsafe.Pointer(pointer)), uintptr(unsafe.Pointer(&status)),
		atSymlinkNoFollow, 0, 0); errno != 0 {
		t.Fatalf("fstatat %s: %v", name, errno)
	}
	return status
}

// A testTree is a tree whose deepest directory has a path of more than pathMax bytes, as a service that writes
// /var can make one. inodes holds the inode of each file by its path, and deepest is that directory, open.
type testTree struct {
	root, outside string
	inodes        map[string]uint64
	deepest       int
	deepestPath   string
}

// makeTestTree makes root with a file, a directory with a file, a link to a directory outside root, a link to
// nothing, and a chain of 17 directories that ends in a file.
func makeTestTree(t *testing.T) testTree {
	t.Helper()
	tree := testTree{root: filepath.Join(t.TempDir(), "root"), outside: filepath.Join(t.TempDir(), "outside"), inodes: map[string]uint64{}}
	if err := errors.Join(os.MkdirAll(tree.root+"/directory", 0o700), os.WriteFile(tree.root+"/file", nil, 0o600),
		os.WriteFile(tree.root+"/directory/inner", nil, 0o600), os.Mkdir(tree.outside, 0o700), os.WriteFile(tree.outside+"/file", nil, 0o600),
		os.Symlink(tree.outside, tree.root+"/link"), os.Symlink("missing", tree.root+"/dangling")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "/directory", "/file", "/directory/inner", "/link", "/dangling"} {
		tree.inodes[tree.root+name] = statusAt(t, atFDCWD, tree.root+name).Ino
	}
	directory, err := syscall.Open(tree.root, openDirectoryFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(tree.deepest) })
	tree.deepest, tree.deepestPath = directory, tree.root
	for range 17 {
		name := strings.Repeat("d", 255)
		if err := syscall.Mkdirat(tree.deepest, name, 0o700); err != nil {
			t.Fatal(err)
		}
		next, err := syscall.Openat(tree.deepest, name, openDirectoryFlags, 0)
		if err != nil {
			t.Fatal(err)
		}
		syscall.Close(tree.deepest)
		tree.deepest, tree.deepestPath = next, tree.deepestPath+"/"+name
		tree.inodes[tree.deepestPath] = statusAt(t, tree.deepest, ".").Ino
	}
	leaf, err := syscall.Openat(tree.deepest, "leaf", syscall.O_WRONLY|syscall.O_CREAT|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	syscall.Close(leaf)
	tree.inodes[tree.deepestPath+"/leaf"] = statusAt(t, tree.deepest, "leaf").Ino
	if len(tree.deepestPath) <= pathMax {
		t.Fatalf("the deepest path holds %d bytes", len(tree.deepestPath))
	}
	return tree
}

func TestWalkTreeVisitsEachFileOnceByItsDirectory(t *testing.T) {
	tree := makeTestTree(t)
	// The kernel gives an open file the lowest free descriptor, so a walk that holds one directory open, and a second
	// while it enters or leaves one, passes no descriptor above the two lowest free ones.
	var free [2]int
	for i := range free {
		var err error
		if free[i], err = syscall.Open(tree.root, openDirectoryFlags, 0); err != nil {
			t.Fatal(err)
		}
	}
	syscall.Close(free[0])
	syscall.Close(free[1])
	visited := map[string]uint64{}
	err := walkTree(tree.root, func(directory int, name string, path []byte, mode uint32) error {
		if _, again := visited[string(path)]; again {
			t.Errorf("%s was visited twice", path)
		}
		if directory > free[1] {
			t.Errorf("the walk holds descriptor %d open, past %d", directory, free[1])
		}
		status := statusAt(t, directory, name)
		visited[string(path)] = status.Ino
		if status.Mode != mode {
			t.Errorf("%s has mode %o, and the walk passed %o", path, status.Mode, mode)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, inode := range tree.inodes {
		if visited[path] != inode {
			t.Errorf("%.80s: the walk visited inode %d in place of %d", path, visited[path], inode)
		}
	}
	if len(visited) != len(tree.inodes) {
		t.Errorf("the walk visited %d files of %d", len(visited), len(tree.inodes))
	}
}

func TestWalkTreeStaysOutOfASkippedDirectory(t *testing.T) {
	tree := makeTestTree(t)
	var visited []string
	err := walkTree(tree.root, func(_ int, name string, path []byte, _ uint32) error {
		visited = append(visited, strings.TrimPrefix(string(path), tree.root))
		if name == "directory" || len(name) == 255 {
			return fs.SkipDir
		}
		return nil
	})
	slices.Sort(visited)
	if want := []string{"", "/dangling", "/" + strings.Repeat("d", 255), "/directory", "/file", "/link"}; err != nil || !slices.Equal(visited, want) {
		t.Errorf("visited %.300q (%v)", visited, err)
	}
}

func TestChownTreeGivesADeepTreeAwayAndFollowsNoLink(t *testing.T) {
	tree := makeTestTree(t)
	// A group that the tests' user may give a file to, other than the one the files have, where the user has one.
	group := os.Getgid()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range groups {
		if other != group && os.Lchown(tree.root+"/file", -1, other) == nil {
			group = other
			break
		}
	}
	outsideGroup := statusAt(t, atFDCWD, tree.outside).Gid
	if err := chownTree(tree.root, os.Getuid(), group); err != nil {
		t.Fatal(err)
	}
	for name, status := range map[string]syscall.Stat_t{"the file below the deepest directory": statusAt(t, tree.deepest, "leaf"),
		"the link": statusAt(t, atFDCWD, tree.root+"/link"), "the inner file": statusAt(t, atFDCWD, tree.root+"/directory/inner")} {
		if int(status.Gid) != group {
			t.Errorf("%s has group %d, want %d", name, status.Gid, group)
		}
	}
	for _, path := range []string{tree.outside, tree.outside + "/file"} {
		if status := statusAt(t, atFDCWD, path); status.Gid != outsideGroup {
			t.Errorf("%s, outside the tree, has group %d", path, status.Gid)
		}
	}
}

func TestRelabelTreesLabelsEachFileByItsPath(t *testing.T) {
	tree := makeTestTree(t)
	files, logs := installFakeFiles(t)
	root := regexp.QuoteMeta(tree.root)
	files[fileContextsDirectory+"file_contexts"] = root + "(/.*)?\ttree_u:object_r:tree_t\n" + root + "/link\t-l\ttree_u:object_r:link_t\n" +
		root + "/directory(/.*)?\t<<none>>\n" + regexp.QuoteMeta(tree.outside) + "(/.*)?\ttree_u:object_r:outside_t\n"
	files[contextsDirectory+"customizable_types"] = "custom_t\n"
	// The fakes keep each file's label by its inode, as the kernel does.
	labels := map[uint64]string{tree.inodes[tree.root+"/file"]: "tree_u:object_r:custom_t\x00", tree.inodes[tree.root+"/dangling"]: "tree_u:object_r:tree_t\x00"}
	sets := 0
	savedGet, savedSet := fileAttribute, setFileAttribute
	t.Cleanup(func() { fileAttribute, setFileAttribute = savedGet, savedSet })
	fileAttribute = func(directory int, name, attributeName string) (string, syscall.Errno) {
		label, labeled := labels[statusAt(t, directory, name).Ino]
		if attributeName != selinuxAttribute || !labeled {
			return "", syscall.ENODATA
		}
		return label, 0
	}
	setFileAttribute = func(directory int, name, attributeName, value string) syscall.Errno {
		if attributeName != selinuxAttribute {
			return syscall.EINVAL
		}
		labels[statusAt(t, directory, name).Ino] = value
		sets++
		return 0
	}
	if !relabelTrees(tree.root) {
		t.Fatalf("relabelTrees failed: %q", *logs)
	}
	want := map[uint64]string{}
	for path, inode := range tree.inodes {
		switch {
		case strings.HasPrefix(path, tree.root+"/directory"), len(path) >= pathMax:
		case path == tree.root+"/link":
			want[inode] = "tree_u:object_r:link_t\x00"
		case path == tree.root+"/file":
			want[inode] = "tree_u:object_r:custom_t\x00"
		default:
			want[inode] = "tree_u:object_r:tree_t\x00"
		}
	}
	// The file and the link to nothing had their labels before.
	if len(labels) != len(want) || sets != len(want)-2 {
		t.Errorf("%d files have labels after %d sets, want %d", len(labels), sets, len(want))
	}
	for inode, label := range want {
		if labels[inode] != label {
			t.Errorf("inode %d has the label %q, want %q", inode, labels[inode], label)
		}
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], ": 1 below "+tree.root) {
		t.Errorf("logged %q", *logs)
	}
}

func TestFileAttributeReachesAFileByItsDirectory(t *testing.T) {
	tree := makeTestTree(t)
	const attributeName, value = "user.vm-setup-test", "value"
	switch errno := setFileAttribute(atFDCWD, tree.root+"/file", attributeName, value); errno {
	case 0:
	case syscall.ENOTSUP:
		t.Skip("The file system of the test's directory takes no user attribute.")
	default:
		t.Fatal(errno)
	}
	read := make([]byte, 16)
	if length, err := syscall.Getxattr(tree.root+"/file", attributeName, read); err != nil || string(read[:length]) != value {
		t.Errorf("the file holds %q (%v)", read[:max(length, 0)], err)
	}
	if errno := setFileAttribute(tree.deepest, "leaf", attributeName, value); errno != 0 {
		t.Fatal(errno)
	}
	if got, errno := fileAttribute(tree.deepest, "leaf", attributeName); errno != 0 || got != value {
		t.Errorf("the file below the deepest directory holds %q (%v)", got, errno)
	}
	// A call that followed the link would fail with ENOENT.
	if _, errno := fileAttribute(atFDCWD, tree.root+"/dangling", selinuxAttribute); errno != 0 && errno != syscall.ENODATA && errno != syscall.ENOTSUP {
		t.Errorf("a link to nothing: %v", errno)
	}
}

package main

import (
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	// pathMax is the kernel's PATH_MAX. A call takes a path of fewer bytes.
	pathMax = 4096
	// atFDCWD in the place of an open directory has a call take the name as a path.
	atFDCWD = -100
	// atSymlinkNoFollow has a call reach a symbolic link itself.
	atSymlinkNoFollow = 0x100
	// openDirectoryFlags open a directory, and fail on a symbolic link to one.
	openDirectoryFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
)

// A listedDirectory is a directory of a walk: the names that the walk has yet to visit in it, the length of its
// path, and the device and inode by which the walk knows it again.
type listedDirectory struct {
	names         []string
	pathLength    int
	device, inode uint64
}

// treePathError returns the error of a call on a file of a walk, with at most pathMax bytes of the file's path.
func treePathError(call string, path []byte, err error) error {
	return &fs.PathError{Op: call, Path: string(path[:min(len(path), pathMax)]), Err: err}
}

// walkTree calls visit for the file at root and for each file below it, as a name inside an open directory with the
// file's path and st_mode, so every call takes a name within the kernel's limit. It visits a symbolic link as a file
// alone, passes over a file that is gone by its visit, and stays out of a directory whose visit returns fs.SkipDir.
func walkTree(root string, visit func(directory int, name string, path []byte, mode uint32) error) error {
	visitAndOpen := func(directory int, name string, path []byte) (opened int, entered bool, err error) {
		var status syscall.Stat_t
		// A name that the kernel listed or the command line gave holds no NUL byte, so the conversion passes.
		pointer, _ := syscall.BytePtrFromString(name)
		if _, _, errno := syscall.Syscall6(syscall.SYS_FSTATAT, uintptr(directory), uintptr(unsafe.Pointer(pointer)), uintptr(unsafe.Pointer(&status)),
			atSymlinkNoFollow, 0, 0); errno != 0 {
			if errno == syscall.ENOENT {
				return 0, false, nil
			}
			return 0, false, treePathError("lstat", path, errno)
		}
		if err := visit(directory, name, path, status.Mode); err != nil || status.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			if err == fs.SkipDir {
				err = nil
			}
			return 0, false, err
		}
		opened, err = syscall.Openat(directory, name, openDirectoryFlags, 0)
		if err != nil && err != syscall.ENOENT {
			return 0, false, treePathError("open", path, err)
		}
		return opened, err == nil, nil
	}
	direntBuffer := make([]byte, 1<<16)
	list := func(directory int, path []byte) (listedDirectory, error) {
		listed := listedDirectory{pathLength: len(path)}
		var status syscall.Stat_t
		if err := syscall.Fstat(directory, &status); err != nil {
			return listed, treePathError("fstat", path, err)
		}
		listed.device, listed.inode = status.Dev, status.Ino
		for {
			length, err := syscall.ReadDirent(directory, direntBuffer)
			if err != nil {
				return listed, treePathError("read", path, err)
			}
			if length == 0 {
				return listed, nil
			}
			_, _, listed.names = syscall.ParseDirent(direntBuffer[:length], -1, listed.names)
		}
	}

	path := []byte(filepath.Clean(root))
	current, entered, err := visitAndOpen(atFDCWD, string(path), path)
	if err != nil || !entered {
		return err
	}
	// The walk holds one directory open, and a second while it enters or leaves one, whatever the tree's depth.
	defer func() { syscall.Close(current) }()
	listing, err := list(current, path)
	if err != nil {
		return err
	}
	var parents []listedDirectory
	for {
		path = path[:listing.pathLength]
		if len(listing.names) == 0 {
			if len(parents) == 0 {
				return nil
			}
			parent, err := syscall.Openat(current, "..", openDirectoryFlags, 0)
			if err != nil {
				return treePathError("open", append(path, "/.."...), err)
			}
			syscall.Close(current)
			current, listing, parents = parent, parents[len(parents)-1], parents[:len(parents)-1]
			// A directory that was moved since the walk entered it has another parent directory.
			var status syscall.Stat_t
			if err := syscall.Fstat(current, &status); err != nil || status.Dev != listing.device || status.Ino != listing.inode {
				return treePathError("walk", path, errors.Join(err, errors.New("the directory moved during the walk")))
			}
			continue
		}
		name := listing.names[len(listing.names)-1]
		listing.names = listing.names[:len(listing.names)-1]
		if path[len(path)-1] != '/' {
			path = append(path, '/')
		}
		path = append(path, name...)
		child, entered, err := visitAndOpen(current, name, path)
		if err != nil {
			return err
		}
		if !entered {
			continue
		}
		syscall.Close(current)
		current = child
		parents = append(parents, listing)
		if listing, err = list(current, path); err != nil {
			return err
		}
	}
}

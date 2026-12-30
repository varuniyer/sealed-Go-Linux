package main

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// selinuxfs is where a step of /etc/confined.json mounts the kernel's SELinux files ahead of load-policy.
const selinuxfs = "/sys/fs/selinux"

// loadPolicy loads the policy of the newest version that the kernel reads. It fails unless /etc/selinux/config
// states enforcing mode and the kernel enforces.
func loadPolicy() bool {
	const configurationPath = "/etc/selinux/config"
	configuration, ok := readFile(configurationPath)
	if !ok {
		logLine(configurationPath + " could not be read.")
		return false
	}
	values := map[string]string{}
	for _, line := range strings.Split(configuration, "\n") {
		if name, value, set := strings.Cut(strings.TrimSpace(line), "="); set {
			values[name] = value
		}
	}
	if values["SELINUXTYPE"] == "" || values["SELINUX"] != "enforcing" {
		logLine(configurationPath + " must state SELINUXTYPE and an enforcing SELINUX.")
		return false
	}
	// The kernel is built without permissive mode, so it enforces from its start and refuses every write of this
	// file. The step fails on a kernel that started in permissive mode. selinuxfs writes the mode as one digit
	// without a newline (sel_read_enforce of Linux 7.4), so the comparison takes the file's text whole.
	if enforce, ok := readFile(selinuxfs + "/enforce"); !ok || enforce != "1" {
		logLine("The kernel leaves SELinux's enforcing mode off.")
		return false
	}
	versionText, ok := readFile(selinuxfs + "/policyvers")
	newest, err := strconv.Atoi(strings.TrimSpace(versionText))
	if !ok || err != nil {
		logLine("The kernel states no policy version.")
		return false
	}
	directory := "/etc/selinux/" + values["SELINUXTYPE"] + "/policy"
	names, ok := listDirectory(directory)
	if !ok {
		logLine("The files of " + directory + " could not be listed.")
		return false
	}
	const policyPrefix = "policy."
	version, found := 0, false
	for _, name := range names {
		if number, err := strconv.Atoi(strings.TrimPrefix(name, policyPrefix)); err == nil && number <= newest {
			version, found = max(version, number), true
		}
	}
	if !found {
		logLine(directory + " holds no policy that the kernel reads.")
		return false
	}
	policy, ok := readFile(directory + "/" + policyPrefix + strconv.Itoa(version))
	if !ok {
		logLine("The policy of version " + strconv.Itoa(version) + " in " + directory + " could not be read.")
		return false
	}
	return writeAtOnce(selinuxfs+"/load", policy)
}

// relabelTrees gives each file under the roots the label that the policy's file_contexts state for its path, and
// keeps the label where they state none.
func relabelTrees(roots ...string) bool {
	contexts, err := loadedFileContexts()
	if err != nil {
		logLine(err.Error())
		return false
	}
	// A file of a customizable type keeps the label that a program chose for it.
	customizableTypesText, ok := readFile(contextsDirectory + "customizable_types")
	if !ok {
		logLine("The policy's customizable_types could not be read.")
		return false
	}
	customizableTypes := strings.Fields(customizableTypesText)
	labeled := true
	for _, root := range roots {
		oversized := 0
		err := walkTree(root, func(directory int, name string, pathBytes []byte, mode uint32) error {
			// Each call takes a path shorter than pathMax bytes. A file whose path holds pathMax bytes or more keeps
			// its label, and the walk stays out of it, so the time that a file's lookup takes is bounded whatever the
			// tree's depth.
			if len(pathBytes) >= pathMax {
				oversized++
				return fs.SkipDir
			}
			path := string(pathBytes)
			// The file's type, as file_contexts spells it.
			fileType := byte('-')
			for format, letter := range map[uint32]byte{syscall.S_IFDIR: 'd', syscall.S_IFLNK: 'l', syscall.S_IFSOCK: 's', syscall.S_IFIFO: 'p',
				syscall.S_IFBLK: 'b', syscall.S_IFCHR: 'c'} {
				if mode&syscall.S_IFMT == format {
					fileType = letter
				}
			}
			label, errno := fileAttribute(directory, name, selinuxAttribute)
			current := ""
			switch errno {
			case 0:
				current = strings.TrimRight(label, "\x00")
			case syscall.ENODATA:
			case syscall.ENOTSUP, syscall.ENOENT:
				// A file system without labels, such as devpts, is passed over.
				return nil
			default:
				return treePathError("getxattrat", pathBytes, errno)
			}
			// A context's third field is its type.
			fields := strings.Split(current, ":")
			wanted, ok := contexts.lookup(path, fileType)
			if !ok || wanted == current || len(fields) > 2 && slices.Contains(customizableTypes, fields[2]) {
				return nil
			}
			if errno := setFileAttribute(directory, name, selinuxAttribute, wanted+"\x00"); errno != 0 && errno != syscall.ENOTSUP && errno != syscall.ENOENT {
				logLine("vm-setup could not label " + path + " as " + wanted + ".")
				labeled = false
			}
			return nil
		})
		if err != nil {
			logLine(err.Error())
			labeled = false
		}
		if oversized > 0 {
			logLine("Paths of " + strconv.Itoa(pathMax) + " bytes or more keep their labels: " + strconv.Itoa(oversized) + " below " + root + ", with the files below them.")
		}
	}
	return labeled
}

// setSysctls writes each name=value setting under /proc/sys.
func setSysctls(settings []string) bool {
	for _, setting := range settings {
		name, value, set := strings.Cut(setting, "=")
		if !set || !writeAtOnce("/proc/sys/"+strings.ReplaceAll(name, ".", "/"), value) {
			logLine("vm-setup could not set " + setting + ".")
			return false
		}
	}
	return true
}

// loadModules loads each module that the .conf files of directory list, after the modules it needs, and fails
// when they list none.
func loadModules(directory string) bool {
	entries, ok := listDirectory(directory)
	if !ok {
		logLine("The files of " + directory + " could not be listed.")
		return false
	}
	// A .conf file lists one module a line, apart from the lines that are blank or comments, which begin with "#" or ";".
	var modules []struct{ file, name string }
	for _, entry := range entries {
		if !strings.HasSuffix(entry, ".conf") {
			continue
		}
		file := directory + "/" + entry
		text, ok := readFile(file)
		if !ok {
			logLine("The module list " + file + " could not be read.")
			return false
		}
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) != 0 && fields[0][0] != '#' && fields[0][0] != ';' {
				modules = append(modules, struct{ file, name string }{file, fields[0]})
			}
		}
	}
	if len(modules) == 0 {
		logLine(directory + " names no module.")
		return false
	}
	release, ok := readFile("/proc/sys/kernel/osrelease")
	kernelDirectory := "/usr/lib/modules/" + strings.TrimSpace(release)
	dependencyList, dependenciesRead := readFile(kernelDirectory + "/modules.dep")
	builtinList, builtinRead := readFile(kernelDirectory + "/modules.builtin")
	if !ok || !dependenciesRead || !builtinRead {
		logLine("The lists of " + kernelDirectory + " could not be read.")
		return false
	}
	moduleFiles, dependencies, builtin := map[string]string{}, map[string][]string{}, map[string]bool{}
	for _, line := range strings.Split(dependencyList, "\n") {
		if file, rest, found := strings.Cut(line, ":"); found {
			moduleFiles[moduleName(file)] = file
			dependencies[file] = strings.Fields(rest)
		}
	}
	for _, line := range strings.Split(builtinList, "\n") {
		builtin[moduleName(line)] = true
	}
	var ordered []string
	var add func(file string)
	add = func(file string) {
		if slices.Contains(ordered, file) {
			return
		}
		for _, dependency := range dependencies[file] {
			add(dependency)
		}
		ordered = append(ordered, file)
	}
	for _, module := range modules {
		name := underscored(module.name)
		if file, found := moduleFiles[name]; found {
			add(file)
		} else if !builtin[name] {
			logLine(module.file + " names " + module.name + ", which the kernel lacks.")
			return false
		}
	}
	for _, file := range ordered {
		if !loadModule(kernelDirectory + "/" + file) {
			return false
		}
	}
	return true
}

// underscored returns the name with underscores in place of hyphens, which modprobe treats as one
// character in a module's name.
func underscored(name string) string {
	return strings.ReplaceAll(name, "-", "_")
}

// moduleName returns the name that modprobe gives the module file at path.
func moduleName(path string) string {
	name := path[strings.LastIndex(path, "/")+1:]
	if end := strings.Index(name, ".ko"); end >= 0 {
		name = name[:end]
	}
	return underscored(name)
}

// The variables and functions below are these steps' contact with the machine.

var readFile = func(path string) (string, bool) {
	data, err := os.ReadFile(path)
	return string(data), err == nil
}

var listDirectory = func(path string) ([]string, bool) {
	entries, err := os.ReadDir(path)
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names, err == nil
}

var logLine = func(text string) { os.Stderr.WriteString(text + "\n") }

// writeAtOnce writes the content in one write, which the kernel's files take as one request.
var writeAtOnce = func(path string, content string) bool {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		logLine(err.Error())
		return false
	}
	_, err = file.Write([]byte(content))
	if err := errors.Join(err, file.Close()); err != nil {
		logLine(err.Error())
		return false
	}
	return true
}

const selinuxAttribute = "security.selinux"

// attributeArguments is the kernel's struct xattr_args on a 64-bit machine: the value's address, its size, and the
// flags of a set.
type attributeArguments struct {
	value       unsafe.Pointer
	size, flags uint32
}

// fileAttribute returns the extended attribute of the file that name names in the open directory, a symbolic link's
// own. 464 is getxattrat, which Linux has from 6.13.
var fileAttribute = func(directory int, name, attributeName string) (string, syscall.Errno) {
	// A file's name and an attribute's name hold no NUL byte, so both conversions pass.
	namePointer, _ := syscall.BytePtrFromString(name)
	attributePointer, _ := syscall.BytePtrFromString(attributeName)
	value := make([]byte, 512)
	arguments := attributeArguments{value: unsafe.Pointer(&value[0]), size: uint32(len(value))}
	length, _, errno := syscall.Syscall6(464, uintptr(directory), uintptr(unsafe.Pointer(namePointer)), atSymlinkNoFollow,
		uintptr(unsafe.Pointer(attributePointer)), uintptr(unsafe.Pointer(&arguments)), unsafe.Sizeof(arguments))
	if errno != 0 {
		return "", errno
	}
	return string(value[:length]), 0
}

// setFileAttribute sets the extended attribute of the file that name names in the open directory, a symbolic link's
// own. 463 is setxattrat.
var setFileAttribute = func(directory int, name, attributeName, value string) syscall.Errno {
	namePointer, _ := syscall.BytePtrFromString(name)
	attributePointer, _ := syscall.BytePtrFromString(attributeName)
	arguments := attributeArguments{value: unsafe.Pointer(unsafe.StringData(value)), size: uint32(len(value))}
	_, _, errno := syscall.Syscall6(463, uintptr(directory), uintptr(unsafe.Pointer(namePointer)), atSymlinkNoFollow,
		uintptr(unsafe.Pointer(attributePointer)), uintptr(unsafe.Pointer(&arguments)), unsafe.Sizeof(arguments))
	return errno
}

var loadModule = func(path string) bool {
	module, err := os.Open(path)
	if err != nil {
		logLine(err.Error())
		return false
	}
	defer module.Close()
	// The flag 4, MODULE_INIT_COMPRESSED_FILE, has the kernel decompress the module. 273 is finit_module
	// on arm64, the VM's one architecture.
	flags := uintptr(0)
	if !strings.HasSuffix(path, ".ko") {
		flags = 4
	}
	options := []byte{0}
	_, _, errno := syscall.Syscall(273, module.Fd(), uintptr(unsafe.Pointer(&options[0])), flags)
	if errno != 0 && errno != syscall.EEXIST {
		logLine("Loading " + path + " failed: " + errno.Error())
		return false
	}
	return true
}

func linkUp(name string) bool {
	// A routing netlink socket takes the interface ioctls, so the step makes netlink sockets alone.
	socket, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		logLine("socket: " + err.Error())
		return false
	}
	defer syscall.Close(socket)
	// struct ifreq holds the name in 16 bytes and then a union of 24, whose first two hold the flags.
	var request struct {
		name  [syscall.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}
	copy(request.name[:syscall.IFNAMSIZ-1], name)
	for _, code := range []uintptr{syscall.SIOCGIFFLAGS, syscall.SIOCSIFFLAGS} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(socket), code, uintptr(unsafe.Pointer(&request))); errno != 0 {
			logLine("Bringing " + name + " up failed: " + errno.Error())
			return false
		}
		request.flags |= syscall.IFF_UP
	}
	return true
}

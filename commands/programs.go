package commands

// LibraryProjects names the projects that hold packages alone. A project that imports one names it in the go.mod of its
// clone as ../<name>, so each stands under this name beside the sources of every project that is compiled or checked.
var LibraryProjects = []string{"DNS-01-certificates", "Go-CI-checks", "PBKDF2-passwords", "TOML-to-JSON"}

// ExtraPrograms returns the programs that the project's repository holds beside its server, each in the
// directory of its name.
func ExtraPrograms(project string) []string {
	if project == "solomail" {
		return []string{"report-server"}
	}
	return nil
}

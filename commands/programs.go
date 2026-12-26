package commands

// ExtraPrograms returns the programs that the project's repository holds beside its server, each in the
// directory of its name.
func ExtraPrograms(project string) []string {
	if project == "solomail" {
		return []string{"report-server"}
	}
	return nil
}

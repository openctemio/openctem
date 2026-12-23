package jira

// The rights a ticketing connection needs in its default project. A missing
// one is recorded as a warning on the connection (status stays connected);
// the words are fixed tokens that the console words in the reader's language.
const (
	RightSeeProject   = "see_project"
	RightCreateIssues = "create_issues"
	RightAddComments  = "add_comments"
	RightMoveIssues   = "move_issues"
)

// ConnectionTestResult is what a successful login test also learned: the
// rights the account lacks in the default project. Empty when none is
// missing, or when no default project is set.
type ConnectionTestResult struct {
	MissingRights []string
	// RightsNotChecked: the login is good, but Jira did not say which rights
	// the account has.
	RightsNotChecked bool
}

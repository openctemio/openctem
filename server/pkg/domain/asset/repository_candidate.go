package asset

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RepositoryCandidate is a stored repository that may be the one a request
// names: what identifies it, nothing else.
type RepositoryCandidate struct {
	AssetID    shared.ID
	Name       string // asset name
	FullName   string // of the extension
	RepoID     string // the code host's id
	Provider   Provider
	ExternalID string
	Address    string // web, clone or ssh address
}

// OnlyShortName reports whether the row is nothing but this short name: no
// owner, no id, no address. Anything more says that it is a certain
// repository.
func (c RepositoryCandidate) OnlyShortName(short string) bool {
	return strings.EqualFold(c.Name, short) && c.RepoID == "" && c.Address == "" &&
		(c.FullName == "" || strings.EqualFold(c.FullName, short)) &&
		(c.ExternalID == "" || strings.EqualFold(c.ExternalID, short))
}

package scm

import (
	"fmt"
	"net/url"
	"strings"
)

// repoPath is the "owner/name" part of a provider address for a repository's
// full name. The name is data: both parts are escaped, and anything that is
// not exactly one owner and one name is no repository (ErrNotFound), so it
// can never lead to another address of the provider.
func repoPath(fullName string) (string, error) {
	owner, name, _ := strings.Cut(fullName, "/")
	for _, part := range []string{owner, name} {
		if part == "" || part == "." || part == ".." || strings.Contains(part, "/") {
			return "", ErrNotFound.Wrap(fmt.Errorf("%q is not an owner/name repository", fullName))
		}
	}
	return url.PathEscape(owner) + "/" + url.PathEscape(name), nil
}

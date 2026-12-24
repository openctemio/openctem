package scm

import (
	"fmt"
	"net/url"
	"strings"
)

// repoPath is the "owner/name" part of a provider address for a repository's
// full name (see repoRef).
func repoPath(fullName string) (string, error) {
	owner, name, _ := strings.Cut(fullName, "/")
	return repoRef(owner, name)
}

// repoRef is repoPath for an owner and a name that arrive separately. They
// are data: both are escaped, and anything that is not exactly one owner and
// one name is no repository (ErrNotFound), so it can never lead to another
// address of the provider.
func repoRef(owner, name string) (string, error) {
	for _, part := range []string{owner, name} {
		if part == "" || part == "." || part == ".." || strings.Contains(part, "/") {
			return "", ErrNotFound.Wrap(fmt.Errorf("%q is not an owner/name repository", owner+"/"+name))
		}
	}
	return url.PathEscape(owner) + "/" + url.PathEscape(name), nil
}

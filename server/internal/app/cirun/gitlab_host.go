package cirun

import (
	"net/url"
	"strings"
)

// gitlabHostProject splits a GitLab repository asset name
// ("gitlab.example.com/group/project") into the host to find the
// organization's connection by and the project path. The host carries the
// instance's URL path ("gitlab.example.com/gitlab") when the verified token
// issuer names one on the same host, so a connection to that exact address
// is preferred over another instance on the same host; an issuer on another
// host never lends its path.
func gitlabHostProject(repository, issuer string) (host, project string, ok bool) {
	host, project, ok = strings.Cut(strings.ToLower(repository), "/")
	if !ok || host == "" || project == "" {
		return "", "", false
	}
	if u, err := url.Parse(issuer); err == nil && strings.EqualFold(u.Host, host) {
		if p := strings.Trim(u.Path, "/"); p != "" {
			host += "/" + strings.ToLower(p)
		}
	}
	return host, project, true
}

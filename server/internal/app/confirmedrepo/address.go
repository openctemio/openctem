package confirmedrepo

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
)

var (
	hostRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
	pathRE   = regexp.MustCompile(`^[a-z0-9._~-]+(?:/[a-z0-9._~-]+)+$`)
	commitRE = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

const (
	azureHost     = "dev.azure.com"
	bitbucketHost = "bitbucket.org"
)

// Address is where a repository is: a server and a path, lower case, never a
// user, password or query.
type Address struct {
	Host string
	Port string // "" for the usual one, or when the name does not say it
	Path string
}

// ParseName reads the name of a repository asset (host/owner/name, or an
// address of it). ok is false when the name is not one.
func ParseName(name string) (a Address, ok bool) {
	if i := strings.IndexAny(name, "?#"); i >= 0 {
		name = name[:i]
	}
	// Without a scheme or a user, the first segment is a host only with a dot.
	if first, _, _ := strings.Cut(name, "/"); !strings.ContainsAny(first, ".:@") {
		return Address{}, false
	}
	a.Host, a.Path = cirun.RepositoryFromURL(name)
	if !hostRE.MatchString(a.Host) || !pathRE.MatchString(a.Path) {
		return Address{}, false
	}
	web := name
	if !strings.Contains(web, "://") && !strings.Contains(web, "@") {
		web = "https://" + web
	}
	a.Port = cirun.ServerOf(web).Port
	return a, true
}

// Name is host/owner/name without the port.
func (a Address) Name() string { return a.Host + "/" + a.Path }

func (a Address) server() string {
	if a.Port == "" {
		return a.Host
	}
	return a.Host + ":" + a.Port
}

// Repository is a repository the organization confirmed as its own.
type Repository struct {
	Address
	// Provider is that of the organization's Git connection to the server, ""
	// when it has none. It is never guessed from the name of the host.
	Provider integration.Provider
	// under is the path the code host itself is served under, "" for most.
	under string
}

// Server is the host, with its port when that is not the usual one.
func (r Repository) Server() string { return r.server() }

// Project is the path of the repository on its code host.
func (r Repository) Project() string {
	return strings.TrimPrefix(r.Path, strings.TrimPrefix(r.under+"/", "/"))
}

// CloneURL is the HTTPS address Git fetches from, "" when it cannot be told.
func (r Repository) CloneURL() string {
	path := r.Path + ".git"
	switch {
	case r.Host == azureHost:
		owner, name, ok := azurePath(r.Path)
		if !ok {
			return ""
		}
		path = owner + "/_git/" + name
	case r.Provider == integration.ProviderAzureDevOps:
		return ""
	case r.Provider == integration.ProviderBitbucket && r.Host != bitbucketHost && !strings.HasPrefix(path, "scm/"):
		path = "scm/" + path
	}
	return "https://" + r.server() + "/" + path
}

// azurePath splits organization/project/repository.
func azurePath(path string) (project, name string, ok bool) {
	if strings.Count(path, "/") != 2 {
		return "", "", false
	}
	i := strings.LastIndex(path, "/")
	return path[:i], path[i+1:], true
}

// WebURL is the page of one file at one commit, "" when the provider is not
// known or a part is not clean: commit, file and line come from a report. Line 0
// is a line that is not known.
func (r Repository) WebURL(commit, file string, line int) string {
	if !commitRE.MatchString(commit) || line < 0 || !cleanFile(file) {
		return ""
	}
	segments := strings.Split(file, "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	escaped, base, at := strings.Join(segments, "/"), "https://"+r.server()+"/"+r.Path, strconv.Itoa(line)
	anchor := func(prefix string) string {
		if line == 0 {
			return ""
		}
		return prefix + at
	}
	switch r.Provider {
	case integration.ProviderGitHub:
		return base + "/blob/" + commit + "/" + escaped + anchor("#L")
	case integration.ProviderGitLab:
		return base + "/-/blob/" + commit + "/" + escaped + anchor("#L")
	case integration.ProviderBitbucket:
		if r.Host == bitbucketHost {
			return base + "/src/" + commit + "/" + escaped + anchor("#lines-")
		}
	case integration.ProviderAzureDevOps:
		if clone := r.CloneURL(); clone != "" {
			return clone + "?path=" + strings.ReplaceAll(url.QueryEscape("/"+file), "+", "%20") + "&version=GC" + commit + anchor("&line=")
		}
	}
	return ""
}

// cleanFile: a path inside the repository with nothing an address reads.
func cleanFile(file string) bool {
	if file == "" || strings.ContainsAny(file, `?#%\`) || strings.ContainsFunc(file, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(file, "/"), func(s string) bool { return s == "" || s == "." || s == ".." })
}

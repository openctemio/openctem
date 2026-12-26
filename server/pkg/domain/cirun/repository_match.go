package cirun

import (
	"cmp"
	"net/url"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// CodeServer is where a repository lives. Two servers on one machine differ
// by their port; an SSH address has a port of its own, which says nothing
// about the server.
type CodeServer struct {
	Host      string // lower case, "" when not known
	Port      string // "" for the usual one of the scheme
	PortKnown bool   // false for an SSH address
}

// ServerOf reads the server from an address of a repository.
func ServerOf(address string) CodeServer {
	host, _ := RepositoryFromURL(address)
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || (u.Scheme != schemeHTTPS && u.Scheme != schemeHTTP) {
		return CodeServer{Host: host}
	}
	if host == "" {
		host = strings.ToLower(u.Hostname())
	}
	port := u.Port()
	if (u.Scheme == schemeHTTPS && port == "443") || (u.Scheme == schemeHTTP && port == "80") {
		port = ""
	}
	return CodeServer{Host: host, Port: port, PortKnown: true}
}

// serverOfName reads the server from an asset name host/path. A name without
// a port does not say that there is none: older imports left it out. A host
// without a dot is one only when it is the host asked for: it may be a group.
func serverOfName(name, path, asked string) CodeServer {
	host, ok := strings.CutSuffix(strings.ToLower(name), "/"+strings.ToLower(path))
	if !ok || path == "" || strings.Contains(host, "/") || (!strings.ContainsAny(host, ".:") && (asked == "" || host != asked)) {
		return CodeServer{}
	}
	host, port, hasPort := strings.Cut(host, ":")
	if port == "443" || port == "80" {
		port = ""
	}
	return CodeServer{Host: host, Port: port, PortKnown: hasPort}
}

// serverMatch says how sure it is that two addresses are on one server.
type serverMatch int

const (
	otherServer       serverMatch = iota
	perhapsSameServer             // a port, or a host, is not known
	sameServer
)

func (a CodeServer) compare(b CodeServer) serverMatch {
	switch {
	case a.Host == "" && b.Host == "":
		return sameServer // neither names one: the path decides
	case a.Host == "" || b.Host == "":
		return perhapsSameServer
	case a.Host != b.Host || (a.PortKnown && b.PortKnown && a.Port != b.Port):
		return otherServer
	case a.PortKnown && b.PortKnown:
		return sameServer
	}
	return perhapsSameServer
}

func (a CodeServer) String() string {
	if a.Port == "" {
		return a.Host
	}
	return a.Host + ":" + a.Port
}

// RepositoryKey is what identifies a repository that is added, imported or
// reported by CI.
type RepositoryKey struct {
	Server   CodeServer // no host when the request has no usable address
	Path     string     // "acme/shop"
	provider asset.Provider
	repoID   string // the code host's id
}

// NewRepositoryKey reads what a request says: the first usable address, the
// full path and the code host's id.
func NewRepositoryKey(provider asset.Provider, repoID, fullName string, addresses ...string) RepositoryKey {
	k := RepositoryKey{provider: provider, repoID: repoID}
	for _, address := range addresses {
		if k.Server = ServerOf(address); k.Server.Host != "" {
			break
		}
	}
	k.Path = asset.NormalizeName(fullName, asset.AssetTypeRepository, "")
	if k.Server.Host != "" {
		k.Path = strings.TrimPrefix(strings.TrimPrefix(k.Path, k.Server.String()+"/"), k.Server.Host+"/")
	}
	if strings.EqualFold(k.repoID, fullName) {
		k.repoID = "" // a path in the id's place
	}
	return k
}

// Name is the full name of the repository: host/path, with the port of a
// server that has its own, or the path without a known host.
func (k RepositoryKey) Name() string {
	if k.Server.Host == "" {
		return k.Path
	}
	return k.Server.String() + "/" + k.Path
}

// NewName is the name a repository is stored under for the first time:
// host/path, as every report names it. Only when another stored repository
// has that host and path does the port tell the two apart.
func (k RepositoryKey) NewName(stored []asset.RepositoryCandidate) string {
	if k.Server.Host == "" {
		return k.Path
	}
	if k.Server.PortKnown && slices.ContainsFunc(stored, func(c asset.RepositoryCandidate) bool { return k.AtHost(c.Name) }) {
		return k.nameWithPort()
	}
	return k.Server.Host + "/" + k.Path
}

// nameWithPort is host:port/path, also for the usual port.
func (k RepositoryKey) nameWithPort() string {
	return k.Server.Host + ":" + cmp.Or(k.Server.Port, "443") + "/" + k.Path
}

// IDs is what to look the id up with.
func (k RepositoryKey) IDs() []string {
	if k.repoID == "" {
		return []string{}
	}
	return []string{k.repoID}
}

// RepoID is the code host's id, "" when not given.
func (k RepositoryKey) RepoID() string { return k.repoID }

// Names is what to look the path up with: with and without the port.
func (k RepositoryKey) Names() []string {
	out := []string{k.Path, k.Name()}
	if k.Server.Port != "" {
		out = append(out, k.Server.Host+"/"+k.Path)
	} else if k.Server.PortKnown {
		out = append(out, k.nameWithPort())
	}
	return out
}

// ShortName is the last part of the path.
func (k RepositoryKey) ShortName() string { return k.Path[strings.LastIndex(k.Path, "/")+1:] }

// otherProvider reports whether both name a kind of code host, and not the
// same one. CI and repository import store none.
func (k RepositoryKey) otherProvider(c asset.Provider) bool {
	return k.provider.IsSCM() && c.IsSCM() && k.provider != c
}

// serverOfRow reads the server of a stored row from its address, else from its
// name.
func (k RepositoryKey) serverOfRow(c asset.RepositoryCandidate) CodeServer {
	at := ServerOf(c.Address)
	if at.Host == "" {
		at = serverOfName(c.Name, k.Path, k.Server.Host)
	}
	if at.Host == "" {
		at = serverOfName(c.Name, c.FullName, k.Server.Host)
	}
	return at
}

// MatchCheckout is Match for a job that knows its repository by the address it
// checks out from (Azure Pipelines, CircleCI, Jenkins). That may be an
// internal port of the server, so the only row with the path on the host is
// the repository whatever its port. With more of them the port decides.
func (k RepositoryKey) MatchCheckout(stored []asset.RepositoryCandidate) *asset.RepositoryCandidate {
	var here []asset.RepositoryCandidate
	for _, c := range stored {
		samePath := k.AtHost(c.Name) || k.AtHost(c.FullName) || strings.EqualFold(c.FullName, k.Path)
		if samePath && k.Server.Host != "" && k.serverOfRow(c).Host == k.Server.Host {
			here = append(here, c)
		}
	}
	if len(here) == 1 {
		return &here[0]
	}
	if c, same := k.Match(here); same {
		return c
	}
	return nil
}

// sameID reports whether the row is the repository with the key's id at the
// same server.
func (k RepositoryKey) sameID(c asset.RepositoryCandidate) bool {
	return k.Server.Host != "" && k.repoID != "" && c.RepoID == k.repoID && !k.otherProvider(c.Provider) &&
		k.Server.compare(k.serverOfRow(c)) == sameServer
}

// MatchID is the part of Match that wins over all others, nil when no row is
// found by its id. The rows with the id are enough for it.
func (k RepositoryKey) MatchID(stored []asset.RepositoryCandidate) *asset.RepositoryCandidate {
	for i := range stored {
		if k.sameID(stored[i]) {
			return &stored[i]
		}
	}
	return nil
}

// Match picks the stored repository that is the named one. In order: the
// same id at the same server; the same full path there; the same full path
// at a server that is not known in full (an SSH address, a row without an
// address), when it is the only one or the only one that names the host; a row
// that is nothing but the short name, when it is the only one. An equal short name or path end alone is no match: two
// groups, or two servers, each have their own.
//
// same is false when the row only may be it: the last kind, and a request
// without an address for a row that has one. Such a request does not say
// which server it means, so it must not move the default branch.
func (k RepositoryKey) Match(stored []asset.RepositoryCandidate) (found *asset.RepositoryCandidate, same bool) {
	var byPath, perhaps, atHost, bare []*asset.RepositoryCandidate
	sure := map[*asset.RepositoryCandidate]bool{}
	names := k.Names()
	for i := range stored {
		c := &stored[i]
		at := k.serverOfRow(*c)
		server := k.Server.compare(at)
		if server == otherServer {
			continue
		}
		sameID := k.sameID(*c)
		samePath := slices.Contains(names, strings.ToLower(c.Name)) || slices.Contains(names, strings.ToLower(c.FullName))
		switch {
		case sameID:
			return c, true
		case samePath && server == sameServer:
			byPath = append(byPath, c)
		case samePath:
			perhaps = append(perhaps, c)
			if k.Server.Host != "" && at.Host != "" {
				atHost = append(atHost, c)
			}
			sure[c] = k.Server.Host != "" || at.Host == ""
		case c.OnlyShortName(k.ShortName()):
			bare = append(bare, c)
		}
	}
	switch {
	case len(byPath) > 0:
		return byPath[0], true
	case len(atHost) == 1:
		return atHost[0], true
	case len(perhaps) == 1:
		return perhaps[0], sure[perhaps[0]]
	case len(perhaps) == 0 && len(bare) == 1:
		return bare[0], false
	}
	return nil, false
}

// KeepsName reports whether a stored asset of the repository keeps its name:
// it says the same path, and at most leaves out the port of the server, or
// has it where the key does not know it.
func (k RepositoryKey) KeepsName(stored string) bool {
	if k.Server.Port != "" && strings.EqualFold(stored, k.Path) {
		return true
	}
	return k.AtHost(stored) && k.Server.compare(serverOfName(stored, k.Path, k.Server.Host)) != otherServer
}

// AtHost reports whether a stored name is the same path on the same host,
// whatever the port.
func (k RepositoryKey) AtHost(stored string) bool {
	at := serverOfName(stored, k.Path, k.Server.Host)
	return at.Host != "" && at.Host == k.Server.Host
}

// NamesServer reports whether the stored row says which server it is on, by
// its address or its name.
func (k RepositoryKey) NamesServer(c asset.RepositoryCandidate) bool {
	return ServerOf(c.Address).Host != "" || serverOfName(c.Name, k.Path, k.Server.Host).Host != ""
}

// NameWithoutPort is a repository's name as a report writes it: a CTIS value
// has no port. A name without one is returned as it is.
func NameWithoutPort(name string) string {
	server, path, ok := strings.Cut(name, "/")
	host, port, has := strings.Cut(server, ":")
	if !ok || !has || !isDigits(port) {
		return name
	}
	return host + "/" + path
}

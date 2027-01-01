package findingdetails

// Where a finding sits in the code, the lines around it, and what an
// application is told when there are none (docs/specs/mcp-finding-details.md,
// "The place in code").

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/confirmedrepo"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Limits of the lines around a finding and of a branch name.
const (
	MaxAroundLines = 40
	MaxAroundBytes = 6 * 1024
	MaxBranch      = 200
)

// Source is what the inventory says about the asset of a finding.
type Source struct {
	// Repository: the asset is a code repository; Name is then its name.
	Repository bool
	Name       string
	// Confirmed is set when the organization confirmed the repository and the
	// reader may see the asset. nil says neither which of both is missing.
	Confirmed *confirmedrepo.Repository
}

// Sources are the assets that could be read, by asset id.
type Sources map[shared.ID]Source

// Around are recorded lines that hold the reported ones.
type Around struct {
	FirstLine int    `json:"first_line"`
	Text      string `json:"text"`
}

// The fixed values of CodeAccess. The server chooses them; no text of a report
// is ever one of them.
const (
	RecordedAround = "around"
	RecordedLine   = "line"
	RecordedNone   = "none"

	AlsoClone  = "clone"
	AlsoOwnGit = "own_git"

	WhyNotSent         = "not_sent"
	WhyNotInRepository = "not_in_repository"

	sayNotSent         = "The scan did not send the lines of code. A new scan with a current runner or sensor brings them."
	sayNotInRepository = "This was not scanned from a repository. Only what is recorded can be read."
	sayNotPinned       = "The commit of the scan is not known. Use a file only if it holds the recorded line."
	sayLeftOut         = "Lines of code are recorded and are not in this answer; left_out says why."
	sayClaim           = "The repository in this finding is only a claim of a report."
	sayReadAt          = "Read it with a tool you already have for this host, at this commit."
	sayRead            = "Read it with a tool you already have for this host."
	saySteps           = "If nothing reads it, get_guide has the steps in repository.md."
	sayNotEnough       = "If you cannot read the code elsewhere: not enough data."
)

// CodeAccess says what of the code is in an answer and where else it can be
// read.
type CodeAccess struct {
	// Recorded and Complete are absent for a dependency: lines of code do not
	// answer which version is installed.
	Recorded string   `json:"recorded,omitempty"`
	Complete *bool    `json:"complete,omitempty"`
	Also     []string `json:"also,omitempty"`
	Pinned   bool     `json:"pinned"`
	WhyNone  string   `json:"why_none,omitempty"`
	// Fetch and Source are there only for a repository the organization
	// confirmed (internal/app/confirmedrepo).
	Fetch  *CodeFetch  `json:"fetch,omitempty"`
	Source *CodeSource `json:"source,omitempty"`
	Say    string      `json:"say,omitempty"`
}

// CodeFetch is one commit of a confirmed repository. The skills read this name.
type CodeFetch struct {
	URL    string `json:"url"`
	Commit string `json:"commit"`
}

// CodeSource says where the code is on its code host.
type CodeSource struct {
	// Provider is that of the organization's Git connection, absent when it has
	// none to this host: never guessed.
	Provider string `json:"provider,omitempty"`
	Host     string `json:"host"`
	Project  string `json:"project"`
	WebURL   string `json:"web_url,omitempty"`
}

// codeFacts is what CodeAccess needs beside the texts that go out.
type codeFacts struct {
	dependency bool
	// elsewhere: the asset is known not to be a repository and the scan named
	// no commit or branch.
	elsewhere bool
	// named: the repository is known and the path is safe to open.
	named  bool
	pinned bool
	// wholeFlow: every step of every data flow was built with its code.
	wholeFlow bool
	// claimed: a repository is named and not confirmed for this reader.
	claimed bool
	fetch   *CodeFetch
	source  *CodeSource
}

// CodeAccess is nil when the evidence was not built or the finding is not in
// code or a dependency. It follows from the texts d holds now.
func (d Details) CodeAccess() *CodeAccess {
	c := d.code
	if c == nil {
		return nil
	}
	a := &CodeAccess{Pinned: c.pinned, Fetch: c.fetch, Source: c.source}
	if c.named {
		a.Also = []string{AlsoClone, AlsoOwnGit}
	}
	if c.dependency {
		a.Say = strings.Join(c.sayWhere(), " ")
		return a
	}
	a.Complete = new(bool)
	var say []string
	switch e := d.Evidence; {
	case e != nil && e.Flow != nil && len(e.Flow.Code) > 0:
		a.Recorded = RecordedFlow
		*a.Complete = c.wholeFlow && !d.partLeftOut("flow")
	case e != nil && e.Around != nil:
		a.Recorded = RecordedAround
	case e != nil && e.Code != "":
		a.Recorded = RecordedLine
	default:
		a.Recorded = RecordedNone
		switch {
		case d.linesLeftOut():
			say = append(say, sayLeftOut)
		case c.elsewhere:
			a.WhyNone = WhyNotInRepository
			say = append(say, sayNotInRepository)
		default:
			a.WhyNone = WhyNotSent
			say = append(say, sayNotSent)
		}
	}
	if !c.pinned && a.WhyNone != WhyNotInRepository {
		say = append(say, sayNotPinned)
	}
	say = append(say, c.sayWhere()...)
	if a.Recorded == RecordedNone {
		say = append(say, sayNotEnough)
	}
	a.Say = strings.Join(say, " ")
	return a
}

// sayWhere says how the repository can be read, or that it is only a claim.
func (c *codeFacts) sayWhere() []string {
	switch {
	case c.fetch != nil:
		return []string{sayReadAt, saySteps}
	case c.source != nil:
		return []string{sayRead, saySteps}
	case c.claimed:
		return []string{sayClaim}
	}
	return nil
}

func (d Details) linesLeftOut() bool {
	return d.partLeftOut("code", "around", "flow")
}

func (d Details) partLeftOut(parts ...string) bool {
	return slices.ContainsFunc(d.LeftOut, func(l LeftOut) bool { return slices.Contains(parts, l.Part) })
}

// InCode reports whether CodeAccess is given for f: a finding in code or a
// dependency that is no leaked secret.
func InCode(f *vulnerability.Finding) bool {
	known, _ := codeKind(f)
	return known && !leakedSecret(f)
}

func codeKind(f *vulnerability.Finding) (known, dependency bool) {
	switch f.Source() {
	case vulnerability.FindingSourceSAST, vulnerability.FindingSourceSARIF, vulnerability.FindingSourceIaC:
		return true, false
	case vulnerability.FindingSourceSCA, vulnerability.FindingSourceSCATool, vulnerability.FindingSourceContainer:
		return true, true
	}
	return false, false
}

func factsOf(f *vulnerability.Finding, sources Sources) *codeFacts {
	known, dependency := codeKind(f)
	if !known {
		return nil
	}
	c := &codeFacts{dependency: dependency}
	src, read := sources[f.AssetID()]
	commit := commitOf(f)
	c.pinned = commit != ""
	c.elsewhere = read && !src.Repository && f.LastSeenCommit() == "" && f.LastSeenBranch() == ""
	// Nobody is sent to a file that holds secrets by its name.
	if !src.Repository || repositoryName(src.Name) == "" || holdsSecrets(f.FilePath()) {
		return c
	}
	c.named = openable(f.FilePath())
	c.locate(src.Confirmed, f, commit)
	return c
}

// locate says where the code is, once the organization confirmed the repository.
// The host and the project come from there, the commit, file and line from the
// report: what is not clean of them is left out.
func (c *codeFacts) locate(r *confirmedrepo.Repository, f *vulnerability.Finding, commit string) {
	if r == nil {
		c.claimed = true
		return
	}
	c.source = &CodeSource{Provider: r.Provider.String(), Host: r.Server(), Project: r.Project()}
	if commit == "" || !c.named {
		return
	}
	c.source.WebURL = r.WebURL(commit, f.FilePath(), f.StartLine())
	if url := r.CloneURL(); url != "" {
		c.fetch = &CodeFetch{URL: url, Commit: commit}
	}
}

// secretFileRE are names of files that are there to hold secrets.
var secretFileRE = regexp.MustCompile(`(?i)(?:^|/)(?:` +
	`\.env(?:\.[^/]*)?|[^/]+\.env|\.envrc|` +
	`[^/]*\.(?:pem|key|p12|pfx|pkcs12|jks|keystore|kdbx?|ppk|asc|tfvars|tfstate)(?:\.(?:bak|backup|old|orig|enc))?|` +
	`id_(?:rsa|dsa|ecdsa|ed25519)[^/]*|` +
	`\.(?:netrc|npmrc|pypirc|pgpass|htpasswd|git-credentials|dockercfg|vault-token)|_netrc|kubeconfig|` +
	`\.(?:ssh|aws|gnupg)/.*|\.docker/config\.json|` +
	`(?:credentials?|secrets?|passwords?)(?:\.(?:json|ya?ml|toml|ini|txt|xml|csv|properties|conf|cfg|enc))?` +
	`)$`)

// holdsSecrets reports whether the name of a file says that it holds secrets.
func holdsSecrets(path string) bool {
	return secretFileRE.MatchString(strings.ReplaceAll(path, `\`, "/"))
}

// openable reports whether an application may be asked to open the path in its
// own copy: it stays in the tree and holds nothing a command line reads.
func openable(path string) bool {
	if path == "" || len(path) > maxPlace || clean(path) != path || strings.Contains(path, "..") || strings.ContainsAny(path[:1], "/-:") {
		return false
	}
	return !strings.ContainsFunc(path, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ._/@+-()[],=", r)
	})
}

var commitRE = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

func commitOf(f *vulnerability.Finding) string {
	if c := f.LastSeenCommit(); commitRE.MatchString(c) {
		return c
	}
	return ""
}

// repositoryName is host/owner/name, built from the parts of the asset's name:
// never a user, password, port or query. "" when the name is not one.
func repositoryName(name string) string {
	a, ok := confirmedrepo.ParseName(name)
	if out := a.Name(); ok && clean(out) == out {
		return out
	}
	return ""
}

// place adds to a location in code where that code is.
func (b *builder) place(l *Location, f *vulnerability.Finding, sources Sources) {
	if l.Line > 0 && f.EndLine() > l.Line {
		l.EndLine = f.EndLine()
	}
	if src := sources[f.AssetID()]; src.Repository {
		l.Repository = repositoryName(src.Name)
	}
	l.Commit = commitOf(f)
	// A branch is one line of visible characters; anything else is not one.
	unseen := func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }
	if branch := f.LastSeenBranch(); branch != "" && !strings.ContainsFunc(branch, unseen) {
		l.Branch = b.short(string(PartLocation), b.cleaned(string(PartLocation), branch), MaxBranch)
	}
}

// noLines: there is no code, or the scanner's word that it kept it back.
func noLines(code string) bool {
	code = strings.TrimSpace(code)
	return code == "" || strings.EqualFold(code, vulnerability.SemgrepRequiresLogin)
}

// around are the recorded lines that hold the reported one, at most
// MaxAroundLines and MaxAroundBytes of them.
func (b *builder) around(f *vulnerability.Finding) *Around {
	first := f.ContextStartLine()
	if first < 1 || !f.ContextFits() {
		return nil
	}
	if !b.read.Checked() {
		b.leave("around", ReasonNotChecked)
		return nil
	}
	masked := b.read.Context()
	if noLines(masked) {
		return nil
	}
	text, hidden := cleanedCode(masked, f.FilePath())
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) != f.ContextLines() {
		// A hidden block took lines with it: the numbers would be wrong.
		b.leave("around", ReasonUnsafe)
		return nil
	}
	at := min(max(f.StartLine()-first, 0), len(lines)-1)
	from, to := 0, len(lines)
	if to > MaxAroundLines {
		from = min(max(at-MaxAroundLines/2, 0), to-MaxAroundLines)
		to = from + MaxAroundLines
	}
	size := func() int { return len(strings.Join(lines[from:to], "\n")) }
	for size() > MaxAroundBytes && to-from > 1 {
		if to-1-at >= at-from {
			to--
		} else {
			from++
		}
	}
	if from > 0 || to < len(lines) {
		b.leave("around", ReasonCut)
	}
	out := clean(strings.Join(lines[from:to], "\n"))
	if size() > MaxAroundBytes || strings.TrimSpace(out) == "" {
		return nil
	}
	b.suspect("around", aiprompt.CleanStored(out, f.FilePath()).Suspicious || hidden)
	return &Around{FirstLine: first + from, Text: out}
}

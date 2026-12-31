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
	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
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
}

// Sources are the assets that could be read, by asset id.
type Sources map[shared.ID]Source

// Around are recorded lines that hold the reported ones.
type Around struct {
	FirstLine int    `json:"first_line"`
	Text      string `json:"text"`
}

// The values of CodeAccess. The server chooses them; no text of a report is
// ever one of them.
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
	Say      string   `json:"say,omitempty"`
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
}

// CodeAccess is nil when the evidence was not built or the finding is not in
// code or a dependency. It follows from the texts d holds now.
func (d Details) CodeAccess() *CodeAccess {
	c := d.code
	if c == nil {
		return nil
	}
	a := &CodeAccess{Pinned: c.pinned}
	if c.named {
		a.Also = []string{AlsoClone, AlsoOwnGit}
	}
	if c.dependency {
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
	if a.Recorded == RecordedNone {
		say = append(say, sayNotEnough)
	}
	a.Say = strings.Join(say, " ")
	return a
}

func (d Details) linesLeftOut() bool {
	return d.partLeftOut("code", "around", "flow")
}

func (d Details) partLeftOut(parts ...string) bool {
	return slices.ContainsFunc(d.LeftOut, func(l LeftOut) bool { return slices.Contains(parts, l.Part) })
}

func factsOf(f *vulnerability.Finding, sources Sources) *codeFacts {
	c := &codeFacts{}
	switch f.Source() {
	case vulnerability.FindingSourceSAST, vulnerability.FindingSourceSARIF, vulnerability.FindingSourceIaC:
	case vulnerability.FindingSourceSCA, vulnerability.FindingSourceSCATool, vulnerability.FindingSourceContainer:
		c.dependency = true
	default:
		return nil
	}
	src, known := sources[f.AssetID()]
	c.pinned = commitOf(f) != ""
	c.elsewhere = known && !src.Repository && f.LastSeenCommit() == "" && f.LastSeenBranch() == ""
	c.named = src.Repository && repositoryName(src.Name) != "" && openable(f.FilePath())
	return c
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

var (
	commitRE   = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	repoHostRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
	repoPathRE = regexp.MustCompile(`^[a-z0-9._~-]+(?:/[a-z0-9._~-]+)+$`)
)

func commitOf(f *vulnerability.Finding) string {
	if c := f.LastSeenCommit(); commitRE.MatchString(c) {
		return c
	}
	return ""
}

// repositoryName is host/owner/name, built from the parts of the asset's name:
// never a user, password, port or query. "" when the name is not one.
func repositoryName(name string) string {
	if i := strings.IndexAny(name, "?#"); i >= 0 {
		name = name[:i]
	}
	// Without a scheme or a user, the first segment is a host only with a dot.
	if first, _, _ := strings.Cut(name, "/"); !strings.ContainsAny(first, ".:@") {
		return ""
	}
	host, path := cirun.RepositoryFromURL(name)
	if !repoHostRE.MatchString(host) || !repoPathRE.MatchString(path) {
		return ""
	}
	out := host + "/" + path
	if clean(out) != out {
		return ""
	}
	return out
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

// cleanedCode takes code that codesecret.Mask has passed once and removes its
// hidden characters, masks again and drops personal data. All of it before any
// cut: half a number is not recognized any more.
func cleanedCode(masked, path string) (text string, hidden bool) {
	seen, hidden := safetext.CleanForModel(masked)
	return clean(codesecret.Mask(seen, path)), hidden
}

// noLines: there is no code, or the scanner's word that it kept it back.
func noLines(code string) bool {
	code = strings.TrimSpace(code)
	return code == "" || strings.EqualFold(code, vulnerability.SemgrepRequiresLogin)
}

// around are the recorded lines that hold the reported one, at most
// MaxAroundLines and MaxAroundBytes of them.
func (b *builder) around(f *vulnerability.Finding) *Around {
	masked, first := codesecret.Mask(f.ContextSnippet(), f.FilePath()), f.ContextStartLine()
	if noLines(masked) || first < 1 || !f.ContextFits() {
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

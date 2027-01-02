// Package codeview is the one way the code of a finding reaches a reader: the
// console, the API, a ticket, an AI. Code beside a leaked secret is masked as
// strictly as the secret itself.
//
// A way out loads the places of the leaked secrets for all the findings it
// shows (Load, one query per organization) and reads every piece of code
// through For. A Hidden that was not loaded gives no code at all.
package codeview

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// File is one file of one asset.
type File struct {
	AssetID shared.ID
	Path    string
}

// Place is where a leaked secret was reported: a file, and the lines Start to
// End where they can be compared with the code (HideReported). Start 0:
// somewhere in the file.
type Place struct {
	// FindingID is the finding that reported the secret.
	FindingID  shared.ID
	AssetID    shared.ID
	Path       string
	Start, End int
}

// Places reads where the leaked secrets of one organization are, in any
// status, for the files asked about.
type Places interface {
	SecretPlaces(ctx context.Context, tenantID shared.ID, files []File) ([]Place, error)
}

// ErrUnavailable: there is nothing to ask where the secrets are.
var ErrUnavailable = errors.New("the places of leaked secrets cannot be read")

type span struct{ from, to int }

// whole is a span that covers a file.
var whole = span{0, int(^uint(0) >> 1)}

// Hidden tells which of the files that were asked about hold a leaked secret.
// The zero value was not loaded: no code goes out with it.
//
// For any other finding a secret covers its whole file: the line numbers of two
// records, made from different commits, cannot be compared. A leaked-secret
// finding keeps its own stored lines (Reader).
type Hidden struct{ files map[File][]Place }

// Loaded reports that the places were read.
func (h Hidden) Loaded() bool { return h.files != nil }

// path is the form two records of one file share.
func path(p string) string { return vulnerability.NormalizeRepoPath(p) }

// Load reads the places for the files the findings quote, and for more (the
// files of data flows, which are stored apart). On an error the result gives
// no code.
func Load(ctx context.Context, places Places, findings []*vulnerability.Finding, more ...File) (Hidden, error) {
	if places == nil {
		return Hidden{}, ErrUnavailable
	}
	asked := map[shared.ID]map[File]bool{}
	for _, f := range findings {
		if f == nil {
			continue
		}
		files := asked[f.TenantID()]
		if files == nil {
			files = map[File]bool{}
			asked[f.TenantID()] = files
		}
		for _, p := range filesOf(f) {
			files[File{f.AssetID(), p}] = true
		}
	}
	for _, files := range asked {
		for _, m := range more {
			files[m] = true
		}
	}
	return read(ctx, places, asked)
}

// LoadFiles is Load for a list that did not read the whole findings.
func LoadFiles(ctx context.Context, places Places, tenantID shared.ID, files []File) (Hidden, error) {
	if places == nil {
		return Hidden{}, ErrUnavailable
	}
	set := map[File]bool{}
	for _, f := range files {
		set[f] = true
	}
	return read(ctx, places, map[shared.ID]map[File]bool{tenantID: set})
}

func read(ctx context.Context, places Places, asked map[shared.ID]map[File]bool) (Hidden, error) {
	out := Hidden{files: map[File][]Place{}}
	for tenantID, files := range asked {
		var query []File
		for file := range files {
			norm := path(file.Path)
			if norm == "" {
				continue
			}
			key := File{file.AssetID, norm}
			if _, done := out.files[key]; !done {
				out.files[key] = nil
				query = append(query, key)
			}
		}
		if len(query) == 0 {
			continue
		}
		found, err := places.SecretPlaces(ctx, tenantID, query)
		if err != nil {
			return Hidden{}, err
		}
		// Both sides are compared in the same form of a path.
		for _, p := range found {
			key := File{p.AssetID, path(p.Path)}
			if _, ok := out.files[key]; ok {
				out.files[key] = append(out.files[key], p)
			}
		}
	}
	return out, nil
}

// spanOf is the lines start to end; start 0: somewhere in the file.
func spanOf(start, end int) span {
	if start <= 0 {
		return whole
	}
	return span{start, max(start, end)}
}

// filesOf are the files a finding quotes code of.
func filesOf(f *vulnerability.Finding) []string {
	out := []string{f.FilePath()}
	add := func(l *vulnerability.FindingLocation) {
		if l != nil && !slices.Contains(out, l.Path) {
			out = append(out, l.Path)
		}
	}
	for _, l := range f.RelatedLocations() {
		add(&l)
	}
	for _, s := range f.Stacks() {
		for _, fr := range s.Frames {
			add(fr.Location)
		}
	}
	for _, a := range f.Attachments() {
		for _, l := range a.Regions {
			add(&l)
		}
	}
	for _, flow := range f.DataFlows() {
		for _, step := range flow.Steps {
			add(step.Location)
		}
	}
	return out
}

// Reader reads the code of one finding.
type Reader struct {
	at Subject
	// id and leaked: the finding is itself a leaked secret, whose own lines were
	// masked where they were made.
	id     shared.ID
	leaked bool
	// f is nil when only the place of the finding was read.
	f *vulnerability.Finding
	h Hidden
}

// Subject is the finding that quotes the code, for a list that did not read the
// whole finding.
type Subject struct {
	AssetID  shared.ID
	FilePath string
	// Credential: the finding is about a stored credential (credentialRule).
	Credential bool
}

// For is the code of f as a reader may see it.
func For(f *vulnerability.Finding, h Hidden) Reader {
	return Reader{at: Subject{f.AssetID(), f.FilePath(), credentialRule(f)}, id: f.ID(), leaked: leakedSecret(f), f: f, h: h}
}

// leakedSecret is the condition of the secret places query.
func leakedSecret(f *vulnerability.Finding) bool {
	return f.Source() == vulnerability.FindingSourceSecret || f.FindingType() == vulnerability.FindingTypeSecret || f.SecretType() != ""
}

// ForSubject is For where only the place is at hand. Snippet and Context are
// not for it.
func ForSubject(s Subject, h Hidden) Reader { return Reader{at: s, h: h} }

// StoredCredential reports that a weakness list is about a stored credential.
func StoredCredential(cweIDs []string) bool { return hasStoredCWE(cweIDs) }

// Checked reports that the code could be checked against the leaked secrets.
// Without that every text is empty.
func (r Reader) Checked() bool { return r.h.Loaded() }

// Snippet is the code of the reported place.
func (r Reader) Snippet() string { return r.Stored(r.f.StartLine(), r.f.Snippet()) }

// Context is the lines around the reported place.
func (r Reader) Context() string {
	return r.Stored(r.f.ContextStartLine(), r.f.ContextSnippet())
}

// Location is l with its code as a reader may see it. l is not changed.
func (r Reader) Location(l vulnerability.FindingLocation) vulnerability.FindingLocation {
	file := l.Path
	if file == "" {
		file = r.at.FilePath
	}
	l.Snippet = r.Text(file, l.StartLine, l.Snippet)
	l.ContextSnippet = r.Text(file, l.ContextStartLine, l.ContextSnippet)
	return l
}

var (
	hiddenKey = regexp.MustCompile(`^\s*\[hidden, ([0-9]{1,6}) lines\]\s*$`)
)

// Text is code of file that the finding quotes, from the line first (0: not
// known). Credentials are masked everywhere. In a file a leaked secret was
// reported in, and in the own file of a finding about a stored credential, every
// line keeps only what stands clear of a mask, or nothing.
//
// A leaked-secret finding reads its own file otherwise: its lines stay, without
// those of the other leaked secrets where the line numbers can be compared.
// Text without a line number is not taken for its own stored lines.
func (r Reader) Text(file string, first int, code string) string {
	return r.read(file, first, code, first > 0)
}

// Stored is code the finding stores of its own file, from the line first (0:
// not known).
func (r Reader) Stored(first int, code string) string {
	return r.read(r.at.FilePath, first, code, true)
}

func (r Reader) read(file string, first int, code string, stored bool) string {
	if !r.h.Loaded() || code == "" {
		return ""
	}
	if file == "" {
		file = r.at.FilePath
	}
	shown := codesecret.Mask(code, file)
	if code == vulnerability.SemgrepRequiresLogin {
		return shown
	}
	norm := path(file)
	var secrets []Place
	if norm != "" {
		found, asked := r.h.files[File{r.at.AssetID, norm}]
		if !asked {
			return ""
		}
		secrets = found
	}
	own := norm == path(r.at.FilePath)
	switch {
	case r.leaked && own && stored:
		// Hidden before masking, which can join the lines of a key.
		return codesecret.Mask(hideOthers(code, first, secrets, r.id), file)
	case len(secrets) > 0:
		return hide(shown, 0, []span{whole})
	case r.at.Credential && own:
		return hideUnclear(shown)
	}
	return shown
}

// hideOthers hides the lines of the secrets that other findings reported, where
// both sides have line numbers.
func hideOthers(shown string, first int, secrets []Place, self shared.ID) string {
	if first <= 0 {
		return shown
	}
	var spans []span
	for _, p := range secrets {
		if p.FindingID != self && p.Start > 0 {
			spans = append(spans, spanOf(p.Start, p.End))
		}
	}
	return hide(shown, first, spans)
}

// HideReported is masked code of one file with the lines of the leaked secrets
// hidden, for code that is received before anything is stored. places are the
// secrets of that file.
func HideReported(masked string, first int, places []Place) string {
	if masked == vulnerability.SemgrepRequiresLogin {
		return masked
	}
	spans := make([]span, len(places))
	for i, p := range places {
		spans[i] = spanOf(p.Start, p.End)
	}
	return hide(masked, first, spans)
}

// hideUnclear is the code of a finding about a stored credential. A line whose
// value is hidden as a whole stays, so that a reader sees the call or the name it
// was given to. Of a line with a part of a value beside the mask only what stands
// clear of it stays, and of a line without a mask nothing: the value may be in it.
func hideUnclear(shown string) string {
	lines, all := strings.Split(hide(shown, 0, []span{whole}), "\n"), strings.Split(shown, "\n")
	if len(lines) == len(all) { // the lines of a key were not joined
		for i, line := range all {
			if wholeValues(line) {
				lines[i] = line
			}
		}
	}
	return strings.Join(lines, "\n")
}

// hide keeps of each line in spans only what stands clear of a mask, or nothing.
func hide(shown string, first int, spans []span) string {
	if !overlaps(spans, first, strings.Count(shown, "\n")+1) {
		return shown
	}
	lines := strings.Split(ctis.SecretLines(shown), "\n")
	at := first
	for i, line := range lines {
		from, last := at, at
		m := hiddenKey.FindStringSubmatch(line)
		if m != nil {
			n, _ := strconv.Atoi(m[1])
			from, last = at-1, at+max(n, 1)-1
		}
		at = last + 1
		if m != nil || strings.TrimSpace(line) == "" || first > 0 && !overlaps(spans, from, last-from+1) {
			continue
		}
		switch {
		case maskRE.MatchString(line):
			lines[i] = OnlyMasks(line)
		default:
			lines[i] = ctis.HiddenLine
		}
	}
	return strings.Join(lines, "\n")
}

// overlaps reports that one of the n lines from first is in a span. first 0:
// the lines are not known, so any span does.
func overlaps(spans []span, first, n int) bool {
	if first <= 0 {
		return len(spans) > 0
	}
	return slices.ContainsFunc(spans, func(s span) bool { return s.from < first+n && s.to >= first })
}

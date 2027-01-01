// Package findingdetails builds what a connected AI application outside the
// platform may read about one finding beyond its title and scores: the
// description, the place, the evidence, the comments and the history, cleaned.
//
// It does not decide whether the caller may read them: the organization's
// switch, the person's consent, the data scope and the campaign rules are
// checked before (internal/infra/http/handler). See
// docs/specs/mcp-finding-details.md.
package findingdetails

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Part is one part of a finding an application may ask for.
type Part string

const (
	PartDescription Part = "description"
	PartLocation    Part = "location"
	PartEvidence    Part = "evidence"
)

// Parts are all parts, in the order they are answered.
var Parts = []Part{PartDescription, PartLocation, PartEvidence, PartComments, PartHistory}

// Limits of the texts, in characters and lines.
const (
	MaxDescription = 4000
	MaxCodeLines   = 60
	maxPlace       = 1000
)

// Reason says why a part, or a text of it, is not there. It holds no value.
type Reason string

const (
	ReasonNotShared Reason = "not_shared"
	ReasonLogin     Reason = "login"
	ReasonUnsafe    Reason = "unsafe"
	ReasonCut       Reason = "cut"
	ReasonNone      Reason = "none"
	// ReasonOtherPage: the recorded request is for another page.
	ReasonOtherPage Reason = "other_page"
	// ReasonNotChecked: the code could not be checked for leaked secrets.
	ReasonNotChecked Reason = "code_not_checked"
)

// LeftOut names a part, or a text of the evidence, that is not there or not whole.
type LeftOut struct {
	Part   string `json:"part"`
	Reason Reason `json:"reason"`
}

// Location is where the finding is.
type Location struct {
	Address string `json:"address,omitempty"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	// EndLine is there when it differs from Line.
	EndLine int `json:"end_line,omitempty"`
	// Repository is host/owner/name, a name and no address to open.
	Repository string `json:"repository,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Branch     string `json:"branch,omitempty"`
}

// Texts are the recorded texts.
type Texts struct {
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	Output   string `json:"output,omitempty"`
	Package  string `json:"package,omitempty"`
	Code     string `json:"code,omitempty"`
	// Around are the lines around Code.
	Around *Around `json:"around,omitempty"`
	// Flow is the way of the data, as the scanner followed it.
	Flow *DataFlow `json:"flow,omitempty"`
}

// Details is what may leave.
type Details struct {
	Description string `json:"description,omitempty"`
	Advice      string `json:"advice,omitempty"`
	// ClosingNote is what a person wrote when closing the finding.
	ClosingNote string    `json:"closing_note,omitempty"`
	Location    *Location `json:"location,omitempty"`
	Evidence    *Texts    `json:"evidence,omitempty"`
	// Secret takes the place of Evidence for a leaked secret.
	// The guard of every answer empties a field whose name ends in "secret".
	Secret *Secret `json:"leak,omitempty"`
	// Comments and History are the newest ones, oldest first. The totals are
	// there when there are more.
	Comments      []Comment `json:"comments,omitempty"`
	CommentsTotal int       `json:"comments_total,omitempty"`
	History       []Step    `json:"history,omitempty"`
	HistoryTotal  int       `json:"history_total,omitempty"`

	LeftOut []LeftOut `json:"-"`
	// Suspicious names the texts that give orders.
	Suspicious []string `json:"-"`

	code *codeFacts
}

// Sent names the texts that are there.
func (d Details) Sent() []string {
	var out []string
	add := func(name string, there bool) {
		if there {
			out = append(out, name)
		}
	}
	add("description", d.Description != "")
	add("advice", d.Advice != "")
	add("closing_note", d.ClosingNote != "")
	add("location", d.Location != nil)
	add("repository", d.Location != nil && d.Location.Repository != "")
	if e := d.Evidence; e != nil {
		add("request", e.Request != "")
		add("response", e.Response != "")
		add("output", e.Output != "")
		add("package", e.Package != "")
		add("code", e.Code != "")
		add("around", e.Around != nil)
		add("flow", e.Flow != nil)
	}
	if s := d.Secret; s != nil {
		add("leak", true)
		add(secretMatch, s.Match != "")
		add(secretLines, s.Lines != "")
	}
	add("comments", len(d.Comments) > 0)
	add("history", len(d.History) > 0)
	return out
}

// Service builds the details.
type Service struct {
	store    aievidence.Store
	comments Comments
	steps    Steps
	flows    Flows
	log      *logger.Logger
	// places says where the leaked secrets are. nil: no code goes.
	places codeview.Places
}

// SetSecretPlaces wires the look-up of where the leaked secrets are.
func (s *Service) SetSecretPlaces(p codeview.Places) { s.places = p }

// NewService builds the service.
func NewService(store aievidence.Store, comments Comments, steps Steps) *Service {
	return &Service{store: store, comments: comments, steps: steps}
}

// Read returns, by finding id, the parts that were asked for of findings of one
// organization. What is stored apart is read for all at once. connection is the
// one that asks: it reads back its own internal comments, nobody else's. The
// caller has checked that the person may read each finding and that its
// details may leave. sources are the assets of the findings that could be read.
func (s *Service) Read(ctx context.Context, findings []*vulnerability.Finding, parts []Part, connection shared.ID, sources Sources) (map[shared.ID]Details, error) {
	// The data flows are read first: their files are checked with the others.
	flows, flowsUnread := s.readFlows(ctx, findings, parts)
	recorded := map[shared.ID]aievidence.Evidence{}
	var leaks codeview.Hidden
	if slices.Contains(parts, PartEvidence) {
		// The code is checked against the leaked secrets of its files. When that
		// fails, no code goes out and left_out says so.
		places := s.places
		var err error
		if leaks, err = codeview.Load(ctx, places, withFlows(findings, flows)); err != nil {
			places = nil
		}
		var open []*vulnerability.Finding
		for _, f := range findings {
			if Shared(f) && !leakedSecret(f) {
				open = append(open, f)
			}
		}
		if recorded, err = aievidence.ForOutside(ctx, s.store, places, open); err != nil {
			return nil, fmt.Errorf("finding details: %w", err)
		}
	}
	said, err := s.readTalk(ctx, findings, connection, slices.Contains(parts, PartComments), slices.Contains(parts, PartHistory))
	if err != nil {
		return nil, err
	}
	out := make(map[shared.ID]Details, len(findings))
	for _, f := range findings {
		out[f.ID()] = build(f, parts, recorded[f.ID()], flows[f.ID()], flowsUnread, said, sources, leaks)
	}
	return out, nil
}

func build(f *vulnerability.Finding, parts []Part, recorded aievidence.Evidence, flows []vulnerability.DataFlow, flowsUnread bool, said talk, sources Sources, leaks codeview.Hidden) Details {
	b := newBuilder(f)
	b.read, b.leaks = codeview.For(f, leaks), leaks
	for _, p := range parts {
		switch {
		case !Shared(f):
			b.leave(string(p), ReasonNotShared)
		case p == PartLocation:
			b.d.Location = b.location(f)
			if l := b.d.Location; l != nil && l.File != "" {
				b.place(l, f, sources)
			}
		case p == PartHistory:
			b.history(said.steps[f.ID()])
		case p == PartEvidence && b.about != nil:
			b.secret(f)
		case b.about != nil && !recognizable(f):
			b.leave(string(p), ReasonNotLocated)
		case p == PartDescription:
			b.d.Description = b.prose("description", f.Description())
			b.d.Advice = b.prose("advice", f.Recommendation())
			b.d.ClosingNote = b.prose("closing_note", f.Resolution())
			if b.d.Description == "" && b.d.Advice == "" && b.d.ClosingNote == "" {
				b.leave(string(p), ReasonNone)
			}
		case p == PartEvidence:
			whole := b.evidence(f, recorded, flows, flowsUnread && hasFlow(f))
			if b.d.code = factsOf(f, sources); b.d.code != nil {
				b.d.code.wholeFlow = whole
			}
		case p == PartComments:
			b.comments(said.comments[f.ID()])
		}
	}
	return b.d
}

// kind says what the findings of a source give. The zero value gives nothing.
type kind struct {
	shared bool
	// The recorded texts.
	exchange, output, pack, code bool
}

// everything is for the kinds that may carry any text.
var everything = kind{shared: true, exchange: true, output: true, pack: true, code: true}

// kinds has a line for every source. One that is not here gives nothing: what
// a new source may send is decided, not inherited.
var kinds = map[vulnerability.FindingSource]kind{
	vulnerability.FindingSourceDAST:      {shared: true, exchange: true, output: true},
	vulnerability.FindingSourceEASM:      {shared: true, exchange: true, output: true},
	vulnerability.FindingSourceVA:        {shared: true, exchange: true, output: true, pack: true},
	vulnerability.FindingSourceSAST:      {shared: true, output: true, code: true},
	vulnerability.FindingSourceIaC:       {shared: true, output: true, code: true},
	vulnerability.FindingSourceSARIF:     {shared: true, output: true, code: true},
	vulnerability.FindingSourceSCA:       {shared: true, pack: true},
	vulnerability.FindingSourceSCATool:   {shared: true, pack: true},
	vulnerability.FindingSourceContainer: {shared: true, pack: true},
	// Not the recorded texts, see builder.secret.
	vulnerability.FindingSourceSecret: {shared: true},

	vulnerability.FindingSourceCSPM:     everything,
	vulnerability.FindingSourceRASP:     everything,
	vulnerability.FindingSourceWAF:      everything,
	vulnerability.FindingSourceSIEM:     everything,
	vulnerability.FindingSourceManual:   everything,
	vulnerability.FindingSourceAudit:    everything,
	vulnerability.FindingSourceExternal: everything,
	vulnerability.FindingSourceVendor:   everything,

	// Rules of their own (get_pentest_finding), or a closed circle.
	vulnerability.FindingSourcePentest:   {},
	vulnerability.FindingSourceRedTeam:   {},
	vulnerability.FindingSourceBugBounty: {},
	// May hold names, accounts and sources that no rule recognizes.
	vulnerability.FindingSourceIncident:    {},
	vulnerability.FindingSourceThreatIntel: {},
}

// Shared says whether the details of f may leave at all. A finding of a
// campaign has source pentest; should another one ever carry a campaign, it is
// not shared either.
func Shared(f *vulnerability.Finding) bool {
	return f.PentestCampaignID() == nil && kinds[f.Source()].shared
}

// leakedSecret: its lines and the texts about it can hold the secret; secret.go
// decides what of them leaves.
func leakedSecret(f *vulnerability.Finding) bool {
	return f.Source() == vulnerability.FindingSourceSecret || f.FindingType() == vulnerability.FindingTypeSecret || f.SecretType() != ""
}

// ProseLeaves says why a text written about f, as by the platform's own AI,
// may not leave; "" when it may, after CleanProse.
func ProseLeaves(f *vulnerability.Finding) Reason {
	switch {
	case !Shared(f):
		return ReasonNotShared
	case leakedSecret(f) && !recognizable(f):
		return ReasonNotLocated
	}
	return ""
}

// CleanProse cleans such a text about f as Read cleans the description, and
// reports whether it looks like orders to an AI.
func CleanProse(f *vulnerability.Finding, s string) (text string, suspicious bool) {
	b := newBuilder(f)
	text = b.prose("text", s)
	return text, len(b.d.Suspicious) > 0
}

type builder struct {
	d Details
	// about is the finding when it is a leaked secret: words that could be its
	// value go from every text (secretWords).
	about *vulnerability.Finding
	// read is the code of the finding as a reader may see it.
	read  codeview.Reader
	leaks codeview.Hidden
}

func newBuilder(f *vulnerability.Finding) *builder {
	b := &builder{}
	if leakedSecret(f) {
		b.about = f
	}
	return b
}

func (b *builder) leave(part string, r Reason) {
	b.d.LeftOut = append(b.d.LeftOut, LeftOut{Part: part, Reason: r})
}

func (b *builder) leaveOnce(part string, r Reason) {
	if !slices.Contains(b.d.LeftOut, LeftOut{Part: part, Reason: r}) {
		b.leave(part, r)
	}
}

func (b *builder) suspect(name string, yes bool) {
	if yes && !slices.Contains(b.d.Suspicious, name) {
		b.d.Suspicious = append(b.d.Suspicious, name)
	}
}

// prose cleans a text a person or a scanner wrote and cuts it.
func (b *builder) prose(name, s string) string {
	return b.short(name, b.cleaned(name, s), MaxDescription)
}

func (b *builder) cleaned(name, s string) string {
	b.suspect(name, aiprompt.Clean(s).Suspicious)
	if b.about != nil {
		words, hid, ok := secretWords(b.about, s)
		if !ok {
			b.leaveOnce(name, ReasonNotLocated)
		} else if hid {
			b.leaveOnce(name, ReasonWordsHidden)
		}
		s = words
	}
	seen, _ := safetext.CleanForModel(s)
	return strings.TrimSpace(clean(InText(seen, false)))
}

// short cuts a text at limit characters and says so.
func (b *builder) short(name, s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	b.leaveOnce(name, ReasonCut)
	return safetext.Truncate(s, limit)
}

// clean removes secrets, passwords written in words and personal data, and the
// form of Markdown links: an application that draws one would call the server
// it names.
func clean(s string) string {
	s = aievidence.MaskSpoken(safetext.MaskPersonal(safetext.RedactSecrets(s)))
	return strings.ReplaceAll(s, "](", "] (")
}

var addressRE = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'` + "`" + `]+`)

// Address is an address as an application may see it: never with user and
// password, and without query values and fragment (the names of the query stay)
// unless whole. removed says that something is missing.
func Address(raw string, whole bool) (shown string, removed bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return safetext.RedactionPlaceholder, true
	}
	query, fragment := u.RawQuery, u.Fragment
	if !whole {
		names := []string{}
		for _, pair := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' }) {
			if name, _, hasValue := strings.Cut(pair, "="); hasValue {
				names = append(names, name+"=")
			}
		}
		query, fragment = strings.Join(names, "&"), ""
	}
	if u.User == nil && query == u.RawQuery && fragment == u.Fragment {
		return raw, false
	}
	u.User, u.RawQuery = nil, query
	if fragment == "" {
		u.Fragment, u.RawFragment = "", ""
	}
	return u.String(), true
}

// InText shows every address of a text as Address does.
func InText(s string, whole bool) string {
	return addressRE.ReplaceAllStringFunc(s, func(a string) string {
		// A bracket or a full stop after an address belongs to the sentence.
		end := strings.TrimRight(a, ".,;:!?)]}>'\"")
		shown, _ := Address(end, whole)
		return shown + a[len(end):]
	})
}

func (b *builder) location(f *vulnerability.Finding) *Location {
	path, _ := safetext.CleanForModel(f.FilePath())
	path = strings.TrimSpace(path)
	if b.about != nil {
		path = secretPath(f)
	}
	if path == "" {
		b.leave(string(PartLocation), ReasonNone)
		return nil
	}
	if addressRE.MatchString(path) {
		shown, _ := Address(path, false)
		return &Location{Address: b.short(string(PartLocation), clean(shown), maxPlace)}
	}
	return &Location{File: b.short(string(PartLocation), clean(path), maxPlace), Line: f.StartLine()}
}

// evidence reports wholeFlow: every step of every data flow of f goes out with
// its code.
func (b *builder) evidence(f *vulnerability.Finding, ev aievidence.Evidence, flows []vulnerability.DataFlow, flowUnread bool) (wholeFlow bool) {
	k := kinds[f.Source()]
	out := Texts{}
	for _, t := range []struct {
		name  string
		field aipolicy.Field
		on    bool
		to    *string
	}{
		{"request", aipolicy.FieldFindingRequest, k.exchange, &out.Request},
		{"response", aipolicy.FieldFindingResponse, k.exchange, &out.Response},
		{"output", aipolicy.FieldFindingOutput, k.output, &out.Output},
		{"package", aipolicy.FieldFindingPackage, k.pack, &out.Package},
	} {
		if !t.on {
			continue
		}
		for _, p := range ev.Parts {
			if p.Field == t.field {
				*t.to = clean(p.Text)
				b.suspect(t.name, aiprompt.CleanCode(p.Text).Suspicious || aiprompt.CleanCode(html.UnescapeString(p.Text)).Suspicious)
			}
		}
		for _, m := range ev.Missing {
			if m.Field == t.field && m.Reason != aievidence.ReasonNone {
				b.leave(t.name, reasonOf(m.Reason))
			}
		}
	}
	if k.code {
		out.Code = b.code(f)
		out.Around = b.around(f)
		switch {
		case flowUnread:
			b.leave("flow", ReasonUnavailable)
		case len(flows) > 0:
			out.Flow, wholeFlow = b.flow(f, flows)
		}
	}
	if out == (Texts{}) {
		b.leave(string(PartEvidence), ReasonNone)
		return false
	}
	b.d.Evidence = &out
	return wholeFlow
}

// reasonOf is the reason an application reads.
func reasonOf(r aievidence.Reason) Reason {
	switch r {
	case aievidence.ReasonLogin, aievidence.ReasonMatchRemoved:
		return ReasonLogin
	case aievidence.ReasonCut, aievidence.ReasonTooLong:
		return ReasonCut
	case aievidence.ReasonOtherPage:
		return ReasonOtherPage
	}
	return ReasonUnsafe
}

// cleanedCode takes code as codeview gave it, removes its hidden characters,
// masks again what they split and drops personal data. All of it before any
// cut: half a number is not recognized any more.
func cleanedCode(read, path string) (text string, hidden bool) {
	seen, hidden := safetext.CleanForModel(read)
	return clean(codesecret.Mask(seen, path)), hidden
}

func (b *builder) code(f *vulnerability.Finding) string {
	if f.Snippet() != "" && !b.read.Checked() {
		b.leave("code", ReasonNotChecked)
		return ""
	}
	masked := b.read.Snippet()
	if noLines(masked) {
		return ""
	}
	text, hidden := cleanedCode(masked, f.FilePath())
	if strings.TrimSpace(text) == "" {
		return ""
	}
	c := aiprompt.CleanStored(text, f.FilePath())
	b.suspect("code", c.Suspicious || hidden)
	lines := strings.Split(strings.TrimRight(c.Text, "\n"), "\n")
	cut := len(lines) > MaxCodeLines
	if cut {
		lines = lines[:MaxCodeLines]
	}
	if cut || c.Cut {
		b.leave("code", ReasonCut)
	}
	return clean(strings.Join(lines, "\n"))
}

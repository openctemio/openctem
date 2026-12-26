// Package findingdetails builds what a connected AI application outside the
// platform may read about one finding beyond its title and scores: the
// description, the place and the evidence, cleaned.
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
	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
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
var Parts = []Part{PartDescription, PartLocation, PartEvidence}

// Limits of the texts, in characters and lines.
const (
	MaxDescription = 4000
	MaxCodeLines   = 60
)

// Reason says why a part, or a text of it, is not there. It holds no value.
type Reason string

const (
	ReasonSecretFinding Reason = "secret_finding"
	ReasonNotShared     Reason = "not_shared"
	ReasonLogin         Reason = "login"
	ReasonUnsafe        Reason = "unsafe"
	ReasonCut           Reason = "cut"
	ReasonNone          Reason = "none"
	// ReasonOtherPage: the recorded request is for another page.
	ReasonOtherPage Reason = "other_page"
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
}

// Texts are the recorded texts.
type Texts struct {
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	Output   string `json:"output,omitempty"`
	Package  string `json:"package,omitempty"`
	Code     string `json:"code,omitempty"`
}

// Details is what may leave.
type Details struct {
	Description string `json:"description,omitempty"`
	Advice      string `json:"advice,omitempty"`
	// ClosingNote is what a person wrote when closing the finding.
	ClosingNote string    `json:"closing_note,omitempty"`
	Location    *Location `json:"location,omitempty"`
	Evidence    *Texts    `json:"evidence,omitempty"`

	LeftOut []LeftOut `json:"-"`
	// Suspicious names the texts that give orders.
	Suspicious []string `json:"-"`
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
	if e := d.Evidence; e != nil {
		add("request", e.Request != "")
		add("response", e.Response != "")
		add("output", e.Output != "")
		add("package", e.Package != "")
		add("code", e.Code != "")
	}
	return out
}

// Service builds the details.
type Service struct {
	store aievidence.Store
}

// NewService builds the service.
func NewService(store aievidence.Store) *Service { return &Service{store: store} }

// Read returns the parts of f that were asked for. The caller has checked that
// the person may read f and that its details may leave.
func (s *Service) Read(ctx context.Context, f *vulnerability.Finding, parts []Part) (Details, error) {
	b := &builder{}
	secret := f.Source() == vulnerability.FindingSourceSecret || f.FindingType() == vulnerability.FindingTypeSecret
	for _, p := range parts {
		switch {
		case notShared(f):
			b.leave(string(p), ReasonNotShared)
		case p == PartLocation:
			b.d.Location = b.location(f)
		case secret:
			b.leave(string(p), ReasonSecretFinding)
		case p == PartDescription:
			b.d.Description = b.prose("description", f.Description())
			b.d.Advice = b.prose("advice", f.Recommendation())
			b.d.ClosingNote = b.prose("closing_note", f.Resolution())
			if b.d.Description == "" && b.d.Advice == "" && b.d.ClosingNote == "" {
				b.leave(string(p), ReasonNone)
			}
		case p == PartEvidence:
			ev, err := aievidence.ForOutside(ctx, s.store, f)
			if err != nil {
				return Details{}, fmt.Errorf("finding details: %w", err)
			}
			b.evidence(f, ev)
		}
	}
	return b.d, nil
}

// notShared: findings whose details have rules of their own, or belong to a
// closed circle. A finding of a campaign has source pentest; should another
// one ever carry a campaign, it is not shared either.
func notShared(f *vulnerability.Finding) bool {
	if f.PentestCampaignID() != nil {
		return true
	}
	switch f.Source() {
	case vulnerability.FindingSourcePentest, vulnerability.FindingSourceRedTeam, vulnerability.FindingSourceBugBounty:
		return true
	}
	return false
}

// texts are the recorded texts a kind of finding answers.
func texts(source vulnerability.FindingSource) (exchange, output, pack, code bool) {
	switch source {
	case vulnerability.FindingSourceDAST, vulnerability.FindingSourceEASM:
		return true, true, false, false
	case vulnerability.FindingSourceVA:
		return true, true, true, false
	case vulnerability.FindingSourceSAST, vulnerability.FindingSourceIaC, vulnerability.FindingSourceSARIF:
		return false, true, false, true
	case vulnerability.FindingSourceSCA, vulnerability.FindingSourceSCATool, vulnerability.FindingSourceContainer:
		return false, false, true, false
	}
	return true, true, true, true
}

type builder struct{ d Details }

func (b *builder) leave(part string, r Reason) {
	b.d.LeftOut = append(b.d.LeftOut, LeftOut{Part: part, Reason: r})
}

func (b *builder) suspect(name string, yes bool) {
	if yes && !slices.Contains(b.d.Suspicious, name) {
		b.d.Suspicious = append(b.d.Suspicious, name)
	}
}

// prose cleans a text a person or a scanner wrote.
func (b *builder) prose(name, s string) string {
	b.suspect(name, aiprompt.Clean(s).Suspicious)
	seen, _ := safetext.CleanForModel(s)
	out := strings.TrimSpace(clean(addressRE.ReplaceAllStringFunc(seen, func(a string) string {
		// A bracket or a full stop after an address belongs to the sentence.
		end := strings.TrimRight(a, ".,;:!?)]}>'\"")
		return address(end) + a[len(end):]
	})))
	if utf8.RuneCountInString(out) > MaxDescription {
		b.leave(name, ReasonCut)
		out = safetext.Truncate(out, MaxDescription)
	}
	return out
}

// clean removes secrets and personal data, and the form of Markdown links: an
// application that draws one would call the server it names.
func clean(s string) string {
	return strings.ReplaceAll(safetext.MaskPersonal(safetext.RedactSecrets(s)), "](", "] (")
}

var addressRE = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'` + "`" + `]+`)

// address is an address without user, password, query values and fragment.
func address(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return safetext.RedactionPlaceholder
	}
	u.User, u.Fragment, u.RawFragment = nil, "", ""
	if u.RawQuery != "" {
		names := []string{}
		for _, pair := range strings.FieldsFunc(u.RawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
			if name, _, hasValue := strings.Cut(pair, "="); hasValue {
				names = append(names, name+"=")
			}
		}
		u.RawQuery = strings.Join(names, "&")
	}
	return u.String()
}

func (b *builder) location(f *vulnerability.Finding) *Location {
	path, _ := safetext.CleanForModel(f.FilePath())
	path = strings.TrimSpace(path)
	if path == "" {
		b.leave(string(PartLocation), ReasonNone)
		return nil
	}
	if addressRE.MatchString(path) {
		return &Location{Address: clean(address(path))}
	}
	return &Location{File: clean(path), Line: f.StartLine()}
}

func (b *builder) evidence(f *vulnerability.Finding, ev aievidence.Evidence) {
	exchange, output, pack, code := texts(f.Source())
	out := Texts{}
	for _, t := range []struct {
		name  string
		field aipolicy.Field
		on    bool
		to    *string
	}{
		{"request", aipolicy.FieldFindingRequest, exchange, &out.Request},
		{"response", aipolicy.FieldFindingResponse, exchange, &out.Response},
		{"output", aipolicy.FieldFindingOutput, output, &out.Output},
		{"package", aipolicy.FieldFindingPackage, pack, &out.Package},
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
	if code {
		out.Code = b.code(f)
	}
	if out == (Texts{}) {
		b.leave(string(PartEvidence), ReasonNone)
		return
	}
	b.d.Evidence = &out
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

func (b *builder) code(f *vulnerability.Finding) string {
	masked := codesecret.Mask(f.Snippet(), f.FilePath())
	if strings.TrimSpace(masked) == "" {
		return ""
	}
	c := aiprompt.CleanStored(masked, f.FilePath())
	b.suspect("code", c.Suspicious)
	lines := strings.Split(strings.TrimRight(c.Text, "\n"), "\n")
	if len(lines) > MaxCodeLines {
		lines = lines[:MaxCodeLines]
		b.leave("code", ReasonCut)
	}
	return clean(strings.Join(lines, "\n"))
}

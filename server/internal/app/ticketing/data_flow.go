package ticketing

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// Limits of the section. The whole section, its link included, stays within
// maxFlowRunes.
const (
	maxFlowSteps        = 8
	maxFlowRunes        = 3000
	maxFlowMessageRunes = 200
	maxFlowPathRunes    = 160
)

// DataFlowSection is the data flow of a code finding as a ticket shows it
// (docs/specs/ticket-data-flow.md). Lines hold scanner text: every renderer
// redacts and encodes them. Link is the platform's own link, set when Footer
// is.
type DataFlowSection struct {
	Heading string
	Lines   []string
	Footer  string
	Link    string
}

// Empty reports whether there is nothing to show.
func (s DataFlowSection) Empty() bool { return len(s.Lines) == 0 }

// Text is the section as plain lines, the link last.
func (s DataFlowSection) Text() string {
	if s.Empty() {
		return ""
	}
	out := s.Heading + ":\n" + strings.Join(s.Lines, "\n")
	if e := s.end(); e != "" {
		out += "\n" + e
	}
	return out
}

func (s DataFlowSection) end() string { return strings.TrimSpace(s.Footer + " " + s.Link) }

// flowWords are the section's own words in one language.
type flowWords struct {
	heading    string
	roles      map[string]string
	moreSteps  func(n int) string
	moreFlows  func(n int) string
	both       string // joins the two
	all        string // before the link; %s is the product name
	noLinkStop string
}

func plural(one, many string) func(int) string {
	return func(n int) string {
		if n == 1 {
			return fmt.Sprintf(one, n)
		}
		return fmt.Sprintf(many, n)
	}
}

var flowWordsBy = map[string]flowWords{ //nolint:gochecknoglobals // static table
	email.LocaleEN: {
		heading: "Data flow",
		roles: map[string]string{vulnerability.LocationTypeSource: "source", vulnerability.LocationTypeIntermediate: "passes through",
			vulnerability.LocationTypeSanitizer: "cleaned", vulnerability.LocationTypeSink: "sink"},
		moreSteps: plural("%d more step", "%d more steps"), moreFlows: plural("%d more data flow", "%d more data flows"),
		both: ", ", all: " All steps in %s:", noLinkStop: ".",
	},
	email.LocaleVI: {
		heading: "Luồng dữ liệu",
		roles: map[string]string{vulnerability.LocationTypeSource: "nguồn", vulnerability.LocationTypeIntermediate: "đi qua",
			vulnerability.LocationTypeSanitizer: "làm sạch", vulnerability.LocationTypeSink: "đích"},
		moreSteps: plural("Còn %d bước nữa", "Còn %d bước nữa"), moreFlows: plural("Còn %d luồng nữa", "Còn %d luồng nữa"),
		both: ". ", all: " Xem tất cả trong %s:", noLinkStop: ".",
	},
}

func flowWordsOf(language string) flowWords {
	return flowWordsBy[email.NormalizeLocale(language)]
}

// end is the last line: what was left out.
func (w flowWords) end(steps, flows int, link string) string {
	var parts []string
	if steps > 0 {
		parts = append(parts, w.moreSteps(steps))
	}
	if flows > 0 {
		parts = append(parts, w.moreFlows(flows))
	}
	if len(parts) == 0 {
		return ""
	}
	out := strings.Join(parts, w.both) + w.noLinkStop
	if link != "" {
		out += fmt.Sprintf(w.all, brand.Name())
	}
	return out
}

// shownFlow is the flow a ticket shows and how many others there are. ok is
// false when there is none, or when the finding's text may not leave: a step
// can quote a secret or the exposed data.
func shownFlow(f *vulnerability.Finding, flows []vulnerability.DataFlow) (steps []vulnerability.DataFlowStep, others int, ok bool) {
	if FindingContent(f) != ContentFull {
		return nil, 0, false
	}
	n := 0
	for _, fl := range flows {
		if len(fl.Steps) == 0 {
			continue
		}
		if n == 0 {
			steps = fl.Steps
		}
		n++
	}
	return steps, n - 1, n > 0
}

// stepOrder is the steps' indexes, the ones to keep first: the first, the
// last, those that clean the data, then by the scanner's importance, then
// the earliest.
func stepOrder(steps []vulnerability.DataFlowStep) []int {
	rank := func(i int) int {
		switch s := steps[i]; {
		case i == 0:
			return 0
		case i == len(steps)-1:
			return 1
		case s.LocationType == vulnerability.LocationTypeSanitizer:
			return 2
		case s.Importance == "essential":
			return 3
		case s.Importance == "important":
			return 4
		}
		return 5
	}
	order := make([]int, len(steps))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return rank(order[a]) < rank(order[b]) })
	return order
}

// stepPlace is where a step is: file and line, else its function.
func stepPlace(s vulnerability.DataFlowStep) string {
	if l := s.Location; l != nil {
		if p := safetext.SingleLine(vulnerability.DisplayPath(l.Path), vulnerability.MaxPathSize); p != "" {
			// The end of a path says more than its start.
			if r := []rune(p); len(r) > maxFlowPathRunes {
				p = "…" + string(r[len(r)-maxFlowPathRunes+1:])
			}
			if l.StartLine > 0 {
				return fmt.Sprintf("%s:%d", p, l.StartLine)
			}
			return p
		}
	}
	return safetext.SingleLine(s.FunctionName, maxFlowPathRunes)
}

func (w flowWords) line(i int, s vulnerability.DataFlowStep) string {
	role := w.roles[s.LocationType]
	if role == "" {
		role = w.roles[vulnerability.LocationTypeIntermediate]
	}
	out := fmt.Sprintf("%d. %s", i+1, role)
	if p := stepPlace(s); p != "" {
		out += ", " + p
	}
	// Redacted before it is cut: half a secret is not recognized as one.
	if m := safetext.SingleLine(safetext.RedactSecrets(s.Message), maxFlowMessageRunes); m != "" {
		out += ": " + m
	}
	return out
}

// NewDataFlowSection builds the section of a finding from its flows.
func NewDataFlowSection(f *vulnerability.Finding, flows []vulnerability.DataFlow, link, language string) DataFlowSection {
	steps, others, ok := shownFlow(f, flows)
	if !ok {
		return DataFlowSection{}
	}
	w := flowWordsOf(language)
	order := stepOrder(steps)
	build := func(keep int) DataFlowSection {
		kept := append([]int(nil), order[:keep]...)
		sort.Ints(kept)
		s := DataFlowSection{Heading: w.heading}
		for _, i := range kept {
			s.Lines = append(s.Lines, w.line(i, steps[i]))
		}
		if s.Footer = w.end(len(steps)-keep, others, link); s.Footer != "" {
			s.Link = link
		}
		return s
	}
	keep := min(len(steps), maxFlowSteps)
	s := build(keep)
	// The first and the last step fit whatever they say: both are bounded.
	for keep > 2 && utf8.RuneCountInString(s.Text()) > maxFlowRunes {
		keep--
		s = build(keep)
	}
	return s
}

// DataFlowCode is the code of the steps the section shows, for a mapping that
// asks for it.
func DataFlowCode(f *vulnerability.Finding, flows []vulnerability.DataFlow, leaks codeview.Hidden) string {
	steps, _, ok := shownFlow(f, flows)
	if !ok {
		return ""
	}
	kept := stepOrder(steps)[:min(len(steps), maxFlowSteps)]
	sort.Ints(kept)
	var parts []string
	left := maxFlowRunes
	read := codeview.For(f, leaks)
	for _, i := range kept {
		l := steps[i].Location
		if l == nil || strings.TrimSpace(read.Text(l.Path, l.StartLine, l.Snippet)) == "" {
			continue
		}
		part := fmt.Sprintf("%d. %s\n%s", i+1, stepPlace(steps[i]), strings.Trim(safetext.RedactSecrets(read.Text(l.Path, l.StartLine, l.Snippet)), "\r\n"))
		n := utf8.RuneCountInString(part) + 1
		if n > left {
			break
		}
		left -= n
		parts = append(parts, part)
	}
	return strings.Join(parts, "\n")
}

// readableWords is flows with the labels and messages of the steps read as code
// of their files: they can quote its lines. flows is not changed.
func readableWords(f *vulnerability.Finding, flows []vulnerability.DataFlow, leaks codeview.Hidden) []vulnerability.DataFlow {
	read := codeview.For(f, leaks)
	out := slices.Clone(flows)
	for i := range out {
		out[i].Steps = slices.Clone(out[i].Steps)
		for j := range out[i].Steps {
			st := &out[i].Steps[j]
			file := ""
			if st.Location != nil {
				file = st.Location.Path
			}
			st.Label, st.Message = read.Text(file, 0, st.Label), read.Text(file, 0, st.Message)
		}
	}
	return out
}

// DataFlowReader reads the stored flows of a tenant's finding.
type DataFlowReader interface {
	GetDataFlowsWithLocations(ctx context.Context, tenantID, findingID shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error)
}

// DataFlows gives the ticket writers the data flow of a finding. A nil
// *DataFlows has none.
type DataFlows struct {
	reader   DataFlowReader
	webBase  string
	language func(ctx context.Context, tenantID shared.ID) string
	logger   *logger.Logger
	// places says where the leaked secrets are. nil: no code goes.
	places codeview.Places
}

// SetSecretPlaces wires the look-up of where the leaked secrets are.
func (d *DataFlows) SetSecretPlaces(p codeview.Places) { d.places = p }

// NewDataFlows wires the reader. language names an organization's language
// (nil: English).
func NewDataFlows(reader DataFlowReader, webBase string, language func(ctx context.Context, tenantID shared.ID) string, log *logger.Logger) *DataFlows {
	return &DataFlows{reader: reader, webBase: strings.TrimRight(webBase, "/"), language: language, logger: log.With("component", "ticket-data-flow")}
}

// Section is the finding's section and the code of its steps, both empty when
// it has none, when it may not leave, or when it cannot be read: a ticket is
// never held back for it.
func (d *DataFlows) Section(ctx context.Context, f *vulnerability.Finding) (DataFlowSection, string) {
	if d == nil || d.reader == nil || FindingContent(f) != ContentFull {
		return DataFlowSection{}, ""
	}
	stored, steps, err := d.reader.GetDataFlowsWithLocations(ctx, f.TenantID(), f.ID())
	if err != nil {
		d.logger.Warn("the ticket goes without its data flow", "finding_id", f.ID().String(), "error", err)
		return DataFlowSection{}, ""
	}
	flows := vulnerability.AssembleDataFlows(stored, steps)
	if len(flows) == 0 {
		return DataFlowSection{}, ""
	}
	link, language := "", ""
	if d.webBase != "" {
		link = weblink.Console(d.webBase, "/findings/"+f.ID().String(), f.TenantID().String())
	}
	if d.language != nil {
		language = d.language(ctx, f.TenantID())
	}
	var files []codeview.File
	for _, flow := range flows {
		for _, step := range flow.Steps {
			if l := step.Location; l != nil {
				files = append(files, codeview.File{AssetID: f.AssetID(), Path: l.Path})
			}
		}
	}
	leaks, err := codeview.Load(ctx, d.places, []*vulnerability.Finding{f}, files...)
	if err != nil {
		d.logger.Warn("the ticket goes without code: not checked for leaked secrets", "finding_id", f.ID().String(), "error", err)
	}
	return NewDataFlowSection(f, readableWords(f, flows, leaks), link, language), DataFlowCode(f, flows, leaks)
}

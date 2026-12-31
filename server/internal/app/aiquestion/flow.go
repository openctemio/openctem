package aiquestion

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The data flow of a finding, as a question holds it
// (docs/specs/ai-triage-facts.md). The body of a function that is called beside
// the reported line stands only there.

const (
	// maxFlow is how much the steps and their code add to a question, in bytes, and
	// maxFlowSteps how much of it the list of the steps takes.
	maxFlow      = 4500
	maxFlowSteps = 1500
	// maxFlowMessage and maxFlowPath are in characters.
	maxFlowMessage = 200
	maxFlowPath    = 160
	// flowPieceCost is about what a piece of code takes beside its lines: its label
	// and the fence.
	flowPieceCost = 130
	// maxStepLines of a step are its own lines; the rest is what surrounds it.
	maxStepLines = 3
)

// The platform's own words about a data flow.
const (
	flowOlder   = "A data flow of another commit than the one the finding was last seen in is stored and not shown: its code may have changed. Do not conclude that there is none."
	flowUnknown = "It is not known whether the data flow is of the commit the finding was last seen in: its code may have changed."
)

var flowRoles = map[string]string{
	vulnerability.LocationTypeSource:       "source",
	vulnerability.LocationTypeIntermediate: "passes through",
	vulnerability.LocationTypeSanitizer:    "cleaned",
	vulnerability.LocationTypeSink:         "sink",
}

// FlowCode is a piece of one file that steps of a data flow go through, without
// known secrets.
type FlowCode struct {
	at   int
	File string
	// Label is in the platform's words: which steps, and which lines.
	Label string
	Text  string
}

// Flow is what a question can hold of a finding's data flows.
type Flow struct {
	// Steps is the list of the steps: scanner text.
	Steps string
	Code  []FlowCode
	// Notes are the platform's own words.
	Notes []string
	// WayLeftOut: there are several data flows and a step of them, or its code, is not
	// shown, also when the scanner gave none. The value may arrive uncleaned there, so
	// nothing can show that the finding is false.
	WayLeftOut bool
	// Cut: a part of what is stored is left out.
	Cut bool
	// Older: a data flow of another commit is stored and left out.
	Older bool
	// Uncoded: a step in the list has no code here.
	Uncoded bool
}

// FlowOf chooses from the data flows the finding carries, by a fixed rule: the same
// stored data gives the same text. The code of a leaked secret is in no question.
func FlowOf(f *vulnerability.Finding, h codeview.Hidden) Flow { return flowOf(f, h, false) }

// flowOf leaves out code that stands around the finding when beside says that the
// question holds those lines already.
func flowOf(f *vulnerability.Finding, h codeview.Hidden, beside bool) Flow {
	if f == nil || carriesSecret(f) {
		return Flow{}
	}
	var out Flow
	var flows [][]vulnerability.DataFlowStep
	unknown := false
	for _, d := range f.DataFlows() {
		if len(d.Steps) == 0 {
			continue
		}
		same, known := sameCommit(d.CommitSHA, f.LastSeenCommit())
		if known && !same {
			out.Notes, out.Older = []string{flowOlder}, true
			continue
		}
		unknown = unknown || !known
		flows = append(flows, d.Steps)
	}
	if len(flows) == 0 {
		return out
	}
	p := &flowPicker{read: codeview.For(f, h), files: map[string]*flowFile{}}
	if f.ContextFits() && f.ContextStartLine() > 0 {
		stored, around := f.ContextSnippet(), p.read.Context()
		p.ownFile, p.ownFrom, p.own = f.FilePath(), f.ContextStartLine(), codeLines(stored, around)
		p.beside = beside && len(around) <= maxContext // the question cuts the masked text
	}
	steps, missing := p.list(flows)
	out.Steps = steps
	p.pick(maxFlow - len(steps))
	out.Code = p.code()
	bare := len(flows) > 1 && slices.ContainsFunc(p.steps, p.withoutCode)
	out.WayLeftOut = bare || len(flows) > 1 && (missing > 0 || p.unseen)
	out.Cut = missing > 0 || p.cut
	out.Uncoded = slices.ContainsFunc(p.steps, p.withoutCode)
	if unknown {
		out.Notes = append(out.Notes, flowUnknown)
	}
	if len(flows) > 1 {
		out.Notes = append(out.Notes, fmt.Sprintf("The scanner found %d data flows. What is cleaned on one can arrive uncleaned on another.", len(flows)))
	}
	if p.cut {
		out.Notes = append(out.Notes, "The code of some steps of the data flow is not shown, or only a part of it.")
	}
	if bare {
		out.Notes = append(out.Notes, "The scanner reported some steps of the data flow without their code.")
	}
	if missing > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Steps of the data flow that are stored and not shown: %d.", missing))
	}
	return out
}

// sameCommit compares two commits, of which either can be shortened. known is false
// when one of them is not there.
func sameCommit(a, b string) (same, known bool) {
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false, false
	}
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a), true
}

// flowStep is a step that is in the list.
type flowStep struct {
	vulnerability.DataFlowStep
	name string
	// at orders the steps of all data flows.
	at int
	// lines are the stored lines, the first of them number from. own to ownEnd are
	// the step's own among them.
	lines       []flowLine
	from        int
	own, ownEnd int
}

type flowLine struct {
	text string
	// masked: a secret was taken out of it.
	masked bool
}

type flowFile struct {
	path  string
	lines map[int]flowLine
	steps []*flowStep
}

type flowPicker struct {
	// read is the code of the finding as a reader may see it.
	read  codeview.Reader
	steps []*flowStep
	files map[string]*flowFile
	paths []string
	left  int
	cut   bool
	// unseen: a step in the list has code, and its own lines did not fit.
	unseen bool
	// own are the lines around the finding. beside: they stand in the question already.
	ownFile string
	ownFrom int
	own     []flowLine
	beside  bool
}

// list writes the steps that fit: of every data flow first its end, its beginning
// and what cleans the value, then the rest from the end. missing counts the others.
func (p *flowPicker) list(flows [][]vulnerability.DataFlowStep) (text string, missing int) {
	orders := make([][]int, len(flows))
	most, total := 0, 0
	for i, steps := range flows {
		orders[i] = stepOrder(steps)
		most, total = max(most, len(steps)), total+len(steps)
	}
	type listed struct {
		flow, step int
		line       string
	}
	var chosen []listed
	size := 0
	for rank := range most {
		for i, order := range orders {
			if rank >= len(order) || size >= maxFlowSteps {
				continue
			}
			s := &flowStep{DataFlowStep: flows[i][order[rank]], name: strconv.Itoa(order[rank] + 1), at: i*vulnerability.MaxLocationsPerDataFlow + order[rank]}
			if len(flows) > 1 {
				s.name = fmt.Sprintf("%d.%d", i+1, order[rank]+1)
			}
			line := s.describe(p.read)
			if size+len(line)+1 > maxFlowSteps {
				continue
			}
			size += len(line) + 1
			chosen = append(chosen, listed{i, order[rank], line})
			p.steps = append(p.steps, s)
		}
	}
	slices.SortFunc(chosen, func(a, b listed) int { return cmp.Or(a.flow-b.flow, a.step-b.step) })
	lines := make([]string, len(chosen))
	for i, c := range chosen {
		lines[i] = c.line
	}
	return strings.Join(lines, "\n"), total - len(chosen)
}

// stepOrder are the indexes of the steps, the ones to keep first.
func stepOrder(steps []vulnerability.DataFlowStep) []int {
	last := len(steps) - 1
	rank := func(i int) int {
		switch {
		case i == last:
			return 0
		case i == 0:
			return 1
		case steps[i].LocationType == vulnerability.LocationTypeSanitizer:
			return 2
		}
		return 3
	}
	order := make([]int, len(steps))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return cmp.Or(rank(a)-rank(b), b-a) })
	return order
}

// describe is one line: number, role, place, and what the scanner says.
func (s *flowStep) describe(code codeview.Reader) string {
	role, ok := flowRoles[s.LocationType]
	if !ok {
		role = flowRoles[vulnerability.LocationTypeIntermediate]
	}
	out := s.name + ". " + role
	path := ""
	if l := s.Location; l != nil {
		path = l.Path
		if place := safetext.SingleLine(vulnerability.DisplayPath(path), vulnerability.MaxPathSize); place != "" {
			if r := []rune(place); len(r) > maxFlowPath { // its end says more
				place = "…" + string(r[len(r)-maxFlowPath+1:])
			}
			out += ", " + place
			if l.StartLine > 0 {
				out += ":" + strconv.Itoa(l.StartLine)
			}
		}
	}
	if fn := safetext.SingleLine(s.FunctionName, maxFlowPath); fn != "" {
		out += ", in " + fn
	}
	// SECURITY: secrets go before the cut: half of one is not recognized.
	seen, _ := safetext.CleanForModel(s.Message)
	if m := safetext.SingleLine(safetext.RedactSecrets(code.Text(path, 0, seen)), maxFlowMessage); m != "" {
		out += ": " + m
	}
	return out
}

// codeLines are the lines of masked, which is codeview's text of the whole stored text:
// a value over several lines is known before one is taken. SECURITY: text only tells
// which lines were masked and which numbers they have; without it a value that is
// known here is not hidden in another text that holds the line.
func codeLines(text, masked string) []flowLine {
	if NoCode(text) {
		return nil
	}
	raw := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
	seen := strings.Split(strings.TrimRight(masked, "\r\n"), "\n")
	out := make([]flowLine, len(raw))
	if len(raw) == len(seen) {
		for i, line := range seen {
			out[i] = flowLine{text: strings.TrimRight(line, "\r"), masked: raw[i] != line}
		}
		return out
	}
	// A value of several lines became fewer. The lines before and after it keep their
	// numbers; the ones between are all masked.
	before, after := 0, 0
	for before < min(len(raw), len(seen)) && raw[before] == seen[before] {
		before++
	}
	for after < min(len(raw), len(seen))-before && raw[len(raw)-1-after] == seen[len(seen)-1-after] {
		after++
	}
	for i := range out {
		if out[i].masked = i >= before && i < len(raw)-after; !out[i].masked {
			out[i].text = strings.TrimRight(raw[i], "\r")
		}
	}
	if at := before; at < len(raw)-after {
		out[at].text = strings.Join(seen[before:len(seen)-after], "\n")
	}
	return out
}

// read fills in the lines of a step.
func (s *flowStep) read(code codeview.Reader) {
	l := s.Location
	if l == nil {
		return
	}
	if s.lines = codeLines(l.ContextSnippet, code.Text(l.Path, l.ContextStartLine, l.ContextSnippet)); len(s.lines) > 0 && l.ContextStartLine > 0 && l.StartLine >= l.ContextStartLine && l.StartLine < l.ContextStartLine+len(s.lines) {
		s.from = l.ContextStartLine
		s.own = l.StartLine - s.from
		s.ownEnd = min(max(l.EndLine, l.StartLine)-s.from+1, s.own+maxStepLines, len(s.lines))
		return
	}
	s.lines, s.from = codeLines(l.Snippet, code.Text(l.Path, l.StartLine, l.Snippet)), l.StartLine
	s.own, s.ownEnd = 0, min(len(s.lines), maxStepLines)
}

// pick takes the own lines of the steps, then what surrounds them, first of the steps
// that clean the value: the body of a function that is called stands there. The own
// lines of many steps get half of the room, and what is left at the end.
func (p *flowPicker) pick(room int) {
	var steps []*flowStep
	for _, s := range p.steps {
		if s.read(p.read); len(s.lines) > 0 && !p.inQuestion(s) {
			steps = append(steps, s)
			file := p.file(s)
			file.steps = append(file.steps, s)
		}
	}
	p.left = room / 2
	for _, s := range steps {
		p.ownLines(s)
	}
	p.left += room - room/2
	widen := slices.Clone(steps)
	slices.SortStableFunc(widen, func(a, b *flowStep) int { return clean(b) - clean(a) })
	for _, s := range widen {
		file := p.file(s)
		if _, ok := file.lines[s.from+s.own]; !ok && !p.ownLines(s) {
			continue
		}
		up, down := true, true
		for i := 1; up || down; i++ {
			up = up && s.own-i >= 0 && p.take(file, s, s.own-i)
			down = down && s.ownEnd+i-1 < len(s.lines) && p.take(file, s, s.ownEnd+i-1)
		}
	}
	for _, s := range steps {
		for i := range s.lines {
			if _, ok := p.file(s).lines[s.from+i]; !ok {
				p.cut = true
				p.unseen = p.unseen || i >= s.own && i < s.ownEnd
			}
		}
	}
	// SECURITY: that a line holds a secret can be recognized in one of several texts
	// that hold it, also in one that was not taken.
	for _, s := range p.steps {
		if s.from > 0 && len(s.lines) > 0 {
			p.hide(s.Location.Path, s.from, s.lines)
		}
	}
	p.hide(p.ownFile, p.ownFrom, p.own)
}

// ownLines takes the lines the step itself is on.
func (p *flowPicker) ownLines(s *flowStep) bool {
	for i := s.own; i < s.ownEnd; i++ {
		if !p.take(p.file(s), s, i) {
			return false
		}
	}
	return true
}

func clean(s *flowStep) int {
	if s.LocationType == vulnerability.LocationTypeSanitizer {
		return 1
	}
	return 0
}

// inQuestion reports that the lines of a step are among those of the finding.
func (p *flowPicker) inQuestion(s *flowStep) bool {
	if !p.beside || s.Location.Path != p.ownFile || s.from < p.ownFrom || s.from+len(s.lines) > p.ownFrom+len(p.own) {
		return false
	}
	for i, line := range s.lines {
		if !strings.Contains(p.own[s.from-p.ownFrom+i].text, strings.TrimSpace(line.text)) {
			return false
		}
	}
	return true
}

// withoutCode reports that no line is stored for a step and that its line is not in
// the question by another way: around the finding, or at another step.
func (p *flowPicker) withoutCode(s *flowStep) bool {
	if len(s.lines) > 0 {
		return false
	}
	l := s.Location
	if l == nil || l.StartLine <= 0 {
		return true
	}
	if p.beside && l.Path == p.ownFile && l.StartLine >= p.ownFrom && l.StartLine < p.ownFrom+len(p.own) {
		return false
	}
	f := p.files[l.Path]
	if f == nil {
		return true
	}
	_, ok := f.lines[l.StartLine]
	return !ok
}

// file is where the lines of a step go. Lines without a number are by themselves.
func (p *flowPicker) file(s *flowStep) *flowFile {
	key := s.Location.Path
	if s.from <= 0 {
		key = "\x00" + s.name
	}
	f := p.files[key]
	if f == nil {
		f = &flowFile{path: s.Location.Path, lines: map[int]flowLine{}}
		p.files[key] = f
		p.paths = append(p.paths, key)
	}
	return f
}

// take adds line i of a step; false when there is no room.
func (p *flowPicker) take(f *flowFile, s *flowStep, i int) bool {
	line, at := s.lines[i], s.from+i
	if _, ok := f.lines[at]; ok {
		return true
	}
	cost := len(line.text) + 1
	_, above := f.lines[at-1]
	_, below := f.lines[at+1]
	if !above && !below {
		cost += flowPieceCost
	}
	if cost > p.left {
		return false
	}
	p.left -= cost
	f.lines[at] = line
	return true
}

// hide replaces lines that are taken by the masked form of them.
func (p *flowPicker) hide(path string, from int, lines []flowLine) {
	f := p.files[path]
	if f == nil {
		return
	}
	for i, line := range lines {
		if old, ok := f.lines[from+i]; ok && line.masked && !old.masked {
			f.lines[from+i] = line
		}
	}
}

// code joins the lines that follow each other.
func (p *flowPicker) code() []FlowCode {
	var out []FlowCode
	for _, key := range p.paths {
		f := p.files[key]
		numbers := make([]int, 0, len(f.lines))
		for n := range f.lines {
			numbers = append(numbers, n)
		}
		slices.Sort(numbers)
		for from := 0; from < len(numbers); {
			to := from + 1
			for to < len(numbers) && numbers[to] == numbers[to-1]+1 {
				to++
			}
			lines := make([]string, 0, to-from)
			for _, n := range numbers[from:to] {
				lines = append(lines, f.lines[n].text)
			}
			if text := strings.Join(lines, "\n"); strings.TrimSpace(text) != "" {
				at, label := f.label(numbers[from], numbers[to-1])
				out = append(out, FlowCode{at: at, File: f.path, Label: label, Text: text})
			}
			from = to
		}
	}
	slices.SortStableFunc(out, func(a, b FlowCode) int { return a.at - b.at })
	return out
}

// label names the steps whose own lines are in a piece; at is the first of them.
func (f *flowFile) label(from, to int) (at int, label string) {
	var in []*flowStep
	for _, s := range f.steps {
		if own := s.from + s.own; own >= from && own <= to {
			in = append(in, s)
		}
	}
	if len(in) == 0 { // a part of what surrounds a step
		return f.steps[0].at, fmt.Sprintf("Code near step %s, lines %d to %d", f.steps[0].name, from, to)
	}
	slices.SortFunc(in, func(a, b *flowStep) int { return a.at - b.at })
	names := make([]string, len(in))
	for i, s := range in {
		names[i] = s.name
	}
	label = "Code of step " + names[0]
	if len(names) > 1 {
		label = "Code of steps " + strings.Join(names, ", ")
	}
	switch {
	case in[0].from <= 0:
		return in[0].at, label
	case from == to:
		return in[0].at, fmt.Sprintf("%s, line %d", label, from)
	}
	return in[0].at, fmt.Sprintf("%s, lines %d to %d", label, from, to)
}

// FlowBlock is one text of a data flow as it goes into a prompt.
type FlowBlock struct {
	Label string
	// Shown is what a person sees, Masked what the model gets.
	Shown, Masked string
	Evidence      bool
	// Suspicious: it gives orders or hides characters.
	Suspicious bool
}

// Blocks masks the texts for one connection. The words of the scanner prove nothing.
func (f Flow) Blocks(m *aimask.Masker) []FlowBlock {
	if f.Steps == "" {
		return nil
	}
	steps := aiprompt.Clean(f.Steps)
	out := []FlowBlock{{Label: "Steps of the data flow, as the scanner followed it", Shown: steps.Text, Masked: m.MaskStrict(steps.Text), Suspicious: steps.Suspicious}}
	for _, c := range f.Code {
		code := aiprompt.CleanStored(c.Text, c.File)
		out = append(out, FlowBlock{Label: c.Label, Shown: code.Text, Masked: m.MaskCode(code.Text, c.File), Evidence: true, Suspicious: code.Suspicious})
	}
	return out
}

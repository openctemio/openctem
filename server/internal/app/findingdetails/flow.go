package findingdetails

// The way of the data through the code, as the scanner followed it
// (docs/specs/mcp-finding-details.md, "The data flow").

import (
	"context"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

const (
	// RecordedFlow is the value of CodeAccess.Recorded for code along a data flow.
	RecordedFlow = "flow"

	// ReasonOtherCommit: a data flow of another commit than the finding's.
	ReasonOtherCommit Reason = "other_commit"
	// ReasonUnavailable: it could not be read now.
	ReasonUnavailable Reason = "unavailable"
)

// Flows reads the stored data flows of many findings of one organization.
type Flows interface {
	GetDataFlowsForFindings(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error)
}

// FlowCode is a piece of one file that steps of a data flow go through.
type FlowCode struct {
	File string `json:"file"`
	// Label is in the platform's words: which steps, and which lines.
	Label string `json:"label"`
	Text  string `json:"text"`
}

// DataFlow is what an application gets of a finding's data flows.
type DataFlow struct {
	// Steps lists the steps: scanner text.
	Steps string     `json:"steps"`
	Code  []FlowCode `json:"code,omitempty"`
	// Notes are the platform's own words.
	Notes []string `json:"notes,omitempty"`
}

// SetFlows gives the service the stored data flows. Without it none are told.
func (s *Service) SetFlows(flows Flows, log *logger.Logger) {
	s.flows, s.log = flows, log
}

// hasFlow reports whether a data flow of f is stored and may be asked for.
func hasFlow(f *vulnerability.Finding) bool {
	return Shared(f) && !leakedSecret(f) && kinds[f.Source()].code && f.HasDataFlow()
}

// readFlows reads the data flows of all findings at once, by finding id. unread
// says that they could not be read; the rest of the answer does not wait for
// them.
func (s *Service) readFlows(ctx context.Context, findings []*vulnerability.Finding, parts []Part) (out map[shared.ID][]vulnerability.DataFlow, unread bool) {
	if s.flows == nil || !slices.Contains(parts, PartEvidence) {
		return nil, false
	}
	var tenantID shared.ID
	var ids []shared.ID
	for _, f := range findings {
		if hasFlow(f) {
			tenantID, ids = f.TenantID(), append(ids, f.ID())
		}
	}
	if len(ids) == 0 {
		return nil, false
	}
	flows, steps, err := s.flows.GetDataFlowsForFindings(ctx, tenantID, ids)
	if err != nil {
		if s.log != nil {
			s.log.Warn("finding details: data flows not read", "findings", len(ids), "error", logger.SanitizeError(err))
		}
		return nil, true
	}
	of := map[shared.ID][]*vulnerability.FindingDataFlow{}
	for _, f := range flows {
		of[f.FindingID()] = append(of[f.FindingID()], f)
	}
	out = make(map[shared.ID][]vulnerability.DataFlow, len(of))
	for id, stored := range of {
		out[id] = vulnerability.AssembleDataFlows(stored, steps)
	}
	return out, false
}

// withFlows are the findings as they quote code: copies that hold their flows.
func withFlows(findings []*vulnerability.Finding, flows map[shared.ID][]vulnerability.DataFlow) []*vulnerability.Finding {
	out := slices.Clone(findings)
	for i, f := range out {
		if d := flows[f.ID()]; len(d) > 0 {
			with := *f
			with.SetDataFlows(d)
			out[i] = &with
		}
	}
	return out
}

// flow chooses what goes out of the data flows of f: the same choice and limits
// as a question to the platform's own AI (aiquestion.FlowOf), then the cleaning
// of every text that leaves. whole: every step of every flow is there with its
// code.
func (b *builder) flow(f *vulnerability.Finding, flows []vulnerability.DataFlow) (out *DataFlow, whole bool) {
	// The messages are cut inside FlowOf: what hides in them is looked for and
	// taken out before. The caller's finding stays as it is.
	for i := range flows {
		steps := slices.Clone(flows[i].Steps)
		for j := range steps {
			message, hidden := safetext.CleanForModel(steps[j].Message)
			b.suspect(RecordedFlow, hidden)
			steps[j].Message = clean(message)
		}
		flows[i].Steps = steps
	}
	with := *f
	with.SetDataFlows(flows)
	chosen := aiquestion.FlowOf(&with, b.leaks)
	if chosen.Older {
		b.leave(RecordedFlow, ReasonOtherCommit)
	}
	if chosen.Cut {
		b.leaveOnce(RecordedFlow, ReasonCut)
	}
	if chosen.Steps == "" {
		return nil, false
	}
	steps := clean(InText(chosen.Steps, false))
	b.suspect(RecordedFlow, aiprompt.Clean(steps).Suspicious)
	out = &DataFlow{Steps: steps, Notes: chosen.Notes}
	if !b.read.Checked() {
		b.leave(RecordedFlow, ReasonNotChecked)
		return out, false
	}
	for _, c := range chosen.Code {
		// FlowOf read the text through codeview.
		text, hidden := cleanedCode(c.Text, c.File)
		stored := aiprompt.CleanStored(text, c.File)
		if strings.Count(stored.Text, "\n") != strings.Count(c.Text, "\n") {
			// Lines went with what was hidden: the numbers would be wrong.
			b.leaveOnce(RecordedFlow, ReasonUnsafe)
			continue
		}
		b.suspect(RecordedFlow, stored.Suspicious || hidden)
		if stored.Cut {
			b.leaveOnce(RecordedFlow, ReasonCut)
		}
		path, _ := safetext.CleanForModel(c.File)
		out.Code = append(out.Code, FlowCode{File: clean(path), Label: c.Label, Text: clean(stored.Text)})
	}
	whole = !chosen.Older && !chosen.Cut && !chosen.Uncoded && len(out.Code) == len(chosen.Code)
	return out, whole
}

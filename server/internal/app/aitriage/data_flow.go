package aitriage

import (
	"context"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// DataFlowReader reads the stored data flows of the organization's finding.
type DataFlowReader interface {
	GetDataFlowsWithLocations(ctx context.Context, tenantID, findingID shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error)
}

// SetDataFlows wires the data flows of findings (docs/specs/ai-triage-facts.md).
func (s *AITriageService) SetDataFlows(r DataFlowReader) { s.dataFlows = r }

// readDataFlows puts the stored data flows on the finding. An error ends the
// question: "there is none" and "could not look" are not the same.
func (s *AITriageService) readDataFlows(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) error {
	if s.dataFlows == nil || !f.HasDataFlow() || carriesSecret(f) {
		return nil
	}
	flows, steps, err := s.dataFlows.GetDataFlowsWithLocations(ctx, tenantID, f.ID())
	if err != nil {
		return fmt.Errorf("data flow of the finding not read: %w", err)
	}
	f.SetDataFlows(vulnerability.AssembleDataFlows(flows, steps))
	return nil
}

// writeDataFlow writes the data flow, masked and fenced, and returns the platform's
// own notes on it, and whether a text gives orders.
func writeDataFlow(b *strings.Builder, fence aiprompt.Fence, f *vulnerability.Finding, leaks codeview.Hidden, m *aimask.Masker, allow func(aipolicy.Field) bool) (notes []string, orders bool) {
	flow := aiquestion.FlowOf(f, leaks)
	blocks := flow.Blocks(m)
	if len(blocks)+len(flow.Notes) == 0 || !allow(aipolicy.FieldFindingFlow) {
		return nil, false
	}
	for _, x := range blocks {
		text, hit := fence.Wrap("\n" + x.Masked + "\n")
		orders = orders || hit || x.Suspicious
		fmt.Fprintf(b, "- **%s**: %s\n", x.Label, text)
	}
	return flow.Notes, orders
}

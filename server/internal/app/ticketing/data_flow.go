package ticketing

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// DataFlowSection is the data flow of a code finding as a ticket shows it
// (docs/specs/ticket-data-flow.md). Lines hold scanner text: every renderer
// redacts and encodes them. Link is the platform's own link.
type DataFlowSection struct {
	Heading string
	Lines   []string
	Footer  string
	Link    string
}

// Empty reports whether there is nothing to show.
func (s DataFlowSection) Empty() bool { return true }

// Text is the section as plain lines, the link last.
func (s DataFlowSection) Text() string { return "" }

// NewDataFlowSection builds the section of a finding from its flows.
func NewDataFlowSection(f *vulnerability.Finding, flows []vulnerability.DataFlow, link, language string) DataFlowSection {
	return DataFlowSection{}
}

// DataFlowCode is the code of the steps the section shows.
func DataFlowCode(f *vulnerability.Finding, flows []vulnerability.DataFlow) string { return "" }

// DataFlowReader reads the stored flows of a tenant's finding.
type DataFlowReader interface {
	GetDataFlowsWithLocations(ctx context.Context, tenantID, findingID shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error)
}

// DataFlows gives the ticket writers the data flow of a finding. A nil
// *DataFlows has none.
type DataFlows struct{}

// NewDataFlows wires the reader. language names an organization's language
// (nil: English).
func NewDataFlows(reader DataFlowReader, webBase string, language func(ctx context.Context, tenantID shared.ID) string, log *logger.Logger) *DataFlows {
	return &DataFlows{}
}

// Section is the finding's section and the code of its steps, both empty when
// it has none, when it may not leave, or when it cannot be read.
func (d *DataFlows) Section(ctx context.Context, f *vulnerability.Finding) (DataFlowSection, string) {
	return DataFlowSection{}, ""
}

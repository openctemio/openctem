package handler

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// mcpDetailsReader builds the details of a finding the person may read.
type mcpDetailsReader interface {
	Read(ctx context.Context, f *vulnerability.Finding, parts []findingdetails.Part) (findingdetails.Details, error)
}

// Limits of findings read with details, when the settings name none.
const (
	defaultDetailsPerHour = 60
	defaultDetailsPerDay  = 300
)

// SetFindingDetails lets get_finding answer details. perHour counts for a
// connection, perDay for a person; 0 is the default. Without a reader no
// details are answered.
func (h *MCPHandler) SetFindingDetails(r mcpDetailsReader, perHour, perDay int) {
	h.details, h.detailsPerHour, h.detailsPerDay = r, perHour, perDay
}

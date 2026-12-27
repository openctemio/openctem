package tenant

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AIEvidenceGrant is the permission to send one connection what a scanner
// recorded about a finding. It counts for exactly this provider, address and
// model, or for the platform's model for exactly this mark (none included).
type AIEvidenceGrant struct {
	Provider  LLMProvider `json:"provider,omitempty"`
	BaseURL   string      `json:"base_url,omitempty"`
	Model     string      `json:"model,omitempty"`
	Mark      string      `json:"mark,omitempty"`
	UpdatedAt *time.Time  `json:"updated_at,omitempty"`
	UpdatedBy string      `json:"updated_by,omitempty"`
}

// MayHaveEvidence reports whether the connection can be given evidence: the
// organization's own provider or the platform's model. Which model an AI
// worker uses is not known.
func (c AIConnection) MayHaveEvidence() bool {
	return c.ID == AIConnectionPlatform || c.ID == AIConnectionOwn && c.Provider != ""
}

// SendsEvidence reports whether evidence goes to the connection.
func (p AIMaskingPolicy) SendsEvidence(c AIConnection) bool {
	g, ok := p.Evidence[c.ID]
	return ok && c.MayHaveEvidence() && g.Provider == c.Provider && g.BaseURL == c.BaseURL && g.Model == c.Model && g.Mark == c.Mark
}

// AIEvidenceRepository stores the permission (tenant_ai_settings.masking, key
// evidence).
type AIEvidenceRepository interface {
	// AllowEvidence writes the permission of the connection id, only while it
	// is in use with the provider, address and model g names, in the settings the
	// caller read (read is their UpdatedAt); otherwise ErrAIConnectionChanged.
	AllowEvidence(ctx context.Context, tenantID shared.ID, id AIConnectionID, g AIEvidenceGrant, read *time.Time) error
	// StopEvidence ends it, whatever the connection.
	// StopEvidence removes every permission and returns what it removed.
	StopEvidence(ctx context.Context, tenantID shared.ID) (map[AIConnectionID]AIEvidenceGrant, error)
}

package tenant

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AIConnectionID names where an organization's AI requests go. Masking is a
// setting of each connection (docs/specs/ai-masking-per-connection.md).
type AIConnectionID string

const (
	// AIConnectionPlatform is the model the platform operator provides.
	AIConnectionPlatform AIConnectionID = "platform"
	// AIConnectionOwn is the organization's own provider.
	AIConnectionOwn AIConnectionID = "own"
	// AIConnectionWorker is the organization's AI workers. The platform does
	// not know which model a worker uses.
	AIConnectionWorker AIConnectionID = "worker"
)

// AIConnection is the connection a caller is about to use. The zero value is
// an unknown connection: always masked.
type AIConnection struct {
	ID       AIConnectionID
	Provider LLMProvider
	BaseURL  string
	// Mark is the platform's mark of its model as internal
	// (AIInternalModel.Mark); only on the platform's connection.
	Mark string
}

// AIWorkerConnection is the connection of a run on an AI worker.
func AIWorkerConnection() AIConnection { return AIConnection{ID: AIConnectionWorker} }

// Connection is where these settings send AI requests; zero when AI is off.
func (s AISettings) Connection() AIConnection {
	switch s.EffectiveMode() {
	case AIModeBYOK:
		return AIConnection{ID: AIConnectionOwn, Provider: s.Provider, BaseURL: s.BaseURL}
	case AIModePlatform:
		return AIConnection{ID: AIConnectionPlatform, Mark: s.Internal.Mark}
	}
	return AIConnection{}
}

// MayHaveRealData reports whether the connection can be allowed to get real
// data: an address the organization entered itself, or the platform's model
// while the platform administrator's mark as internal is in force. The named
// hosted providers never can.
func (c AIConnection) MayHaveRealData() bool {
	switch c.ID {
	case AIConnectionOwn:
		return c.Provider == LLMProviderOpenAICompatible && c.BaseURL != ""
	case AIConnectionPlatform:
		return c.Mark != ""
	}
	return false
}

// AIRealDataGrant is the permission to send one connection real data. It
// counts for exactly this provider and address, or for the platform's model for
// exactly this mark; the organization never holds the platform's address.
type AIRealDataGrant struct {
	Provider LLMProvider `json:"provider,omitempty"`
	BaseURL  string      `json:"base_url,omitempty"`
	Mark     string      `json:"mark,omitempty"`
	// Secrets: secret values may be sent too.
	Secrets   bool       `json:"secrets,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
}

// AIRealData is what a connection may get beyond masked data.
type AIRealData struct {
	Allowed bool
	Secrets bool
}

// RealData is what the policy allows the connection. The permission counts
// only for the provider and address, or the mark, it was given for.
func (p AIMaskingPolicy) RealData(c AIConnection) AIRealData {
	g, ok := p.Connections[c.ID]
	if !ok || !c.MayHaveRealData() || g.Provider != c.Provider || g.BaseURL != c.BaseURL || g.Mark != c.Mark {
		return AIRealData{}
	}
	return AIRealData{Allowed: true, Secrets: g.Secrets}
}

// MaskerPolicyFor is the masker's policy for the connection: the
// organization's masked classes, unless it may have real data.
func (p AIMaskingPolicy) MaskerPolicyFor(c AIConnection) aimask.Policy {
	if r := p.RealData(c); r.Allowed {
		return aimask.RealPolicy(r.Secrets)
	}
	return p.MaskerPolicy()
}

// ErrAIConnectionChanged: the connection is not the one the person confirmed.
var ErrAIConnectionChanged = fmt.Errorf("%w: the AI connection changed; reload and confirm again", shared.ErrConflict)

// AIRealDataRepository stores the permission of the organization's own
// connection (tenant_ai_settings.masking, key connections).
type AIRealDataRepository interface {
	// AllowRealData writes the permission of the organization's own
	// connection, only while that connection is in use with the provider and
	// address g names; otherwise ErrAIConnectionChanged. It never changes the
	// choice about secret values: a permission already stored for the same
	// provider and address keeps its own, a new one starts without. g.Secrets
	// is not read.
	AllowRealData(ctx context.Context, tenantID shared.ID, g AIRealDataGrant) error
	// SetRealSecrets changes only whether secret values may be sent, in a
	// stored permission for exactly this provider and address. false: there is
	// none (ended in the meantime), and nothing was changed.
	SetRealSecrets(ctx context.Context, tenantID shared.ID, c AIConnection, on bool) (bool, error)
	// StopRealData ends the permission, whatever the connection.
	StopRealData(ctx context.Context, tenantID shared.ID) error
}

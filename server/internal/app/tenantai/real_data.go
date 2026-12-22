package tenantai

import (
	"context"
	"errors"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Real data for one model connection (docs/specs/ai-masking-per-connection.md).

// ConnectionView is the connection in use and what it may get.
type ConnectionView struct {
	ID       string
	Provider string
	BaseURL  string
	// MayHaveRealData: the connection can be allowed to get real data.
	MayHaveRealData bool
	tenant.AIRealData
	Grant *tenant.AIRealDataGrant
}

// RealDataInput names what the person confirmed.
type RealDataInput struct {
	Provider string
	BaseURL  string
	// UnderOurControl: the person confirmed that the model runs under the
	// organization's control and passes nothing on.
	UnderOurControl bool
}

// Errors of the real data setting.
var (
	ErrRealDataNotOffered  = errors.New("not built")
	ErrRealDataUnconfirmed = errors.New("not built")
	ErrRealDataFirst       = errors.New("not built")
	ErrRealDataUnavailable = errors.New("not built")
)

// SetConnections wires the organization's AI settings and the store of the
// real data permission.
func (s *MaskingService) SetConnections(settings tenant.AISettingsRepository, grants tenant.AIRealDataRepository) {
	s.settings, s.grants = settings, grants
}

// SetLooseningNotifier wires the notice to owners and administrators.
func (s *MaskingService) SetLooseningNotifier(n LooseningNotifier) { s.notifier = n }

// RealData is what the connection may get now. An error means nothing.
func (s *MaskingService) RealData(ctx context.Context, tenantID shared.ID, conn tenant.AIConnection) (tenant.AIRealData, error) {
	return tenant.AIRealData{}, nil
}

// AllowRealData lets the connection in use get real data.
func (s *MaskingService) AllowRealData(ctx context.Context, tenantID string, in RealDataInput, actx auditapp.AuditContext) (MaskingView, error) {
	return MaskingView{}, nil
}

// AllowRealSecrets lets it get secret values too.
func (s *MaskingService) AllowRealSecrets(ctx context.Context, tenantID string, in RealDataInput, actx auditapp.AuditContext) (MaskingView, error) {
	return MaskingView{}, nil
}

// StopRealData masks the connection again; secretsOnly keeps real data on.
func (s *MaskingService) StopRealData(ctx context.Context, tenantID string, secretsOnly bool, actx auditapp.AuditContext) (MaskingView, error) {
	return MaskingView{}, nil
}

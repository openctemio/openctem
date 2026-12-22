package tenantai

import (
	"context"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Real data for one model connection (docs/specs/ai-masking-per-connection.md).
//
// Security model:
//   - Everything is masked until an administrator allows real data for the
//     organization's own model, at one address. The route asks for step-up;
//     the choice is audited critical and announced to owners and
//     administrators.
//   - The permission is bound to provider and address: it is compared with the
//     connection the caller is about to use, and the store ends it when the
//     source, provider or address changes.
//   - Secret values are a second choice on top. What was sent is removed from
//     every answer (aimask.Unmasker).

// ConnectionView is the connection in use and what it may get.
type ConnectionView struct {
	ID       string
	Provider string
	BaseURL  string
	// MayHaveRealData: the connection can be allowed to get real data.
	MayHaveRealData bool
	tenant.AIRealData
	// Grant is the permission in force (nil: none).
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
	ErrRealDataNotOffered  = fmt.Errorf("%w: real data can only go to your own OpenAI-compatible model", shared.ErrValidation)
	ErrRealDataUnconfirmed = fmt.Errorf("%w: confirm that the model runs under your control and passes nothing on", shared.ErrValidation)
	ErrRealDataFirst       = fmt.Errorf("%w: turn on real data first", shared.ErrConflict)
	ErrRealDataUnavailable = fmt.Errorf("%w: real data setting not wired", shared.ErrInternal)
)

// SetConnections wires the organization's AI settings and the store of the
// real data permission. Without them every connection is masked.
func (s *MaskingService) SetConnections(settings tenant.AISettingsRepository, grants tenant.AIRealDataRepository) {
	s.settings, s.grants = settings, grants
}

// SetLooseningNotifier wires the notice to owners and administrators.
func (s *MaskingService) SetLooseningNotifier(n LooseningNotifier) { s.notifier = n }

// connection is where the organization's AI requests go now (zero: AI is off,
// or the settings are not wired).
func (s *MaskingService) connection(ctx context.Context, tenantID shared.ID) (tenant.AIConnection, error) {
	if s.settings == nil {
		return tenant.AIConnection{}, nil
	}
	set, err := s.settings.Get(ctx, tenantID, tenant.AISettings{})
	if err != nil {
		return tenant.AIConnection{}, err
	}
	return set.Connection(), nil
}

// view is the policy with the connection in use.
func (s *MaskingService) view(ctx context.Context, tenantID shared.ID, p tenant.AIMaskingPolicy) (MaskingView, error) {
	c, err := s.connection(ctx, tenantID)
	if err != nil {
		return MaskingView{}, err
	}
	v := maskingView(p)
	v.Connection = ConnectionView{ID: string(c.ID), Provider: string(c.Provider), BaseURL: c.BaseURL,
		MayHaveRealData: c.MayHaveRealData(), AIRealData: p.RealData(c)}
	if v.Connection.Allowed {
		g := p.Connections[c.ID]
		v.Connection.Grant = &g
	}
	return v, nil
}

// RealData is what the connection may get now. A caller that makes several
// model calls asks before each one. An error means nothing real may be sent.
func (s *MaskingService) RealData(ctx context.Context, tenantID shared.ID, conn tenant.AIConnection) (tenant.AIRealData, error) {
	if !conn.MayHaveRealData() {
		return tenant.AIRealData{}, nil
	}
	p, err := s.repo.GetMasking(ctx, tenantID)
	if err != nil {
		return tenant.AIRealData{}, err
	}
	return p.RealData(conn), nil
}

// AllowRealData lets the connection in use get real data, secrets excepted.
func (s *MaskingService) AllowRealData(ctx context.Context, tenantID string, in RealDataInput, actx auditapp.AuditContext) (MaskingView, error) {
	return s.allow(ctx, tenantID, in, false, actx)
}

// AllowRealSecrets lets a connection that gets real data get secret values too.
func (s *MaskingService) AllowRealSecrets(ctx context.Context, tenantID string, in RealDataInput, actx auditapp.AuditContext) (MaskingView, error) {
	return s.allow(ctx, tenantID, in, true, actx)
}

func (s *MaskingService) allow(ctx context.Context, tenantID string, in RealDataInput, secrets bool, actx auditapp.AuditContext) (MaskingView, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return MaskingView{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	if s.settings == nil || s.grants == nil {
		return MaskingView{}, ErrRealDataUnavailable
	}
	conn, err := s.connection(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	switch {
	case !conn.MayHaveRealData():
		return MaskingView{}, ErrRealDataNotOffered
	case string(conn.Provider) != in.Provider || conn.BaseURL != in.BaseURL:
		return MaskingView{}, tenant.ErrAIConnectionChanged
	case !in.UnderOurControl:
		return MaskingView{}, ErrRealDataUnconfirmed
	}
	cur, err := s.repo.GetMasking(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	had := cur.RealData(conn)
	if secrets && !had.Allowed {
		return MaskingView{}, ErrRealDataFirst
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	g := tenant.AIRealDataGrant{Provider: conn.Provider, BaseURL: conn.BaseURL, Secrets: secrets || had.Secrets, UpdatedAt: &now, UpdatedBy: actx.ActorID}
	if err := s.grants.SaveRealData(ctx, tid, &g); err != nil {
		return MaskingView{}, err
	}

	action, code := audit.ActionAIRealDataAllowed, "settings.ai_real_data_allowed"
	title, what := "Real data allowed for your AI model", "real host names, addresses, people and code from findings may be sent to "+conn.BaseURL
	if secrets {
		action, code = audit.ActionAIRealSecretsAllowed, "settings.ai_real_secrets_allowed"
		title, what = "Secret values allowed for your AI model", "passwords, keys and tokens found in findings may be sent to "+conn.BaseURL
	}
	actx.TenantID = tenantID
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(action, audit.ResourceTypeTenant, tenantID).
		WithMetadata("provider", string(conn.Provider)).WithMetadata("base_url", conn.BaseURL).
		WithMetadata("loosened", true).WithMessage(title+": "+what).WithSeverity(audit.SeverityCritical))
	if s.notifier != nil {
		s.notifier.NotifyPolicyLoosenedWith(ctx, tenantID, actx, code, title, what, "/settings/ai#ai-masking", "address", conn.BaseURL)
	}
	cur.Connections = map[tenant.AIConnectionID]tenant.AIRealDataGrant{conn.ID: g}
	return s.view(ctx, tid, cur)
}

// StopRealData masks the connection again; secretsOnly keeps real data on. It
// counts from the next model call on.
func (s *MaskingService) StopRealData(ctx context.Context, tenantID string, secretsOnly bool, actx auditapp.AuditContext) (MaskingView, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return MaskingView{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	if s.grants == nil {
		return MaskingView{}, ErrRealDataUnavailable
	}
	cur, err := s.repo.GetMasking(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	had, ok := cur.Connections[tenant.AIConnectionOwn]
	if !ok || secretsOnly && !had.Secrets {
		return s.view(ctx, tid, cur)
	}
	cur.Connections = nil
	var keep *tenant.AIRealDataGrant
	if secretsOnly {
		now := s.now().UTC().Truncate(time.Microsecond)
		had.Secrets, had.UpdatedAt, had.UpdatedBy = false, &now, actx.ActorID
		keep = &had
		cur.Connections = map[tenant.AIConnectionID]tenant.AIRealDataGrant{tenant.AIConnectionOwn: had}
	}
	if err := s.grants.SaveRealData(ctx, tid, keep); err != nil {
		return MaskingView{}, err
	}
	msg := "The organization's AI model gets masked data again"
	if secretsOnly {
		msg = "The organization's AI model gets no secret values any more"
	}
	actx.TenantID = tenantID
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionAIRealDataStopped, audit.ResourceTypeTenant, tenantID).
		WithMetadata("base_url", had.BaseURL).WithMetadata("secrets_only", secretsOnly).
		WithMessage(msg).WithSeverity(audit.SeverityMedium))
	return s.view(ctx, tid, cur)
}

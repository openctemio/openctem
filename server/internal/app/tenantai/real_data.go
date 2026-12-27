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
//     organization's own model, at one address, or for the platform's model
//     while it is marked as internal (docs/specs/ai-internal-platform-model.md),
//     for one mark. The route asks for step-up;
//     the choice is audited critical and announced to owners and
//     administrators.
//   - The permission is bound to provider, address and model, or to the mark: it is compared with the
//     connection the caller is about to use, and the store ends it when the
//     source, provider, address or model changes.
//   - Secret values are a second choice on top. What was sent is removed from
//     every answer (aimask.Unmasker).

// ConnectionView is the connection in use and what it may get.
type ConnectionView struct {
	ID       string
	Provider string
	BaseURL  string
	Model    string // at an own address
	// Version changes with every change of the organization's AI settings; who
	// allows real data sends the one that was shown.
	Version string
	// MayHaveRealData: the connection can be allowed to get real data.
	MayHaveRealData bool
	tenant.AIRealData
	// Grant is the permission in force (nil: none).
	Grant *tenant.AIRealDataGrant
	// Mark and RunBy: the platform's model is marked as internal, by whom it
	// is run. An organization never gets its address.
	Mark  string
	RunBy string
	// EndedAt: the organization had chosen real data for the platform's model,
	// and the mark ended then.
	EndedAt *time.Time
	// MayHaveEvidence and Evidence: what scanners recorded can be, and is,
	// sent to the connection (evidence.go).
	MayHaveEvidence bool
	Evidence        *tenant.AIEvidenceGrant
}

// RealDataInput names what the person confirmed.
type RealDataInput struct {
	Provider string
	BaseURL  string
	// Model is the model shown to the person. A client that does not send it
	// allows the one in use.
	Model string
	// Mark is the platform's mark shown to the person, for the platform's model.
	Mark string
	// Version is the ConnectionView.Version shown to the person. It covers what
	// the request does not name: the sign-in, extra headers and authority.
	Version string
	// UnderOurControl: the person confirmed that the model runs under the
	// organization's control and passes nothing on.
	UnderOurControl bool
}

// metaBaseURL is the audit detail that holds the address of an own model.
const metaBaseURL = "base_url"

// Errors of the real data setting.
var (
	ErrRealDataNotOffered  = fmt.Errorf("%w: real data can only go to a model at your own address or to a platform model marked as internal", shared.ErrValidation)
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

// current is the organization's AI settings now; their Connection is where its
// AI requests go (zero: AI is off, or the settings are not wired).
func (s *MaskingService) current(ctx context.Context, tenantID shared.ID) (tenant.AISettings, error) {
	if s.settings == nil {
		return tenant.AISettings{}, nil
	}
	return s.settings.Get(ctx, tenantID, tenant.AISettings{})
}

// connectionVersion names one state of the settings ("": never saved).
func connectionVersion(s tenant.AISettings) string {
	if s.UpdatedAt == nil {
		return ""
	}
	return s.UpdatedAt.UTC().Format(time.RFC3339Nano)
}

// view is the policy with the connection in use.
func (s *MaskingService) view(ctx context.Context, tenantID shared.ID, p tenant.AIMaskingPolicy) (MaskingView, error) {
	set, err := s.current(ctx, tenantID)
	if err != nil {
		return MaskingView{}, err
	}
	c, internal := set.Connection(), set.Internal
	v := maskingView(p)
	v.Connection = ConnectionView{ID: string(c.ID), Provider: string(c.Provider), BaseURL: c.BaseURL, Model: c.Model, Version: connectionVersion(set),
		MayHaveRealData: c.MayHaveRealData(), AIRealData: p.RealData(c), Mark: c.Mark}
	if c.Mark != "" {
		v.Connection.RunBy = internal.RunBy
	}
	v.Connection.MayHaveEvidence = s.evidenceStore != nil && c.MayHaveEvidence()
	if p.SendsEvidence(c) {
		eg := p.Evidence[c.ID]
		v.Connection.Evidence = &eg
	}
	g, chosen := p.Connections[c.ID]
	switch {
	case v.Connection.Allowed:
		v.Connection.Grant = &g
	case chosen && c.ID == tenant.AIConnectionPlatform && internal.EndedAt != nil && g.UpdatedAt != nil && !internal.EndedAt.Before(*g.UpdatedAt):
		v.Connection.EndedAt = internal.EndedAt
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
	set, err := s.current(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	conn, internal := set.Connection(), set.Internal
	switch {
	case in.Version == "" || in.Version != connectionVersion(set):
		return MaskingView{}, tenant.ErrAIConnectionChanged
	case !conn.MayHaveRealData():
		return MaskingView{}, ErrRealDataNotOffered
	case string(conn.Provider) != in.Provider || conn.BaseURL != in.BaseURL || conn.Mark != in.Mark || (in.Model != "" && conn.Model != in.Model):
		return MaskingView{}, tenant.ErrAIConnectionChanged
	case !in.UnderOurControl:
		return MaskingView{}, ErrRealDataUnconfirmed
	}
	cur, err := s.repo.GetMasking(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	if secrets {
		if !cur.RealData(conn).Allowed {
			return MaskingView{}, ErrRealDataFirst
		}
		// The store decides: real data may have been turned off since the read.
		changed, err := s.grants.SetRealSecrets(ctx, tid, conn, true, set.UpdatedAt)
		if err != nil {
			return MaskingView{}, err
		}
		if !changed {
			return MaskingView{}, tenant.ErrAIConnectionChanged
		}
	} else {
		now := s.now().UTC().Truncate(time.Microsecond)
		g := tenant.AIRealDataGrant{Provider: conn.Provider, BaseURL: conn.BaseURL, Model: conn.Model, Mark: conn.Mark, UpdatedAt: &now, UpdatedBy: actx.ActorID}
		if err := s.grants.AllowRealData(ctx, tid, g, set.UpdatedAt); err != nil {
			return MaskingView{}, err
		}
	}

	// Where it goes: the address, or who runs the platform's model.
	to, field := conn.BaseURL, metaBaseURL
	if conn.ID == tenant.AIConnectionPlatform {
		to, field = internal.RunBy, "run_by"
	}
	action, code := audit.ActionAIRealDataAllowed, "settings.ai_real_data_allowed"
	title, what := "The AI model gets real data", "real host names, addresses, people and code from findings may be sent to "+to
	if secrets {
		action, code = audit.ActionAIRealSecretsAllowed, "settings.ai_real_secrets_allowed"
		title, what = "The AI model gets secret values", "passwords, keys and tokens in the title or description of findings may be sent to "+to
	}
	actx.TenantID = tenantID
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(action, audit.ResourceTypeTenant, tenantID).
		WithMetadata("connection", string(conn.ID)).WithMetadata("provider", string(conn.Provider)).WithMetadata(field, to).WithMetadata("model", conn.Model).
		WithMetadata("loosened", true).WithMessage(title+": "+what).WithSeverity(audit.SeverityCritical))
	if s.notifier != nil {
		s.notifier.NotifyPolicyLoosenedWith(ctx, tenantID, actx, code, title, what, "/settings/ai#ai-masking", "address", to)
	}
	return s.storedView(ctx, tid)
}

// storedView is the policy as it is stored now, after a write that does not
// know the whole of it.
func (s *MaskingService) storedView(ctx context.Context, tenantID shared.ID) (MaskingView, error) {
	p, err := s.repo.GetMasking(ctx, tenantID)
	if err != nil {
		return MaskingView{}, err
	}
	return s.view(ctx, tenantID, p)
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
	id := tenant.AIConnectionOwn
	had, ok := cur.Connections[id]
	if !ok {
		id = tenant.AIConnectionPlatform
		had, ok = cur.Connections[id]
	}
	if !ok || secretsOnly && !had.Secrets {
		return s.view(ctx, tid, cur)
	}
	if secretsOnly {
		changed, err := s.grants.SetRealSecrets(ctx, tid, tenant.AIConnection{ID: id, Provider: had.Provider, BaseURL: had.BaseURL, Model: had.Model, Mark: had.Mark}, false, nil)
		if err != nil {
			return MaskingView{}, err
		}
		if !changed { // ended in the meantime: nothing left to turn off
			return s.storedView(ctx, tid)
		}
	} else if err := s.grants.StopRealData(ctx, tid); err != nil {
		return MaskingView{}, err
	}
	msg := "The organization's AI model gets masked data again"
	if secretsOnly {
		msg = "The organization's AI model gets no secret values any more"
	}
	actx.TenantID = tenantID
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionAIRealDataStopped, audit.ResourceTypeTenant, tenantID).
		WithMetadata("connection", string(id)).WithMetadata(metaBaseURL, had.BaseURL).WithMetadata("secrets_only", secretsOnly).
		WithMessage(msg).WithSeverity(audit.SeverityMedium))
	return s.storedView(ctx, tid)
}

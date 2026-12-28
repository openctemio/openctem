package cirun

// A trust configuration adds the repositories it trusts to the organization's
// scope (docs/rfcs/RFC-054-scope-model.md, "Repository entries and CI
// trusts"). The scope service owns the entries; this file tells it what each
// trust claims and which verified runs it saw. A scope failure never fails a
// trust change or a CI job: it is logged and audited, and the next change or
// run of the trust repairs it.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ScopeLinker keeps a trust's repository scope entries (*scope.Service).
type ScopeLinker interface {
	SyncCITrust(ctx context.Context, tenantID shared.ID, in scopeapp.CITrustScope) ([]scopedom.CITrustSyncOutcome, error)
	CITrustSeen(ctx context.Context, tenantID shared.ID, in scopeapp.CITrustScope, ev scopedom.CITrustEvidence) error
	CITrustLinks(ctx context.Context, tenantID, trustID shared.ID) ([]scopedom.CITrustLink, error)
	// CITrustRetireAccess refuses the caller when a trust that claims only
	// patterns would take an entry they may not change out of scope.
	CITrustRetireAccess(ctx context.Context, tenantID, trustID shared.ID, patterns []string) error
}

// SetScopeLinker wires the scope service. Without it trusts manage no scope.
func (s *Service) SetScopeLinker(l ScopeLinker) { s.scope = l }

// scopeReader is the read part of the scope service for the trust API.
type scopeReader interface {
	CITrustLinksVisible(ctx context.Context, tenantID shared.ID, trustID *shared.ID, scope *shared.DataScope) (map[string][]scopedom.CITrustLink, error)
}

// TrustScopes lists the repository scope links of one trust (trustID set)
// or of every trust of the tenant, in one read, by trust id. The evidence's
// repository, run and owner are left out where the reader's data scope does
// not reach that repository.
func (s *Service) TrustScopes(ctx context.Context, tenantID shared.ID, trustID *shared.ID, scope *shared.DataScope) (map[string][]scopedom.CITrustLink, error) {
	r, ok := s.scope.(scopeReader)
	if !ok {
		return map[string][]scopedom.CITrustLink{}, nil
	}
	return r.CITrustLinksVisible(ctx, tenantID, trustID, scope)
}

// TrustScope lists a trust's repository scope links (patterns, entries,
// evidence of a verified run), unfiltered: for the platform's own use.
func (s *Service) TrustScope(ctx context.Context, tenantID, id shared.ID) ([]scopedom.CITrustLink, error) {
	if s.scope == nil {
		return nil, nil
	}
	return s.scope.CITrustLinks(ctx, tenantID, id)
}

// syncScope brings the trust's scope entries in line with it (none for a
// deleted trust: c is the trust as it was, wantNone retires everything) and
// audits what changed.
func (s *Service) syncScope(ctx context.Context, tenantID shared.ID, c *cirun.TrustConfig, wantNone bool, a Actor) {
	if s.scope == nil || c == nil {
		return
	}
	// Entries are created as the caller, through the scope service's own
	// decision (step-up, the organization's approval rules), and only for a
	// caller who may change scope; anyone else can narrow, never widen.
	in := scopeapp.CITrustScope{TrustID: c.ID, TrustName: c.Name, By: a.UserID,
		Actor:     scopeapp.Actor{UserID: a.UserID, CanApprove: a.ScopeApprove},
		MayCreate: a.ScopeWrite && a.UserID != ""}
	if !wantNone {
		patterns, err := s.scopePatterns(ctx, tenantID, c)
		if err != nil {
			s.log.Warn("ci trust scope not synced", "trust_config_id", c.ID.String(), "error", logger.SanitizeError(err))
			return
		}
		in.Patterns = patterns
	}
	s.applyScope(ctx, tenantID, c, in, a)
}

// scopePatterns are the trust's scope patterns (cirun.ScopePatternsWith):
// with the projects an all-projects configuration accepted automatically,
// but for the blocked ones.
// An error leaves scope as it is (never a sync that would retire them).
func (s *Service) scopePatterns(ctx context.Context, tenantID shared.ID, c *cirun.TrustConfig, blocked ...cirun.NewRepositoryItem) ([]string, error) {
	if !c.Rules.AllRepositories || s.newRepos == nil || !c.Enabled || !c.ManageScope {
		return cirun.ScopePatterns(c), nil
	}
	accepted, err := s.newRepos.AcceptedRepositories(ctx, tenantID, c.ID)
	if err != nil {
		return nil, fmt.Errorf("list accepted repositories: %w", err)
	}
	accepted = slices.DeleteFunc(accepted, func(name string) bool {
		group, _, _ := strings.Cut(name, "/")
		return slices.ContainsFunc(blocked, func(it cirun.NewRepositoryItem) bool {
			if it.Kind == cirun.NewRepoGroup {
				return strings.EqualFold(it.Name, group)
			}
			return strings.EqualFold(it.Name, name)
		})
	})
	return cirun.ScopePatternsWith(c, accepted), nil
}

// mayRetireScope refuses the caller, before anything is written, when the
// trust changed to next, without the accepted projects these items block,
// would take an entry out of scope that they may not change.
func (s *Service) mayRetireScope(ctx context.Context, tenantID shared.ID, next *cirun.TrustConfig, blocked []cirun.NewRepositoryItem) error {
	if s.scope == nil {
		return nil
	}
	patterns, err := s.scopePatterns(ctx, tenantID, next, blocked...)
	if err != nil {
		return err
	}
	return s.scope.CITrustRetireAccess(ctx, tenantID, next.ID, patterns)
}

// syncScopeAutomatic adds a project accepted automatically to scope, when
// the configuration manages scope: no person is behind it, so the entry is
// created as the platform on the organization's behalf (scope Actor
// Automatic) under the organization's own scope approval rules (it waits
// for its approvers when the organization asks for approvals). Only the
// administrator who saved the configuration with "Trust and add to scope"
// (scope write) chose this.
func (s *Service) syncScopeAutomatic(ctx context.Context, tenantID shared.ID, c *cirun.TrustConfig) {
	if s.scope == nil || c == nil || !c.ManageScope || !c.Enabled {
		return
	}
	patterns, err := s.scopePatterns(ctx, tenantID, c)
	if err != nil {
		s.log.Warn("ci trust scope not synced", "trust_config_id", c.ID.String(), "error", logger.SanitizeError(err))
		return
	}
	s.applyScope(ctx, tenantID, c, scopeapp.CITrustScope{TrustID: c.ID, TrustName: c.Name, Patterns: patterns,
		Actor: scopeapp.Actor{Automatic: true}, MayCreate: true}, Actor{})
}

// applyScope runs one scope sync and audits what changed.
func (s *Service) applyScope(ctx context.Context, tenantID shared.ID, c *cirun.TrustConfig, in scopeapp.CITrustScope, a Actor) {
	out, err := s.scope.SyncCITrust(ctx, tenantID, in)
	if err != nil {
		s.log.Warn("ci trust scope not synced", "trust_config_id", c.ID.String(), "error", logger.SanitizeError(err))
		return
	}
	var changed, refused []string
	for _, o := range out {
		switch o.Action {
		case scopedom.CITrustCreated, scopedom.CITrustLinked, scopedom.CITrustRetired:
			changed = append(changed, o.Action+" "+o.Pattern)
		case scopedom.CITrustRefused:
			refused = append(refused, fmt.Sprintf("%s (%s)", o.Pattern, refusalText(o.Err)))
		}
	}
	if len(changed) == 0 && len(refused) == 0 {
		return
	}
	msg := fmt.Sprintf("CI trust configuration %q scope: %s", c.Name, strings.Join(changed, ", "))
	if len(refused) > 0 {
		msg += "; refused: " + strings.Join(refused, ", ")
	}
	s.logAudit(ctx, tenantID, a, auditapp.NewSuccessEvent(auditdom.ActionCITrustConfigUpdated, auditdom.ResourceTypeCITrustConfig, c.ID.String()).
		WithResourceName(c.Name).
		WithMessage(msg).
		WithMetadata("scope_changes", changed).
		WithMetadata("scope_refused", refused))
}

func refusalText(err error) string {
	if err == nil {
		return ""
	}
	return logger.SanitizeError(err)
}

// scopeSeen records a verified, tenant-bound run as evidence on the trust's
// scope entries (best effort).
func (s *Service) scopeSeen(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, c cirun.Claims, out *ExchangeOutput) {
	if s.scope == nil || cfg == nil || out == nil || out.Run == nil {
		return
	}
	patterns, err := s.scopePatterns(ctx, tenantID, cfg)
	if err != nil || len(patterns) == 0 {
		return
	}
	ev := scopedom.CITrustEvidence{RunID: out.Run.ID, Repository: c.CanonicalRepository(), OwnerID: c.OwnerID, At: s.now().UTC()}
	if err := s.scope.CITrustSeen(ctx, tenantID, scopeapp.CITrustScope{TrustID: cfg.ID, TrustName: cfg.Name, Patterns: patterns}, ev); err != nil {
		s.log.Warn("ci trust scope evidence not recorded", "trust_config_id", cfg.ID.String(), "error", logger.SanitizeError(err))
	}
}

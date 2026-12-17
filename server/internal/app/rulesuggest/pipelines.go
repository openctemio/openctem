package rulesuggest

// Suggestions for CI gate policies and ticket routing rules
// (server/docs/architecture/rule-suggestions.md).

import (
	"context"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Pipeline and ticketing rule kinds.
const (
	KindCIGate        Kind = "ci-gate"
	KindTicketRouting Kind = "ticket-routing"
)

// Asset attributes OpenFindingsByAsset groups by.
const (
	AttrScope       = "scope"
	AttrCriticality = "criticality"
)

// PipelineStore counts what CI gate and ticket routing suggestions read,
// within the caller's data scope.
type PipelineStore interface {
	// RepositoryOpenCounts returns the live repositories with open critical
	// or high findings, most first.
	RepositoryOpenCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]NamedCount, error)
	// OpenFindingsByAsset counts open findings per value of an asset
	// attribute ("scope" or "criticality"), most first.
	OpenFindingsByAsset(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, attribute string, limit int) ([]Count, error)
}

// GatePolicyReader reads the organization's CI gate policies and its
// built-in policy.
type GatePolicyReader interface {
	ListGatePolicies(ctx context.Context, tenantID shared.ID) ([]cirun.GatePolicy, error)
	BuiltinGatePolicy(ctx context.Context, tenantID shared.ID) cirun.GatePolicy
}

// IntegrationReader reads one of the organization's integrations.
type IntegrationReader interface {
	GetByTenantAndID(ctx context.Context, tenantID, id integration.ID) (*integration.Integration, error)
}

// SetPipelineKinds wires CI gate policies and ticket routing rules; a kind
// whose reader is nil answers with an error.
func (s *Service) SetPipelineKinds(store PipelineStore, gates GatePolicyReader, integrations IntegrationReader) {
	s.pipelines, s.gates, s.integrations = store, gates, integrations
}

// ---------------------------------------------------------------------------
// CI gate policies
// ---------------------------------------------------------------------------

// GatePolicyDraft is the add-gate-policy form: a repository policy that
// fails pipelines on high and above and on known exploited findings. ScopeID
// is empty in a template: the person picks the repository.
type GatePolicyDraft struct {
	ScopeType       string `json:"scope_type" enums:"repository"`
	ScopeID         string `json:"scope_id,omitempty"`
	Mode            string `json:"mode"`
	FailOnSeverity  string `json:"fail_on_severity"`
	FailOnKEV       bool   `json:"fail_on_kev"`
	NewFindingsOnly bool   `json:"new_findings_only"`
}

func strictGate(repoID string) GatePolicyDraft {
	return GatePolicyDraft{ScopeType: cirun.ScopeRepository, ScopeID: repoID, Mode: cirun.ModeEnforce,
		FailOnSeverity: sevHigh, FailOnKEV: true, NewFindingsOnly: true}
}

// asGatePolicy is the draft as the policy it would save, over base for the
// fields the form does not set.
func (d GatePolicyDraft) asGatePolicy(base cirun.GatePolicy) cirun.GatePolicy {
	p := base
	p.Enabled, p.Mode, p.FailOnSeverity, p.FailOnKEV, p.NewFindingsOnly = true, d.Mode, d.FailOnSeverity, d.FailOnKEV, d.NewFindingsOnly
	return p
}

func (s *Service) ciGate(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.gates == nil || s.pipelines == nil {
		return nil, errKindNotWired
	}
	policies, err := s.gates.ListGatePolicies(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	// The organization's policy: its saved one, else the built-in.
	org := s.gates.BuiltinGatePolicy(ctx, tenantID)
	repoPolicy := map[string]bool{}
	for _, p := range policies {
		switch {
		case p.ScopeType == cirun.ScopeTenant && p.Enabled:
			org = p
		case p.ScopeType == cirun.ScopeRepository && p.ScopeID != nil:
			repoPolicy[p.ScopeID.String()] = true
		}
	}
	// Already as strict: a repository policy would add nothing.
	if org.AtLeastAsStrictAs(strictGate("").asGatePolicy(org)) {
		return nil, nil
	}
	var out []Suggestion
	if req.WithData {
		repos, err := s.pipelines.RepositoryOpenCounts(ctx, tenantID, req.Scope, maxDataRows)
		if err != nil {
			return nil, err
		}
		for _, r := range repos {
			if len(out) == 5 {
				break
			}
			if repoPolicy[r.ID] {
				continue
			}
			out = append(out, Suggestion{ID: "data.repository." + r.ID, Source: SourceData, Tighten: true,
				Text: "ciGate.repository", Params: map[string]string{"repository": r.Name, paramCount: n(r.N)},
				Rule: strictGate(r.ID)})
		}
	}
	out = append(out, Suggestion{ID: "template.strictRepository", Source: SourceTemplate, Tighten: true,
		Text: "ciGate.strictRepository", Rule: strictGate("")})
	return out, nil
}

// ---------------------------------------------------------------------------
// Ticket routing rules
// ---------------------------------------------------------------------------

// RoutingDraft is one routing rule of a ticketing integration; the person
// picks the project.
type RoutingDraft struct {
	Severity    []string `json:"severity,omitempty"`
	Scope       []string `json:"scope,omitempty"`
	Criticality []string `json:"criticality,omitempty"`
}

// routableScopes are the asset scopes worth their own project.
var routableScopes = []string{"external", "cloud", "partner", "vendor", "shadow"}

// routingMatches reads config.ticketing.routing: each rule's match.
func routingMatches(cfg map[string]any) []RoutingDraft {
	ticketing, _ := cfg["ticketing"].(map[string]any)
	raw, _ := ticketing["routing"].([]any)
	out := make([]RoutingDraft, 0, len(raw))
	for _, item := range raw {
		obj, _ := item.(map[string]any)
		match, _ := obj["match"].(map[string]any)
		out = append(out, RoutingDraft{Severity: lowerList(match["severity"]), Scope: lowerList(match["scope"]),
			Criticality: lowerList(match["criticality"])})
	}
	return out
}

func lowerList(v any) []string {
	var out []string
	switch t := v.(type) {
	case string:
		if s := strings.ToLower(strings.TrimSpace(t)); s != "" {
			out = append(out, s)
		}
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.ToLower(strings.TrimSpace(s)))
			}
		}
	}
	return out
}

func (s *Service) ticketRouting(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.integrations == nil || s.pipelines == nil {
		return nil, errKindNotWired
	}
	if req.ObjectID.IsZero() {
		return nil, errObjectRequired
	}
	in, err := s.integrations.GetByTenantAndID(ctx, tenantID, req.ObjectID)
	if err != nil {
		return nil, err
	}
	if in.Category() != integration.CategoryTicketing {
		return nil, integration.ErrIntegrationNotFound
	}
	existing := routingMatches(in.Config())
	// Covered: a rule matching exactly the same values on that one condition.
	covered := func(d RoutingDraft) bool {
		return slices.ContainsFunc(existing, func(r RoutingDraft) bool {
			return sameSet(r.Severity, d.Severity) && sameSet(r.Scope, d.Scope) && sameSet(r.Criticality, d.Criticality)
		})
	}
	var out []Suggestion
	add := func(id string, src Source, text string, params map[string]string, d RoutingDraft) {
		if !covered(d) {
			out = append(out, Suggestion{ID: id, Source: src, Text: text, Params: params, Rule: d})
		}
	}
	urgent := []string{sevCritical, sevHigh}
	if req.WithData && s.findings != nil {
		nUrgent, err := s.findings.OpenFindingCount(ctx, tenantID, req.Scope, urgent, false)
		if err != nil {
			return nil, err
		}
		if nUrgent > 0 {
			add("data.urgent", SourceData, "ticketRouting.urgentData", map[string]string{paramCount: n(nUrgent)},
				RoutingDraft{Severity: urgent})
		}
		scopes, err := s.pipelines.OpenFindingsByAsset(ctx, tenantID, req.Scope, AttrScope, 10)
		if err != nil {
			return nil, err
		}
		for _, c := range scopes {
			if slices.Contains(routableScopes, c.Value) {
				add("data.scope."+c.Value, SourceData, "ticketRouting.scope."+c.Value, map[string]string{paramCount: n(c.N)},
					RoutingDraft{Scope: []string{c.Value}})
			}
		}
		crit, err := s.pipelines.OpenFindingsByAsset(ctx, tenantID, req.Scope, AttrCriticality, 10)
		if err != nil {
			return nil, err
		}
		for _, c := range crit {
			if c.Value == sevCritical {
				add("data.criticalAssets", SourceData, "ticketRouting.criticalAssetsData", map[string]string{paramCount: n(c.N)},
					RoutingDraft{Criticality: []string{sevCritical}})
			}
		}
	}
	add("template.urgent", SourceTemplate, "ticketRouting.urgent", nil, RoutingDraft{Severity: urgent})
	add("template.external", SourceTemplate, "ticketRouting.external", nil, RoutingDraft{Scope: []string{"external"}})
	return out, nil
}

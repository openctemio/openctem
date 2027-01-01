package scope

// The web scope of a job that already exists (docs/architecture/
// web-discovery.md): an exclusion added after the job was created applies to
// it too. A refresh only ever narrows: a rule removed since creation stays.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// RefreshWebScope returns cmd's payload narrowed by the exclusions in effect
// now, and whether it differs from cmd's. It applies the refusals of creation
// (GuardCreate) and takes nothing from the path discovery ledger.
func (g *WebJobGuard) RefreshWebScope(ctx context.Context, cmd *commanddom.Command) (json.RawMessage, bool, error) {
	if g == nil || g.scope == nil || cmd == nil {
		return nil, false, nil
	}
	job, ok := commanddom.WebJobOf(cmd)
	if !ok {
		return g.refreshSiteJob(ctx, cmd)
	}
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(cmd.Payload))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return nil, false, fmt.Errorf("%w: web job payload is not an object", shared.ErrValidation)
	}
	var stored struct {
		WebScope *WebScope `json:"web_scope"`
	}
	if err := json.Unmarshal(cmd.Payload, &stored); err != nil {
		return nil, false, fmt.Errorf("web scope: %w", err)
	}
	old := stored.WebScope
	var next *WebScope
	var err error
	if job.Discovery {
		requests := 0
		if old != nil {
			requests = old.MaxRequestsPerHost
		}
		next, err = g.scope.BuildDiscoveryWebScope(ctx, cmd.TenantID, job.Targets, discoveryLimit(requests))
		if err == nil && !stage.KeepsToSite(job.Tool) {
			_, err = g.scope.CheckSiteJob(ctx, cmd.TenantID, job.Tool, job.Targets)
		}
	} else {
		next, err = g.scope.BuildWebScope(ctx, cmd.TenantID, job.Targets)
	}
	if err != nil {
		return nil, false, fmt.Errorf("web scope: %w", err)
	}
	if next == nil {
		return nil, false, nil
	}
	merged, stricter := narrowerScope(old, next)
	if !stricter {
		return nil, false, nil
	}
	if !job.Bindable {
		return nil, false, shared.NewDomainError(scanrundom.FailureWebScopeUnsupported, fmt.Sprintf(
			"%s applies to the target of this %s job, and a %s job of %s cannot keep to a web scope; it is not dispatched",
			next.ruleText(), cmd.Type, cmd.Type, job.Tool), shared.ErrValidation)
	}
	fields[commanddom.PayloadKeyWebScope] = merged
	if webScopeNeedsConfinement[job.Tool] || job.Verify || job.Discovery {
		fields[commanddom.PayloadKeyRequiredFeatures] = withFeature(fields[commanddom.PayloadKeyRequiredFeatures], sensordom.CapabilityNetConfined)
		if err := g.requireConfinedSensor(ctx, cmd.TenantID, job.Tool, next); err != nil {
			return nil, false, err
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, false, fmt.Errorf("marshal web job payload: %w", err)
	}
	return raw, true, nil
}

// refreshSiteJob applies the site tool check of creation again.
func (g *WebJobGuard) refreshSiteJob(ctx context.Context, cmd *commanddom.Command) (json.RawMessage, bool, error) {
	cp := *cmd
	if err := g.guardSiteJob(ctx, &cp); err != nil {
		return nil, false, err
	}
	if bytes.Equal(cp.Payload, cmd.Payload) {
		return nil, false, nil
	}
	var before, after any
	if err := json.Unmarshal(cmd.Payload, &before); err != nil {
		return nil, false, fmt.Errorf("job payload: %w", err)
	}
	if err := json.Unmarshal(cp.Payload, &after); err != nil {
		return nil, false, fmt.Errorf("job payload: %w", err)
	}
	if reflect.DeepEqual(before, after) {
		return nil, false, nil
	}
	return cp.Payload, true, nil
}

// written are a scope's deny paths with "*" segments kept.
func (w *WebScope) written() []string {
	if w.DenyPathsWildcard != nil {
		return w.DenyPathsWildcard
	}
	return w.DenyPaths
}

// narrowerScope merges a job's scope with the one the exclusions in effect
// give now, and reports whether the merge is stricter than old.
func narrowerScope(old, next *WebScope) (*WebScope, bool) {
	if old == nil {
		return next, true
	}
	merged := *old
	stricter := false
	add := func(have, more []string) []string {
		out := slices.Clone(have)
		for _, p := range more {
			if !slices.Contains(out, p) {
				out = append(out, p)
				stricter = true
			}
		}
		return out
	}
	merged.DenyPaths = add(old.DenyPaths, next.DenyPaths)
	merged.DenyPathsWildcard = add(old.written(), next.written())
	if len(next.Methods) > 0 {
		methods := make([]string, 0, len(old.Methods))
		for _, m := range old.Methods {
			if slices.Contains(next.Methods, m) {
				methods = append(methods, m)
			}
		}
		if len(methods) < len(old.Methods) && len(methods) > 0 {
			merged.Methods, stricter = methods, true
		}
	}
	merged.finishDeny()
	return &merged, stricter
}

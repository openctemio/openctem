package refingerprintcmd

// -finding-endpoints records the endpoints the open findings of a tenant
// prove, for findings stored before ingest did it
// (docs/architecture/web-surface.md, "Endpoints a finding proves"). It runs
// the same domain rules as ingest (webendpoint.ObserveFinding): the source
// is dast, payload URLs, parameter findings, not-found answers and static
// files add nothing, the endpoint lands only on the finding's own http
// service asset at that asset's origin, path exclusions mark it out of scope
// (the exclusions must be readable, or the tenant is skipped), the
// per-origin caps hold, a listed endpoint is never changed, and no change
// event or alert is raised. A finding with a web location is then linked to
// the endpoint of its path. A dry run (the default) only reads.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/openctemio/ctis/v2/weburl"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/tools/toolaudit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/domain/webendpoint"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// FindingEndpointReport is what -finding-endpoints did (or would do) in one
// tenant.
type FindingEndpointReport struct {
	TenantID string `json:"tenant_id"`
	Applied  bool   `json:"applied"`
	// Scanned open findings at a URL of an http service with no endpoint link.
	Scanned int `json:"scanned"`
	// Refused, by reason: payload, not_proven, static, invalid, other_origin.
	Refused map[string]int `json:"refused,omitempty"`
	// Endpoints: distinct endpoints the findings prove. New: not listed yet
	// (a dry run's estimate; an applying run's count of rows created).
	Endpoints int `json:"endpoints"`
	New       int `json:"new"`
	// OverCap: new endpoints the per-origin cap kept out (applying run only).
	OverCap int `json:"over_cap"`
	// OutOfScope: new endpoints under a path exclusion (stored, marked).
	OutOfScope int `json:"out_of_scope"`
	// Linked: findings with a web location pointed at the endpoint of
	// their path (the link resolves when the endpoint is stored).
	Linked int `json:"linked"`
}

func (r *FindingEndpointReport) refuse(reason string) {
	if r.Refused == nil {
		r.Refused = map[string]int{}
	}
	r.Refused[reason]++
}

// webRuleLoader reads a tenant's path exclusions (*scope.Service).
type webRuleLoader interface {
	LoadWebRules(ctx context.Context, tenantID shared.ID) (*scopeapp.WebRules, error)
}

// webLocationStore links findings to endpoints (*postgres.FindingRepository).
type webLocationStore interface {
	StoreWebLocations(ctx context.Context, tenantID shared.ID, updates []vulnerability.WebLocationUpdate) error
}

// reasonInvalid: the URL does not parse, or the location key was bounded.
const reasonInvalid = "invalid"

// refusalReason names why a finding URL proves no endpoint.
func refusalReason(err error) string {
	switch {
	case errors.Is(err, webendpoint.ErrPayload):
		return "payload"
	case errors.Is(err, webendpoint.ErrNotProven):
		return "not_proven"
	case errors.Is(err, webendpoint.ErrStatic):
		return "static"
	}
	return reasonInvalid
}

// originGroup is the endpoints one origin asset's findings prove.
type originGroup struct {
	obs   []webendpoint.Observation
	seen  map[string]bool
	links []vulnerability.WebLocationUpdate
}

// FindingEndpointsTenant records (apply) or counts (dry run) the endpoints
// the tenant's open findings prove, in pages of batch findings.
func FindingEndpointsTenant(ctx context.Context, repo *postgres.WebEndpointRepository, rules webRuleLoader,
	links webLocationStore, tenantID shared.ID, apply bool, batch int,
) (*FindingEndpointReport, error) {
	rep := &FindingEndpointReport{TenantID: tenantID.String(), Applied: apply}
	// Fail closed: without the exclusions nothing says which endpoints must
	// never be targeted.
	wr, err := rules.LoadWebRules(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("read path exclusions: %w", err)
	}
	groups := map[shared.ID]*originGroup{}
	after := shared.ID{}
	for {
		page, err := repo.FindingEndpointCandidates(ctx, tenantID, after, batch)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			break
		}
		after, _ = shared.IDFromString(page[len(page)-1].FindingID)
		for _, c := range page {
			rep.Scanned++
			obs, reason := candidateObservation(c)
			if reason != "" {
				rep.refuse(reason)
				continue
			}
			g := groups[c.OriginAssetID]
			if g == nil {
				g = &originGroup{seen: map[string]bool{}}
				groups[c.OriginAssetID] = g
			}
			if !g.seen[obs.TemplateHash] {
				g.seen[obs.TemplateHash] = true
				if e := wr.Blocking(obs.Origin, obs.Method, obs.ExamplePath); e != nil {
					id := e.ID()
					obs.OutOfScope, obs.ExclusionID = true, &id
				}
				g.obs = append(g.obs, obs)
			}
			if c.HasWebLocation {
				g.links = append(g.links, vulnerability.WebLocationUpdate{Fingerprint: c.Fingerprint, Method: c.Method,
					OriginAssetID: c.OriginAssetID.String(), EndpointHash: obs.TemplateHash,
					AnyMethodHash: weburl.PathHash(weburl.MethodAny, obs.PathTemplate)}.Normalize())
			}
		}
	}
	for origin, g := range groups {
		rep.Endpoints += len(g.obs)
		if err := recordGroup(ctx, repo, links, tenantID, origin, g, apply, rep); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

// candidateObservation is the endpoint a candidate proves, or the reason it
// proves none.
func candidateObservation(c postgres.FindingEndpointCandidate) (webendpoint.Observation, string) {
	raw, ok := strings.CutPrefix(c.LocationKey, "url:")
	// A bounded key ends in "#<hash>": not the URL the finding was at.
	if !ok || strings.Contains(raw, "#") {
		return webendpoint.Observation{}, reasonInvalid
	}
	obs, err := webendpoint.ObserveFinding(webendpoint.FindingURL{URL: raw, Method: c.Method,
		StatusCode: c.StatusCode, Parameter: c.Parameter})
	if err != nil {
		return webendpoint.Observation{}, refusalReason(err)
	}
	// The endpoint lands where the finding is counted: on its own asset,
	// at that asset's origin.
	o, err := weburl.Parse(c.OriginName)
	if err != nil || o.Path != "/" || o.Origin() != obs.Origin {
		return webendpoint.Observation{}, "other_origin"
	}
	return obs, ""
}

func recordGroup(ctx context.Context, repo *postgres.WebEndpointRepository, links webLocationStore, tenantID,
	origin shared.ID, g *originGroup, apply bool, rep *FindingEndpointReport,
) error {
	if !apply {
		hashes := make([]string, len(g.obs))
		for i, o := range g.obs {
			hashes[i] = o.TemplateHash
		}
		listed, err := repo.ListedTemplates(ctx, tenantID, origin, hashes)
		if err != nil {
			return err
		}
		for _, o := range g.obs {
			if !listed[o.TemplateHash] {
				rep.New++
				if o.OutOfScope {
					rep.OutOfScope++
				}
			}
		}
		rep.Linked += len(g.links)
		return nil
	}
	res, err := repo.Record(ctx, tenantID, origin, g.obs, webendpoint.Provenance{Tool: auditActor})
	if err != nil {
		return fmt.Errorf("record endpoints: %w", err)
	}
	rep.New += res.Created
	rep.OverCap += res.OverCap
	for _, o := range g.obs {
		if o.OutOfScope {
			rep.OutOfScope++
		}
	}
	if len(g.links) > 0 {
		if err := links.StoreWebLocations(ctx, tenantID, g.links); err != nil {
			return fmt.Errorf("link findings: %w", err)
		}
		rep.Linked += len(g.links)
	}
	return nil
}

// runFindingEndpoints is -finding-endpoints: every tenant with a candidate
// (or -tenant), dry run unless -apply. An applying run writes one audit
// entry per tenant it changed.
func runFindingEndpoints(ctx context.Context, db *sql.DB, tenantFlag string, apply, asJSON bool, batch int) int {
	pdb := &postgres.DB{DB: db}
	repo := postgres.NewWebEndpointRepository(pdb)
	rules := scopeapp.NewService(nil, postgres.NewScopeExclusionRepository(pdb), nil, logger.NewNop())
	findings := postgres.NewFindingRepository(pdb)
	var ids []shared.ID
	if tenantFlag != "" {
		id, err := shared.IDFromString(tenantFlag)
		if err != nil {
			fail(2, "-tenant: not an id")
		}
		ids = []shared.ID{id}
	} else {
		var err error
		if ids, err = repo.FindingEndpointTenants(ctx); err != nil {
			fail(2, err.Error())
		}
	}
	code := 0
	runID := toolaudit.NewRunID()
	var w toolaudit.Writer = postgres.NewAuditRepository(pdb)
	reports := make([]*FindingEndpointReport, 0, len(ids))
	for _, t := range ids {
		rep, err := FindingEndpointsTenant(ctx, repo, rules, findings, t, apply, batch)
		if err != nil {
			fmt.Fprintf(os.Stderr, "finding-endpoints: tenant %s: %v\n", t, err)
			code = 1
			continue
		}
		reports = append(reports, rep)
		if apply && (rep.New > 0 || rep.Linked > 0) {
			if err := toolaudit.Record(ctx, w, toolaudit.Event{
				TenantID: t, Action: audit.ActionWebEndpointsBackfilled, ResourceType: audit.ResourceTypeAsset,
				Actor: auditActor, RunID: runID, Counts: map[string]int{countScanned: rep.Scanned, "endpoints": rep.Endpoints,
					"created": rep.New, "over_cap": rep.OverCap, "out_of_scope": rep.OutOfScope, "linked": rep.Linked},
			}); err != nil {
				fmt.Fprintf(os.Stderr, "finding-endpoints: tenant %s: %v\n", t, err)
				code = 1
			}
		}
		if !asJSON {
			mode := modeDryRun
			if rep.Applied {
				mode = modeApplied
			}
			fmt.Printf("tenant %s (%s): scanned %d, endpoints %d, new %d, over cap %d, out of scope %d, linked %d, refused %v\n",
				rep.TenantID, mode, rep.Scanned, rep.Endpoints, rep.New, rep.OverCap, rep.OutOfScope, rep.Linked, rep.Refused)
		}
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(reports)
	}
	return code
}

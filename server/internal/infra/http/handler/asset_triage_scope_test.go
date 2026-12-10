package handler

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/easm"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// scopeWorld is one tenant's inventory, attribution records, scope entries
// and exclusions, behind the interfaces the real active-scan gate and the
// real dispatch gate read. Another tenant sees nothing of it.
type scopeWorld struct {
	tenant   shared.ID
	assets   map[string]*asset.Asset // by id
	records  map[string]attribution.Record
	targets  []*scopedom.Target
	excluded map[string]bool // lower-case names an active exclusion matches
}

func newScopeWorld(t *testing.T, patterns ...string) *scopeWorld {
	t.Helper()
	w := &scopeWorld{tenant: shared.NewID(), assets: map[string]*asset.Asset{},
		records: map[string]attribution.Record{}, excluded: map[string]bool{}}
	for _, p := range patterns {
		st, err := scopedom.NewTarget(w.tenant, scopedom.TargetTypeDomain, p, "", "")
		if err != nil {
			t.Fatal(err)
		}
		w.targets = append(w.targets, st)
	}
	return w
}

func (w *scopeWorld) add(t *testing.T, name string, typ asset.AssetType, state attribution.State, human bool) *asset.Asset {
	t.Helper()
	a, err := asset.NewAssetWithTenant(w.tenant, name, typ, asset.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	w.assets[a.ID().String()] = a
	if state != "" {
		w.records[a.ID().String()] = attribution.Record{State: state, HumanDecided: human, Confidence: 90}
	}
	return a
}

func (w *scopeWorld) Records(_ context.Context, t shared.ID, ids []string) (map[string]attribution.Record, error) {
	out := map[string]attribution.Record{}
	if !t.Equals(w.tenant) {
		return out, nil
	}
	for _, id := range ids {
		if r, ok := w.records[id]; ok {
			out[id] = r
		}
	}
	return out, nil
}

func (w *scopeWorld) Tombstoned(context.Context, shared.ID, []string) (map[string][]attribution.Rule, error) {
	return map[string][]attribution.Rule{}, nil
}

func (w *scopeWorld) GetByIDs(_ context.Context, t shared.ID, ids []shared.ID) (map[string]*asset.Asset, error) {
	out := map[string]*asset.Asset{}
	if !t.Equals(w.tenant) {
		return out, nil
	}
	for _, id := range ids {
		if a, ok := w.assets[id.String()]; ok {
			out[id.String()] = a
		}
	}
	return out, nil
}

func (w *scopeWorld) GetByNames(_ context.Context, t shared.ID, names []string) (map[string]*asset.Asset, error) {
	out := map[string]*asset.Asset{}
	if !t.Equals(w.tenant) {
		return out, nil
	}
	for _, n := range names {
		for _, a := range w.assets {
			if strings.EqualFold(a.Name(), n) {
				out[n] = a
			}
		}
	}
	return out, nil
}

func (w *scopeWorld) ListActiveTargets(_ context.Context, t string) ([]*scopedom.Target, error) {
	if t != w.tenant.String() {
		return nil, nil
	}
	return w.targets, nil
}

func (w *scopeWorld) VerifiedDomainNames(context.Context, shared.ID) ([]string, error) {
	return nil, nil
}

func (w *scopeWorld) ExcludedTargets(_ context.Context, t string, cands []scopeapp.ExclusionCandidate) (map[shared.ID]bool, error) {
	out := map[shared.ID]bool{}
	if t != w.tenant.String() {
		return out, nil
	}
	for _, c := range cands {
		for _, v := range c.Values {
			if w.excluded[strings.ToLower(v)] {
				out[c.ID] = true
			}
		}
	}
	return out, nil
}

func (w *scopeWorld) gate(mode string) *easm.ActiveGate {
	g := easm.NewActiveGate(w, w, w, w)
	g.SetUnclassified(func(context.Context, shared.ID) (string, error) { return mode, nil }, nil)
	return g
}

func (w *scopeWorld) triage(t *testing.T, g *easm.ActiveGate, assets ...*asset.Asset) []*AssetResponse {
	t.Helper()
	h := &AssetHandler{logger: logger.NewNop()}
	h.SetTriage(g, w, w, g)
	rows := make([]*AssetResponse, 0, len(assets))
	for _, a := range assets {
		rows = append(rows, &AssetResponse{ID: a.ID().String()})
	}
	h.addTriage(httptest.NewRequestWithContext(context.Background(), "GET", "/api/v1/assets?with_triage=true", nil), w.tenant.String(), rows, assets)
	for i, r := range rows {
		if r.Triage == nil {
			t.Fatalf("%s: no triage", assets[i].Name())
		}
	}
	return rows
}

// dispatched answers whether an active scan run of the asset (as a scan
// group member) dispatches it, from the real dispatch gate.
func (w *scopeWorld) dispatched(t *testing.T, g *easm.ActiveGate, a *asset.Asset) bool {
	t.Helper()
	gate := scansvc.NewTargetGate(w, g, nil, nil, logger.NewNop())
	tier := scopedom.TierActive
	d, err := gate.ResolveDispatchTargets(context.Background(), scansvc.DispatchTargetsInput{
		TenantID:               w.tenant,
		Targets:                []string{a.Name()},
		Assets:                 map[string]scansvc.DispatchAsset{a.Name(): {IDs: []string{a.ID().String()}}},
		Tier:                   &tier,
		AllowNonNetworkTargets: true,
		SkipZoneRouting:        true,
		DryRun:                 true,
	})
	if err != nil {
		t.Fatalf("%s: dispatch gate: %v", a.Name(), err)
	}
	return len(d.Allowed) == 1
}

// A row says "in scope" only when a scope entry covers the asset; whether
// a scan may reach it is a separate answer that matches the dispatcher.
func TestAssetTriageScopeStatus(t *testing.T) {
	w := newScopeWorld(t, "*.scoped.com", "www.scoped.org")
	covered := w.add(t, "app.scoped.com", asset.AssetTypeSubdomain, attribution.StateConfirmed, true)
	uncovered := w.add(t, "owned.example.net", asset.AssetTypeDomain, attribution.StateConfirmed, true)
	// Under the organization's own domain, but no entry names it.
	sibling := w.add(t, "api.scoped.org", asset.AssetTypeSubdomain, attribution.StateConfirmed, true)
	excluded := w.add(t, "legacy.scoped.com", asset.AssetTypeSubdomain, attribution.StateConfirmed, true)
	internal := w.add(t, "db01.corp", asset.AssetTypeHost, "", false)
	w.excluded["legacy.scoped.com"] = true

	cases := []struct {
		mode       string
		a          *asset.Asset
		wantStatus string
		wantScan   bool
	}{
		{"off", covered, assetlist.ScopeStatusInScope, true},
		{"off", uncovered, assetlist.ScopeStatusNotCovered, false},
		{"off", excluded, assetlist.ScopeStatusExcluded, false},
		{"off", internal, assetlist.ScopeStatusInternal, true},
		// The organization lets scans reach unclassified assets: the scan
		// runs, and the row still says no scope entry covers it.
		{"off", sibling, assetlist.ScopeStatusNotCovered, false},
		{"low_impact", sibling, assetlist.ScopeStatusNotCovered, true},
		// A foreign domain stays held by the guardrail.
		{"low_impact", uncovered, assetlist.ScopeStatusNotCovered, false},
		{"low_impact", covered, assetlist.ScopeStatusInScope, true},
	}
	for _, c := range cases {
		g := w.gate(c.mode)
		tr := w.triage(t, g, c.a)[0].Triage
		if tr.ScopeStatus != c.wantStatus {
			t.Errorf("%s (%s): scope_status = %q, want %q", c.a.Name(), c.mode, tr.ScopeStatus, c.wantStatus)
		}
		if tr.ScanAllowed != c.wantScan {
			t.Errorf("%s (%s): scan_allowed = %v, want %v (%+v)", c.a.Name(), c.mode, tr.ScanAllowed, c.wantScan, tr)
		}
		if c.wantStatus == assetlist.ScopeStatusExcluded && tr.ScanRefusalCode != scopedom.RefusalExcluded {
			t.Errorf("%s: refusal code = %q, want excluded", c.a.Name(), tr.ScanRefusalCode)
		}
		if c.wantStatus == assetlist.ScopeStatusNotCovered && !c.wantScan && c.mode == "off" && tr.ScanRefusalCode != scopedom.RefusalNoEntry {
			t.Errorf("%s: refusal code = %q, want no_entry", c.a.Name(), tr.ScanRefusalCode)
		}
	}

	// Another tenant's entries never cover this tenant's asset, and this
	// tenant's never cover another's.
	other := newScopeWorld(t, "*.example.net")
	g := w.gate("off")
	if tr := w.triage(t, g, uncovered)[0].Triage; tr.ScopeStatus != assetlist.ScopeStatusNotCovered {
		t.Fatalf("another tenant's entry covers this tenant's asset: %+v", tr)
	}
	st, err := g.ScopeStatuses(context.Background(), other.tenant, []*asset.Asset{covered})
	if err != nil || st[covered.ID().String()] == easm.ScopeStatusInScope {
		t.Fatalf("this tenant's entry answered for another tenant: %v %v", st, err)
	}
}

// Contract: for the same asset and the same scope set, the row's
// scan_allowed is the dispatcher's decision, in every unclassified-scans
// mode, and "in scope" is never claimed for an asset no entry covers.
func TestAssetTriageAgreesWithDispatch(t *testing.T) {
	w := newScopeWorld(t, "*.scoped.com", "scoped.org", "www.scoped.net")
	assets := []*asset.Asset{
		w.add(t, "api.scoped.net", asset.AssetTypeSubdomain, attribution.StateConfirmed, true),
		w.add(t, "mail.scoped.net", asset.AssetTypeSubdomain, attribution.StateDiscovered, false),
		w.add(t, "app.scoped.com", asset.AssetTypeSubdomain, attribution.StateConfirmed, true),
		w.add(t, "www.scoped.org", asset.AssetTypeSubdomain, attribution.StateConfirmed, false),
		w.add(t, "scoped.org", asset.AssetTypeDomain, "", false),
		w.add(t, "owned.example.net", asset.AssetTypeDomain, attribution.StateConfirmed, true),
		w.add(t, "found.example.net", asset.AssetTypeDomain, attribution.StateDiscovered, false),
		w.add(t, "unrecorded.example.org", asset.AssetTypeDomain, "", false),
		w.add(t, "legacy.scoped.com", asset.AssetTypeSubdomain, attribution.StateConfirmed, true),
		w.add(t, "review.scoped.com", asset.AssetTypeSubdomain, attribution.StateNeedsReview, true),
		w.add(t, "gone.scoped.com", asset.AssetTypeSubdomain, attribution.StateRejected, true),
		w.add(t, "db01.corp", asset.AssetTypeHost, "", false),
	}
	w.excluded["legacy.scoped.com"] = true
	scannedUncovered := 0
	for _, mode := range []string{"off", "low_impact", "full"} {
		g := w.gate(mode)
		rows := w.triage(t, g, assets...)
		for i, a := range assets {
			tr := rows[i].Triage
			if tr.ScanAllowed && tr.ScopeStatus == assetlist.ScopeStatusNotCovered {
				scannedUncovered++
			}
			if want := w.dispatched(t, g, a); tr.ScanAllowed != want {
				t.Errorf("%s (%s): scan_allowed = %v, dispatch = %v", a.Name(), mode, tr.ScanAllowed, want)
			}
			status, _, err := g.ScopeOfAsset(context.Background(), w.tenant, a.ID().String())
			if err != nil {
				t.Fatal(err)
			}
			if tr.ScopeStatus == assetlist.ScopeStatusInScope && status != easm.ScopeStatusInScope {
				t.Errorf("%s (%s): row says in scope, the scope authority says %s", a.Name(), mode, status)
			}
			if tr.ScopeStatus != assetlist.ScopeStatusExcluded && tr.ScopeStatus != triageScopeStatus(status) {
				t.Errorf("%s (%s): scope_status = %q, single-asset answer %q", a.Name(), mode, tr.ScopeStatus, status)
			}
		}
	}
	// The case the row used to call "in scope": scans reach the asset and
	// no entry covers it. The fixture must keep producing it.
	if scannedUncovered == 0 {
		t.Fatal("no scannable asset without a covering entry: the fixture lost the case")
	}
}

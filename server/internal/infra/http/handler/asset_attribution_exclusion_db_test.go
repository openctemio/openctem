package handler

// GET /assets/{id}/attribution against real Postgres: an asset an active
// scope exclusion covers answers scope_status "excluded" and no active
// checks, with the match a scan applies (name, recorded address, address the
// name resolves to). An exclusion of another organization, an expired or
// unapproved one, or none leaves the answer as it was. Same contract as the
// asset list's triage and POST /scans/quick (ALL_TARGETS_EXCLUDED).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	_ "github.com/lib/pq"

	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// tenantAssets loads assets of one tenant straight from the repository (the
// data scope is the datascope package's own test).
type tenantAssets struct{ repo *postgres.AssetRepository }

func (g tenantAssets) GetAssetInCallerScope(ctx context.Context, tenantID, assetID string) (*assetdom.Asset, error) {
	t, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, err
	}
	a, err := shared.IDFromString(assetID)
	if err != nil {
		return nil, err
	}
	return g.repo.GetByID(ctx, t, a)
}

// coveredScope answers in_scope through an entry, as the scope entry that
// covers every asset of the test did before the exclusion existed.
type coveredScope struct{}

func (coveredScope) ScopeOfAsset(context.Context, shared.ID, string) (string, *scopeauth.Via, error) {
	return easmapp.ScopeStatusInScope, &scopeauth.Via{Kind: "scope_target", Pattern: "*.excl.example.com"}, nil
}

// openGate lets every asset through the ownership gate, as a confirmed asset
// inside an active scope entry is.
type openGate struct{}

func (openGate) ActiveCheckBlocked(context.Context, shared.ID, []string) (map[string]attribution.State, error) {
	return map[string]attribution.State{}, nil
}

type failingExclusions struct{}

func (failingExclusions) Excluded(context.Context, shared.ID, *assetdom.Asset) (bool, *scopedom.RuleRef, error) {
	return false, nil, errors.New("exclusions unavailable")
}

func TestAssetAttribution_ScopeExclusion_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed handler test")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer raw.Close()
	ctx := context.Background()
	if err := raw.PingContext(ctx); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}

	tenantA, tenantB := shared.NewID(), shared.NewID()
	for _, tn := range []shared.ID{tenantA, tenantB} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'aex', $2)`, tn.String(), "aex-"+tn.String())
	}
	t.Cleanup(func() {
		bg := context.Background()
		for _, tn := range []shared.ID{tenantA, tenantB} {
			_, _ = raw.ExecContext(bg, `DELETE FROM asset_relationships WHERE tenant_id = $1`, tn.String())
			_, _ = raw.ExecContext(bg, `DELETE FROM scope_exclusions WHERE tenant_id = $1`, tn.String())
			_, _ = raw.ExecContext(bg, `DELETE FROM assets WHERE tenant_id = $1`, tn.String())
			_, _ = raw.ExecContext(bg, `DELETE FROM tenants WHERE id = $1`, tn.String())
		}
	})
	seedAsset := func(tn shared.ID, name, typ, props string) string {
		t.Helper()
		id := shared.NewID().String()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality, properties)
			VALUES ($1, $2, $3, $4, 'public', 'high', $5::jsonb)`, id, tn.String(), name, typ, props)
		return id
	}
	seedExclusion := func(tn shared.ID, typ, pattern, status, approved, expires string) {
		t.Helper()
		approver := "'approver'"
		if approved == "NULL" {
			approver = "NULL"
		}
		exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, expires_at, created_by)
			VALUES ($1, $2, $3, 'aex', $4, `+approver+`, `+approved+`, `+expires+`, 'admin')`, tn.String(), typ, pattern, status)
	}

	byName := seedAsset(tenantA, "named.excl.example.com", "subdomain", `{}`)
	byProp := seedAsset(tenantA, "prop.excl.example.com", "subdomain", `{"ip_addresses":["198.51.100.20"]}`)
	byResolve := seedAsset(tenantA, "behind.excl.example.com", "subdomain", `{}`)
	resolved := seedAsset(tenantA, "198.51.100.30", "ip_address", `{}`)
	exec(`INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type) VALUES ($1, $2, $3, 'resolves_to')`,
		tenantA.String(), byResolve, resolved)
	other := seedAsset(tenantA, "other.excl.example.com", "subdomain", `{}`)
	foreignOnly := seedAsset(tenantA, "foreign.excl.example.com", "subdomain", `{}`)
	unapproved := seedAsset(tenantA, "pending.excl.example.com", "subdomain", `{}`)
	expired := seedAsset(tenantA, "expired.excl.example.com", "subdomain", `{}`)

	seedExclusion(tenantA, "subdomain", "named.excl.example.com", "active", "now()", "NULL")
	seedExclusion(tenantA, "ip_address", "198.51.100.20", "active", "now()", "NULL")
	seedExclusion(tenantA, "ip_address", "198.51.100.30", "active", "now()", "NULL")
	// Another organization's exclusion of this very name is not applied.
	seedExclusion(tenantB, "subdomain", "foreign.excl.example.com", "active", "now()", "NULL")
	seedExclusion(tenantA, "subdomain", "pending.excl.example.com", "pending", "NULL", "NULL")
	seedExclusion(tenantA, "subdomain", "expired.excl.example.com", "active", "now()", "now() - interval '1 hour'")

	db := &postgres.DB{DB: raw}
	svc := scopeapp.NewService(nil, postgres.NewScopeExclusionRepository(db), nil, logger.NewNop())
	newHandler := func() *AssetAttributionHandler {
		h := NewAssetAttributionHandler(postgres.NewAttributionRepository(db),
			tenantAssets{repo: postgres.NewAssetRepository(db)}, logger.NewNop())
		h.SetActiveGate(openGate{})
		h.SetScopeReader(coveredScope{})
		h.SetExclusionReader(easmapp.NewAssetExclusions(svc, postgres.NewAttributionRepository(db)))
		return h
	}
	get := func(h *AssetAttributionHandler, tn shared.ID, id string) AssetAttributionResponse {
		t.Helper()
		rec, body := getAttributionOf(t, h, tn, id)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", id, rec.Code, rec.Body)
		}
		return body
	}

	for name, id := range map[string]string{"by name": byName, "by recorded address": byProp, "by address the name resolves to": byResolve} {
		got := get(newHandler(), tenantA, id)
		if got.ScopeStatus != "excluded" || got.BlockedCode != "excluded" || got.ActiveChecksBlockedBy != "excluded" ||
			got.ActiveChecksAllowed || got.CoveredBy != nil {
			t.Errorf("%s: want excluded and no active checks, got %+v", name, got)
		}
	}
	for name, id := range map[string]string{
		"no exclusion": other, "another organization's exclusion": foreignOnly,
		"unapproved exclusion": unapproved, "expired exclusion": expired,
	} {
		got := get(newHandler(), tenantA, id)
		if got.ScopeStatus != "in_scope" || got.BlockedCode != "" || !got.ActiveChecksAllowed || got.CoveredBy == nil {
			t.Errorf("%s: answer must be unchanged (in_scope, allowed), got %+v", name, got)
		}
	}
	// Tenant B sees its own exclusion on its own asset only.
	ownB := seedAsset(tenantB, "foreign.excl.example.com", "subdomain", `{}`)
	if got := get(newHandler(), tenantB, ownB); got.ScopeStatus != "excluded" || got.ActiveChecksAllowed {
		t.Errorf("tenant B's own exclusion: %+v", got)
	}
	// An asset of another organization is still a 404, never an answer.
	if rec, _ := getAttributionOf(t, newHandler(), tenantB, byName); rec.Code != http.StatusNotFound {
		t.Errorf("foreign asset: %d, want 404", rec.Code)
	}
}

// An asset left out by another name, or an address by an excluded name, says
// which exclusion does it, to a caller who may read exclusions.
func TestAssetAttribution_ExcludedByOtherName_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed handler test")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tenant := shared.NewID()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(context.Background(), q, args...); err != nil {
			t.Fatalf("%q: %v", q, err)
		}
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'aon', $2)`, tenant.String(), "aon-"+tenant.String())
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM scope_exclusions WHERE tenant_id = $1`, `DELETE FROM assets WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
			_, _ = raw.ExecContext(context.Background(), q, tenant.String())
		}
	})
	add := func(name, typ, props string) string {
		id := shared.NewID().String()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality, properties)
			VALUES ($1, $2, $3, $4, 'public', 'high', $5::jsonb)`, id, tenant.String(), name, typ, props)
		return id
	}
	renamed := add("new.aon.example.com", "host", `{}`)
	exec(`INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source)
		VALUES ($1, $2, 'renamed', 'name', 'old.aon.example.com', 'new.aon.example.com', 'manual')`, tenant.String(), renamed)
	named := add("old.aon.example.com", "host", `{}`)
	address := add("203.0.113.42", "ip_address", `{"hostname":"old.aon.example.com"}`)
	free := add("203.0.113.43", "ip_address", `{}`)
	exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by)
		VALUES ($1, 'domain', 'old.aon.example.com', 'aon', 'active', 'approver', now(), 'admin')`, tenant.String())

	db := &postgres.DB{DB: raw}
	names := postgres.NewAttributionRepository(db)
	svc := scopeapp.NewService(nil, postgres.NewScopeExclusionRepository(db), nil, logger.NewNop())
	svc.SetRecordedAddresses(names)
	svc.SetOtherNames(names)
	h := NewAssetAttributionHandler(names, tenantAssets{repo: postgres.NewAssetRepository(db)}, logger.NewNop())
	h.SetActiveGate(openGate{})
	h.SetScopeReader(coveredScope{})
	h.SetExclusionReader(easmapp.NewAssetExclusions(svc, names))
	get := func(id string, perms ...string) AssetAttributionResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/assets/x/attribution", nil)
		req.SetPathValue("id", id)
		req = req.WithContext(context.WithValue(callerCtx(false, perms...), middleware.TenantIDKey, tenant.String()))
		rec := httptest.NewRecorder()
		h.Get(rec, req)
		var body AssetAttributionResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("GET: %d %s", rec.Code, rec.Body)
		}
		return body
	}
	reads := permission.ScopeRead.String()

	got := get(renamed, reads)
	if by := got.ExcludedBy; got.ScopeStatus != "excluded" || got.ActiveChecksAllowed || by == nil || by.ID == "" ||
		by.OtherName != scopedom.OtherNameFormer || by.KnownAs != "old.aon.example.com" || by.Pattern != "old.aon.example.com" {
		t.Errorf("the renamed asset: %+v, by %+v", got, by)
	}
	got = get(renamed)
	if by := got.ExcludedBy; got.ScopeStatus != "excluded" || by == nil || by.OtherName != scopedom.OtherNameFormer || by.ID+by.Pattern+by.KnownAs != "" {
		t.Errorf("for a caller who does not read exclusions: %+v, by %+v", got, by)
	}
	got = get(address, reads)
	if by := got.ExcludedBy; got.ScopeStatus != "excluded" || got.ActiveChecksAllowed || by == nil || by.Pattern != "old.aon.example.com" || by.OtherName == "" || by.KnownAs != "" {
		t.Errorf("the address: %+v, by %+v", got, by)
	}
	if got = get(named, reads); got.ScopeStatus != "excluded" || got.ExcludedBy != nil {
		t.Errorf("an asset the exclusion names: %+v", got)
	}
	if got = get(free, reads); got.ScopeStatus != "in_scope" || !got.ActiveChecksAllowed || got.ExcludedBy != nil {
		t.Errorf("another address: %+v", got)
	}
}

// A failed exclusion lookup answers not allowed (fail closed), and the rest
// of the answer stays.
func TestAssetAttribution_ScopeExclusionLookupFails(t *testing.T) {
	tenant := shared.NewID()
	h := NewAssetAttributionHandler(&fakeAttrReader{view: nil}, fakeScopedAssets{}, logger.NewNop())
	h.SetScopeReader(coveredScope{})
	h.SetExclusionReader(failingExclusions{})
	_, body := getAttribution(t, h, tenant)
	if body.ActiveChecksAllowed {
		t.Fatalf("a failed exclusion lookup must not allow active checks: %+v", body)
	}
}

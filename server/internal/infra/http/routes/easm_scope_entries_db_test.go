package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// noLookups keeps the network seeds from asking anybody.
type noLookups struct{}

func (noLookups) GetEASMSettings(context.Context, string) (*tenant.EASMSettings, error) {
	return &tenant.EASMSettings{NetworkLookupsDisabled: true}, nil
}

// everyAsset lets the caller open every asset.
type everyAsset struct{}

func (everyAsset) GetAssetInCallerScope(context.Context, string, string) (*assetdom.Asset, error) {
	return nil, nil
}

// easmWorld is reachWorld with the attack surface routes that answer with
// scope entries or add to scope.
func easmWorld(t *testing.T) *reachWorld {
	t.Helper()
	programs := &hiddenPrograms{}
	w := newReachWorld(t, func(hs *Handlers, db *postgres.DB, sc *scopeapp.Service) {
		log := logger.NewNop()
		sc.SetGovernance(&scopeMode{scangov.ModeOff})
		sc.SetProgramExclusions(postgres.NewBountyProgramRepository(db))
		names := easmapp.NewEntryNames(programs)
		attr, assets := postgres.NewAttributionRepository(db), postgres.NewAssetRepository(db)
		gate := easmapp.NewActiveGate(attr, assets, sc, postgres.NewVerifiedDomainNameRepository(db))
		confirm := easmapp.NewConfirmScope(sc, tenantapp.NewTenantService(postgres.NewTenantRepository(db), log), assets, gate)
		confirm.SetEntryNames(names)
		review := easmapp.NewReviewService(attr, nil)
		review.SetCoverage(gate)
		review.SetConfirmScope(confirm)
		review.SetEntryNames(names)
		declined := postgres.NewEASMDeclinedNetworkRepository(db)
		cards := easmapp.NewSuggestionService(attr, gate, reachScopes(db), func(context.Context, shared.ID) (string, error) { return "Reach Org", nil }, nil)
		cards.SetDeclined(declined)
		seeds := easmapp.NewNetworkSeedService(postgres.NewEASMNetworkSeedRepository(db), nil, scopedom.DefaultGuardrails(), log)
		seeds.SetSettings(noLookups{})
		seeds.SetFullAccess(sc)
		decisions := easmapp.NewAddressDecisions(cards, sc, review, seeds, declined, nil)
		decisions.SetEntryNames(names)
		decisions.SetFullAccess(sc)
		join := easmapp.NewScopeJoin(sc, sc, attr, assets, log)
		audit := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		hs.EASM = handler.NewEASMHandler(easmapp.NewService(postgres.NewEASMSummaryRepository(db), nil), log).
			SetReview(review, audit).
			SetSuggestions(cards).
			SetAddressDecisions(decisions).
			SetRules(easmapp.NewRuleService(review, join, sc, assets, gate, scopedom.DefaultGuardrails()))
		hs.EASMNetworkSeed = handler.NewEASMNetworkSeedHandler(seeds, audit, log)
		hs.AssetAttribution = handler.NewAssetAttributionHandler(attr, everyAsset{}, log)
		hs.AssetAttribution.SetActiveGate(gate)
		hs.AssetAttribution.SetScopeReader(gate)
		hs.AssetAttribution.SetEntryNames(names)
	})
	programs.ids = nil
	w.programs = programs
	return w
}

// waitingAsset adds an asset that waits for an ownership decision.
func (w *reachWorld) waitingAsset(name, typ, props string) string {
	w.t.Helper()
	id := w.insert(`INSERT INTO assets (tenant_id, name, asset_type, status, properties)
		VALUES ($1, $2, $3, 'active', $4::jsonb) RETURNING id`, w.org, name, typ, props)
	w.exec(`INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence) VALUES ($1, $2, 'needs_review', 60)`, id, w.org)
	return id
}

// addressBehind adds an address that waits for a decision, behind a name;
// the limited member sees both.
func (w *reachWorld) addressBehind(name, address, props string) {
	w.t.Helper()
	ip := w.waitingAsset(address, "ip_address", props)
	host := w.insert(`INSERT INTO assets (tenant_id, name, asset_type, status, properties)
		VALUES ($1, $2, 'subdomain', 'active', '{}') RETURNING id`, w.org, name)
	w.exec(`INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type) VALUES ($1, $2, $3, 'resolves_to')`,
		w.org, host, ip)
	for _, id := range []string{host, ip} {
		w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
			VALUES ($1, $2, $3, 'secondary')`, w.limited.id, w.org, id)
	}
}

// Naming a network as the organization's decides which addresses join scope
// by themselves, so it takes access to all assets.
func TestEASMNetworkIsOurs_NeedsFullAccess_DB(t *testing.T) {
	w := easmWorld(t)
	w.target("domain", "*.reach.example", "active")
	calls := []struct{ name, path, body string }{
		{"add a network", "/api/v1/easm/network-seeds", `{"kind":"org_name","value":"Example Networks"}`},
		{"this network is ours", "/api/v1/easm/suggestions/networks/ours", `{"key":"other_network:AS3333"}`},
	}
	w.addressBehind("mail.reach.example", "192.0.2.77", `{"asn": 3333, "asn_org": "Other Telecom"}`)
	seeds := func() int {
		return w.count(`SELECT count(*) FROM easm_network_seeds WHERE tenant_id = $1`, w.org)
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			before := w.count(`SELECT count(*) FROM scope_targets WHERE tenant_id = $1`, w.org)
			code, body := w.do(w.limited, http.MethodPost, c.path, c.body)
			if code != http.StatusForbidden || !strings.Contains(body, "NETWORK_NEEDS_FULL_ACCESS") {
				t.Errorf("limited member = %d %s", code, body)
			}
			if n := seeds(); n != 0 {
				t.Errorf("%d networks stored", n)
			}
			if n := w.count(`SELECT count(*) FROM scope_targets WHERE tenant_id = $1`, w.org); n != before {
				t.Errorf("%d scope entries, were %d", n, before)
			}
			w.exec(`DELETE FROM easm_network_seeds WHERE tenant_id = $1`, w.org)
			for _, u := range []policyUser{w.full, w.admin} {
				if code, body := w.do(u, http.MethodPost, c.path, c.body); code >= 300 {
					t.Errorf("full access = %d %s", code, body)
				}
				if n := seeds(); n != 1 {
					t.Errorf("%d networks stored, want 1", n)
				}
				w.exec(`DELETE FROM easm_network_seeds WHERE tenant_id = $1`, w.org)
			}
		})
	}
}

// Removing a network takes "ours" back for everybody: the same access.
func TestEASMNetworkRemoved_NeedsFullAccess_DB(t *testing.T) {
	w := easmWorld(t)
	const path = "/api/v1/easm/network-seeds"
	var seed struct {
		ID string `json:"id"`
	}
	w.answer(t, w.full, http.MethodPost, path, `{"kind":"org_name","value":"Example Networks"}`, &seed)
	for _, c := range []struct {
		who  string
		user policyUser
		may  bool
	}{{"limited member", w.limited, false}, {"full access", w.full, true}} {
		var list handler.EASMNetworkSeedList
		w.answer(t, c.user, http.MethodGet, path, "", &list)
		if len(list.Items) != 1 || list.CanAnswerNetworks != c.may {
			t.Errorf("%s: %d networks, may answer = %v, want %v", c.who, len(list.Items), list.CanAnswerNetworks, c.may)
		}
	}
	code, body := w.do(w.limited, http.MethodDelete, path+"/"+seed.ID, "")
	if code != http.StatusForbidden || !strings.Contains(body, "NETWORK_NEEDS_FULL_ACCESS") {
		t.Errorf("limited member = %d %s", code, body)
	}
	if n := w.count(`SELECT count(*) FROM easm_network_seeds WHERE tenant_id = $1`, w.org); n != 1 {
		t.Fatalf("%d networks left, want 1", n)
	}
	w.expect(w.full, http.MethodDelete, path+"/"+seed.ID, "", http.StatusNoContent)
}

// "Not ours" closes the question for the whole organization, so it takes
// access to all assets too, and so does taking it back. Marking the addresses
// they see stays open to everybody who decides about assets.
func TestEASMNetworkIsNotOurs_NeedsFullAccess_DB(t *testing.T) {
	w := easmWorld(t)
	for _, u := range []*policyUser{&w.limited, &w.full} {
		w.grantCustomRole(u, w.org, permission.AssetsRead.String(), permission.AssetsWrite.String())
	}
	w.exec(`UPDATE roles SET has_full_data_access = TRUE WHERE tenant_id = $2 AND id IN
		(SELECT role_id FROM user_roles WHERE user_id = $1 AND tenant_id = $2)`, w.full.id, w.org)
	w.target("domain", "*.reach.example", "active")
	w.addressBehind("mail.reach.example", "192.0.2.77", `{"asn": 3333, "asn_org": "Other Telecom"}`)
	const base, key = "/api/v1/easm/suggestions", `{"key":"other_network:AS3333"}`
	for _, c := range []struct {
		who  string
		user policyUser
		may  bool
	}{{"limited member", w.limited, false}, {"full access", w.full, true}} {
		var card easmapp.SuggestionCards
		w.answer(t, c.user, http.MethodGet, base, "", &card)
		if len(card.Cards) != 1 || card.CanAnswerNetworks != c.may {
			t.Errorf("%s: %d cards, may answer for networks = %v, want %v", c.who, len(card.Cards), card.CanAnswerNetworks, c.may)
		}
	}
	declined := func() int {
		return w.count(`SELECT count(*) FROM easm_declined_networks WHERE tenant_id = $1`, w.org)
	}
	rejected := func() int {
		return w.count(`SELECT count(*) FROM asset_attributions WHERE tenant_id = $1 AND state = 'rejected'`, w.org)
	}
	code, body := w.do(w.limited, http.MethodPost, base+"/networks/not-ours", key)
	if code != http.StatusForbidden || !strings.Contains(body, "NETWORK_NEEDS_FULL_ACCESS") {
		t.Errorf("limited member = %d %s", code, body)
	}
	if n, r := declined(), rejected(); n != 0 || r != 0 {
		t.Errorf("%d networks and %d addresses marked", n, r)
	}
	w.exec(`DELETE FROM easm_declined_networks WHERE tenant_id = $1`, w.org)
	w.exec(`UPDATE asset_attributions SET state = 'needs_review', decided_at = NULL WHERE tenant_id = $1`, w.org)
	var ans easmapp.NetworkAnswerResult
	w.answer(t, w.full, http.MethodPost, base+"/networks/not-ours", key, &ans)
	if ans.DeclinedID == "" || declined() != 1 {
		t.Fatalf("full access: %+v", ans)
	}
	undo := base + "/declined-networks/" + ans.DeclinedID
	code, body = w.do(w.limited, http.MethodDelete, undo, "")
	if code != http.StatusForbidden || !strings.Contains(body, "NETWORK_NEEDS_FULL_ACCESS") || declined() != 1 {
		t.Errorf("limited member takes it back = %d %s", code, body)
	}
	w.expect(w.full, http.MethodDelete, undo, "", http.StatusNoContent)
	w.exec(`UPDATE asset_attributions SET state = 'needs_review', decided_at = NULL WHERE tenant_id = $1`, w.org)
	w.expect(w.limited, http.MethodPost, base+"/addresses/reject", `{"addresses":["192.0.2.77"]}`, http.StatusOK)
	if n, r := declined(), rejected(); n != 0 || r != 1 {
		t.Errorf("one address: %d networks and %d addresses marked", n, r)
	}
}

// The attack surface answers say that an entry covers or exists. Which one is
// said only to people who may see it: not for a private program's entry.
func TestEASMAnswers_NamePrivateProgramEntries_DB(t *testing.T) {
	w := easmWorld(t)
	reviewer := w.member(w.org, "member")
	w.grantCustomRole(&reviewer, w.org, permission.AssetsRead.String(), permission.AssetsWrite.String(),
		permission.ScopeRead.String(), permission.ScopeWrite.String())
	w.exec(`UPDATE roles SET has_full_data_access = TRUE WHERE tenant_id = $2 AND id IN
		(SELECT role_id FROM user_roles WHERE user_id = $1 AND tenant_id = $2)`, reviewer.id, w.org)
	program := w.insert(`INSERT INTO bounty_programs (tenant_id, name, program_url, terms_sha256)
		VALUES ($1, 'Private', 'https://program.example.com', repeat('0', 64)) RETURNING id`, w.org)
	pid, err := shared.IDFromString(program)
	if err != nil {
		t.Fatal(err)
	}
	covered := w.waitingAsset("a.covered.reach.example", "subdomain", `{}`)
	known := w.waitingAsset("known.reach.example", "subdomain", `{}`)
	w.addressBehind("vpn.reach.example", "198.51.100.40", `{}`)

	post := func(path, body string) func() (int, string) {
		return func() (int, string) { return w.do(reviewer, http.MethodPost, path, body) }
	}
	decide := func(id string) string {
		b, _ := json.Marshal(map[string]any{"asset_ids": []string{id}, "state": "confirmed"})
		return string(b)
	}
	for _, c := range []struct {
		name, typ, pattern, status string
		call                       func() (int, string)
	}{
		{"review queue", "domain", "*.covered.reach.example", "active",
			func() (int, string) { return w.do(reviewer, http.MethodGet, "/api/v1/easm/candidates", "") }},
		{"confirm, an entry covers it", "domain", "*.covered.reach.example", "active", post("/api/v1/easm/candidates/decisions", decide(covered))},
		{"confirm, the entry exists", "domain", "known.reach.example", "inactive", post("/api/v1/easm/candidates/decisions", decide(known))},
		{"add an address", "ip_address", "198.51.100.40", "inactive", post("/api/v1/easm/suggestions/addresses/add", `{"addresses":["198.51.100.40"]}`)},
		{"rule preview", "domain", "*.known.reach.example", "inactive", post("/api/v1/easm/candidates/rules/preview",
			`{"action":"accept_rule","target_type":"domain","pattern":"*.known.reach.example","reason":"ours"}`)},
		{"ownership of an asset", "domain", "*.covered.reach.example", "active",
			func() (int, string) {
				return w.do(reviewer, http.MethodGet, "/api/v1/assets/"+covered+"/attribution", "")
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer w.clear()
			w.target("domain", "vpn.reach.example", "active") // the name the address is behind
			id := w.target(c.typ, c.pattern, c.status)
			w.exec(`UPDATE scope_targets SET authorization_source = 'program', program_id = $1 WHERE id = $2`, program, id)
			ask := func(hidden ...shared.ID) string {
				w.programs.ids = hidden
				w.exec(`UPDATE asset_attributions SET state = 'needs_review', decided_at = NULL WHERE tenant_id = $1`, w.org)
				code, body := c.call()
				if code >= 300 {
					t.Fatalf("answer = %d %s", code, body)
				}
				return body
			}
			if body := ask(); !strings.Contains(body, id) {
				t.Errorf("somebody who sees the program is not told which entry it is: %s", body)
			}
			if body := ask(pid); strings.Contains(body, id) {
				t.Errorf("the entry of a private program is named: %s", body)
			}
		})
	}
}

package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Spec: docs/specs/exclusion-access-addresses.md.

// addressReads counts the reads of recorded addresses, and fails with err.
// then runs once after a read: what somebody else does before the change.
type addressReads struct {
	scopeapp.RecordedAddressReader
	n    int
	err  error
	then func()
}

func (r *addressReads) RecordedAddresses(ctx context.Context, tenantID shared.ID, names, parents []string) ([]scopedom.RecordedAddress, error) {
	r.n++
	if r.err != nil {
		return nil, r.err
	}
	out, err := r.RecordedAddressReader.RecordedAddresses(ctx, tenantID, names, parents)
	if then := r.then; then != nil {
		r.then = nil
		then()
	}
	return out, err
}

func newAddressWorld(t *testing.T) (*reachWorld, *addressReads) {
	t.Helper()
	w, _ := newApprovalWorld(t)
	reads := &addressReads{RecordedAddressReader: postgres.NewAttributionRepository(&postgres.DB{DB: w.db})}
	w.svc.SetRecordedAddresses(reads)
	return w, reads
}

func (w *reachWorld) asset(name, typ, props string, seen bool) string {
	w.t.Helper()
	id := w.insert(`INSERT INTO assets (tenant_id, name, asset_type, status, properties)
		VALUES ($1, $2, $3, 'active', $4::jsonb) RETURNING id`, w.org, name, typ, props)
	if seen {
		w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
			VALUES ($1, $2, $3, 'secondary')`, w.limited.id, w.org, id)
	}
	return id
}

type addressAnswer struct {
	exclusionAnswer
	HiddenAddress bool `json:"hidden_address"`
}

func (a *addressAnswer) read(t *testing.T, body string) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), a); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
}

func inADay() string {
	return fmt.Sprintf(`"expires_at":%q`, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))
}

const inProperties = `{"ip_addresses":[%q]}`

// Scenarios 1, 4 and 5.
func TestScopeExclusionChange_HiddenAssetOnItsAddress_DB(t *testing.T) {
	w, _ := newAddressWorld(t)
	cases := []struct{ name, pattern, hidden string }{
		{"linked", "linked.reach.example", "203.0.113.51"},
		{"an address of the asset", "listed.reach.example", "203.0.113.52"},
		{"in its properties", "stated.reach.example", "203.0.113.53"},
		{"a service on it", "service.reach.example", "203.0.113.54:8443"},
		{"a url on it", "url.reach.example", "https://203.0.113.55/login"},
	}
	link := w.asset(cases[0].pattern, "subdomain", `{}`, true)
	w.exec(`INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type) VALUES ($1, $2, $3, 'resolves_to')`,
		w.org, link, w.asset(cases[0].hidden, "ip_address", `{}`, false))
	listed := w.asset(cases[1].pattern, "subdomain", `{}`, true)
	w.exec(`INSERT INTO asset_ip_addresses (tenant_id, asset_id, addr) VALUES ($1, $2, $3::inet)`, w.org, listed, cases[1].hidden)
	w.asset(cases[1].hidden, "ip_address", `{}`, false)
	w.asset(cases[2].pattern, "subdomain", fmt.Sprintf(inProperties, cases[2].hidden), true)
	w.asset(cases[2].hidden, "ip_address", `{}`, false)
	w.asset(cases[3].pattern, "subdomain", fmt.Sprintf(inProperties, "203.0.113.54"), true)
	w.asset(cases[3].hidden, "service", `{}`, false)
	w.asset(cases[4].pattern, "subdomain", fmt.Sprintf(inProperties, "203.0.113.55"), true)
	w.asset(cases[4].hidden, "application", `{}`, false)

	for _, a := range cases {
		for _, c := range exclusionCalls() {
			t.Run(a.name+"/"+c.name, func(t *testing.T) {
				defer w.clear()
				id := w.exclusion("domain", a.pattern, c.status)
				w.refused(t, w.limited, c, "scope_exclusions", id)
				if _, body := w.send(w.limited, c, id); strings.Contains(body, "203.0.113.") {
					t.Errorf("the answer names the address: %s", body)
				}
			})
		}
		t.Run(a.name+"/list", func(t *testing.T) {
			defer w.clear()
			w.exclusion("domain", a.pattern, "active")
			if got := w.onlyAccess(t, exclusionsPath); got != "none" {
				t.Errorf("change_access %q, want none", got)
			}
		})
		t.Run(a.name+"/full access lifts it", func(t *testing.T) {
			defer w.clear()
			w.expect(w.full, http.MethodPost, exclusionsPath+"/"+w.exclusion("domain", a.pattern, "active")+"/deactivate", "", http.StatusOK)
		})
		t.Run(a.name+"/target", func(t *testing.T) {
			defer w.clear()
			id := w.target("domain", a.pattern, "active")
			if got := w.onlyAccess(t, targetsPath); got != "all" {
				t.Errorf("change_access %q, want all", got)
			}
			w.expect(w.limited, http.MethodPost, targetsPath+"/"+id+"/deactivate", "", http.StatusOK)
		})
		t.Run(a.name+"/one that closes findings waits", func(t *testing.T) {
			defer w.clear()
			item := fmt.Sprintf(`"exclusion_type":"domain","pattern":%q`, a.pattern)
			var preview struct {
				Items []struct {
					Waits         bool `json:"closing_waits"`
					HiddenAddress bool `json:"hidden_address"`
				} `json:"items"`
			}
			w.answer(t, w.limited, http.MethodPost, exclusionsPath+"/bulk/preview", `{"items":[{`+item+`}]}`, &preview)
			if len(preview.Items) != 1 || !preview.Items[0].Waits || !preview.Items[0].HiddenAddress {
				t.Errorf("preview = %+v; want waiting", preview.Items)
			}
			for _, kind := range []string{"not_ours", "retired"} {
				var got addressAnswer
				body := w.expect(w.limited, http.MethodPost, exclusionsPath, `{`+item+`,"kind":"`+kind+`","reason":"sold"}`, http.StatusCreated)
				got.read(t, body)
				if !got.NeedsFullAccess || !got.HiddenAddress || got.InEffect || got.Status != "pending" {
					t.Errorf("%s: answer = %+v; want waiting because of an address", kind, got)
				}
				if strings.Contains(body, "203.0.113.") {
					t.Errorf("%s: the answer names the address: %s", kind, body)
				}
				// Told to its requester only, who can take it back.
				var other addressAnswer
				other.read(t, w.expect(w.full, http.MethodGet, exclusionsPath+"/"+got.ID, "", http.StatusOK))
				if !other.NeedsFullAccess || other.HiddenAddress {
					t.Errorf("%s: somebody else reads %+v", kind, other)
				}
				w.expect(w.limited, http.MethodDelete, exclusionsPath+"/"+got.ID, "", http.StatusNoContent)
			}
			// One that only stops scans, for a time or for good, never waits.
			for _, more := range []string{`"kind":"do_not_scan"`, `"kind":"do_not_scan",` + inADay(), `"kind":"not_ours",` + inADay()} {
				var got addressAnswer
				got.read(t, w.expect(w.limited, http.MethodPost, exclusionsPath, `{`+item+`,`+more+`,"reason":"fragile"}`, http.StatusCreated))
				if !got.InEffect || got.NeedsFullAccess || got.HiddenAddress {
					t.Errorf("%s: answer = %+v; want in effect at once", more, got)
				}
				w.clear()
			}
		})
	}
}

// Scenario 8: the approval is stored after the removal has read the request.
func TestScopeExclusionChange_TakenBackWhileApproved_DB(t *testing.T) {
	w, reads := newAddressWorld(t)
	w.asset("raced.reach.example", "subdomain", fmt.Sprintf(inProperties, "203.0.113.81"), true)
	w.asset("203.0.113.81", "ip_address", `{}`, false)
	var asked addressAnswer
	asked.read(t, w.expect(w.limited, http.MethodPost, exclusionsPath,
		`{"exclusion_type":"domain","pattern":"raced.reach.example","kind":"not_ours","reason":"sold"}`, http.StatusCreated))
	if asked.Status != "pending" {
		t.Fatalf("answer = %+v; want waiting", asked)
	}
	path := exclusionsPath + "/" + asked.ID
	var approval int
	reads.then = func() { approval, _ = w.do(w.full, http.MethodPost, path+"/approve", "") }
	code, body := w.do(w.limited, http.MethodDelete, path, "")
	if approval != http.StatusOK {
		t.Fatalf("the approval in between answered %d", approval)
	}
	if code != http.StatusConflict || !strings.Contains(body, "SCOPE_ENTRY_CHANGED") {
		t.Errorf("answer %d %s; want 409 SCOPE_ENTRY_CHANGED", code, body)
	}
	if w.row("scope_exclusions", asked.ID) == "" {
		t.Fatal("the approved exclusion is gone")
	}
	var now addressAnswer
	now.read(t, w.expect(w.full, http.MethodGet, path, "", http.StatusOK))
	if !now.InEffect || now.Status != "active" {
		t.Errorf("the exclusion reads %+v; want in effect", now)
	}
	// In effect it is no longer theirs to take back.
	again := reachCall{name: "delete", method: http.MethodDelete, path: exclusionsPath + "/ID"}
	w.refused(t, w.limited, again, "scope_exclusions", asked.ID)
}

// Scenarios 2 and 3.
func TestScopeExclusionChange_NothingHiddenOnItsAddress_DB(t *testing.T) {
	w, _ := newAddressWorld(t)
	name := func(pattern, address string) { w.asset(pattern, "subdomain", fmt.Sprintf(inProperties, address), true) }
	name("visible.reach.example", "203.0.113.61")
	w.asset("203.0.113.61", "ip_address", `{}`, true)
	name("shared-host.reach.example", "203.0.113.62")
	w.asset("neighbor.reach.example", "subdomain", fmt.Sprintf(inProperties, "203.0.113.62"), false)
	name("front.reach.example", "104.16.0.10") // a published shared front end
	w.asset("104.16.0.10", "ip_address", `{}`, false)
	name("bare.reach.example", "203.0.113.63")
	for what, pattern := range map[string]string{
		"they see the asset":           "visible.reach.example",
		"another name on it is hidden": "shared-host.reach.example",
		"a shared front end":           "front.reach.example",
		"no asset has the address":     "bare.reach.example",
	} {
		t.Run(what, func(t *testing.T) {
			defer w.clear()
			id := w.exclusion("domain", pattern, "active")
			if got := w.onlyAccess(t, exclusionsPath); got != "all" {
				t.Errorf("change_access %q, want all", got)
			}
			w.expect(w.limited, http.MethodPost, exclusionsPath+"/"+id+"/deactivate", "", http.StatusOK)
			w.clear()
			// Nor does one that closes findings wait.
			item := fmt.Sprintf(`"exclusion_type":"domain","pattern":%q`, pattern)
			if body := w.expect(w.limited, http.MethodPost, exclusionsPath+"/bulk/preview", `{"items":[{`+item+`}]}`, http.StatusOK); strings.Contains(body, "closing_waits") || strings.Contains(body, "hidden_address") {
				t.Errorf("preview says it waits: %s", body)
			}
			var got addressAnswer
			got.read(t, w.expect(w.limited, http.MethodPost, exclusionsPath, `{`+item+`,"kind":"not_ours","reason":"sold"}`, http.StatusCreated))
			if !got.InEffect || got.NeedsFullAccess || got.HiddenAddress {
				t.Errorf("answer = %+v; want in effect at once", got)
			}
		})
	}
}

// A hidden name and a name without an asset read the same, whatever address
// the hidden one has.
func TestScopeExclusionChange_HiddenNameTellsNoAddress_DB(t *testing.T) {
	w, _ := newAddressWorld(t)
	w.asset("unseen.reach.example", "subdomain", fmt.Sprintf(inProperties, "203.0.113.71"), false)
	w.asset("203.0.113.71", "ip_address", `{}`, false)
	for _, pattern := range []string{"unseen.reach.example", "absent.reach.example"} {
		var got addressAnswer
		got.read(t, w.expect(w.limited, http.MethodPost, exclusionsPath,
			fmt.Sprintf(`{"exclusion_type":"domain","pattern":%q,"kind":"not_ours","reason":"sold"}`, pattern), http.StatusCreated))
		if !got.NeedsFullAccess || got.HiddenAddress {
			t.Errorf("%s: %+v; want waiting without a word about an address", pattern, got)
		}
	}
}

// Scenario 6.
func TestScopeExclusionChange_AddressesUnreadable_DB(t *testing.T) {
	w, reads := newAddressWorld(t)
	reads.err = errors.New("no answer")
	id := w.exclusion("domain", "seen.reach.example", "active")
	lift := reachCall{name: "deactivate", method: http.MethodPost, path: exclusionsPath + "/ID/deactivate"}
	if code, body := w.unchanged(t, w.limited, lift, "scope_exclusions", id); code < 400 || strings.Contains(body, "no answer") {
		t.Errorf("answer %d %s, want an error that does not show its cause", code, body)
	}
	w.expect(w.full, http.MethodPost, exclusionsPath+"/"+id+"/deactivate", "", http.StatusOK)
}

// Scenario 7.
func TestScopeExclusionChange_ReadsDoNotGrow_DB(t *testing.T) {
	w, addresses := newAddressWorld(t)
	for i := range 50 {
		w.asset(fmt.Sprintf("n%d.many.example", i), "subdomain", fmt.Sprintf(inProperties, fmt.Sprintf("198.51.100.%d", i+1)), true)
	}
	reads := func(n int) (int, int) {
		defer w.clear()
		for i := range n {
			w.exclusion("domain", fmt.Sprintf("n%d.many.example", i), "active")
		}
		c := w.countReads()
		addresses.n = 0
		w.expect(w.limited, http.MethodGet, exclusionsPath+"?per_page=100", "", http.StatusOK)
		return addresses.n, c.matches
	}
	a5, m5 := reads(5)
	a50, m50 := reads(50)
	t.Logf("5 exclusions: %d address, %d match reads; 50: %d and %d", a5, m5, a50, m50)
	if a5 == 0 || a50 != a5 || m50 != m5 {
		t.Fatal("the addresses are not read once for the list")
	}
}

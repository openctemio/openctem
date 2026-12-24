package assetlist

// owned_by=me (server/docs/specs/assets-i-own.md): the one accepted value
// is "me", resolved from the acting person; an id, any other value and a
// request without a person are refused.

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

func ownedByActor(t *testing.T, tenant, user shared.ID) filterspec.Actor {
	t.Helper()
	a, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: user,
		Scope: &shared.DataScope{TenantID: tenant, UserID: user}})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// R1, R3: "me" compiles to the acting user's primary or secondary owner rows.
func TestOwnedByMeBindsTheActingUser(t *testing.T) {
	tenant, user := shared.NewID(), shared.NewID()
	spec, err := filterspec.ParseValues(url.Values{"owned_by": {"me"}}, Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
	if err != nil {
		t.Fatalf("owned_by=me must parse: %v", err)
	}
	w, err := filterspec.Compile(spec, Fields, ownedByActor(t, tenant, user))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.SQL, "asset_owners") || !strings.Contains(w.SQL, "'primary'") || !strings.Contains(w.SQL, "'secondary'") {
		t.Fatalf("owned_by=me SQL: %s", w.SQL)
	}
	// The data-scope clause has its own group_id; check the owned_by part only.
	own := w.SQL[strings.Index(w.SQL, "asset_owners mo"):]
	if strings.Contains(own, "group_id") {
		t.Fatalf("owned_by=me must not count group ownership: %s", own)
	}
	found := false
	for _, a := range w.Args {
		if fmt.Sprint(a) == user.String() {
			found = true
		}
	}
	if !found {
		t.Fatalf("the acting user is not bound: %v", w.Args)
	}
}

// R3, R9: only "me". A person's id or any other value is refused, so the
// filter cannot ask what somebody else owns.
func TestOwnedByRefusesAnythingButMe(t *testing.T) {
	for _, v := range []string{shared.NewID().String(), "my_team", "someone"} {
		_, err := filterspec.ParseValues(url.Values{"owned_by": {v}}, Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if err == nil {
			t.Errorf("owned_by=%q must be refused", v)
			continue
		}
		if !strings.Contains(err.Error(), "owned_by") {
			t.Errorf("owned_by=%q: the error must name the field: %v", v, err)
		}
	}
}

// R3: a request without a person (a user-less key, an internal call) is refused.
func TestOwnedByWithoutAPersonIsRefused(t *testing.T) {
	tenant := shared.NewID()
	spec, err := filterspec.ParseValues(url.Values{"owned_by": {"me"}}, Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
	if err != nil {
		t.Fatalf("owned_by=me must parse: %v", err)
	}
	key, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := filterspec.Compile(spec, Fields, key); err == nil {
		t.Fatal("owned_by=me without a user must be refused")
	}
	if _, err := filterspec.Compile(spec, Fields, filterspec.SystemActor(tenant, "test")); err == nil {
		t.Fatal("owned_by=me as an internal call must be refused")
	}
}

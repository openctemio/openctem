package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// An authenticator set up through another company's sign-in does not count here:
// the two-factor rule preview does not show the person as set up, and it is not
// an owner's way in while single sign-on is required.
func TestCompanyFactor_PeopleAndOwnersCountOnlyListedOrganizations(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "factor-people")
	owner := f.member(t, memberWays{role: "owner", password: true})
	f.exec(t, `INSERT INTO user_mfa (user_id, enabled, organization_only) VALUES ($1, true, true)`, owner.String())
	f.exec(t, `UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'), '{security}', '{"sso_enforced": true}') WHERE id = $1`,
		f.tenant.String())

	check := func(want bool) {
		t.Helper()
		people, err := NewMFAAccessRepository(&DB{DB: f.db}).People(ctx, f.tenant)
		if err != nil {
			t.Fatal(err)
		}
		if got := enrolled(people, owner); got != want {
			t.Errorf("enrolled = %v, want %v", got, want)
		}
		owners, err := NewTenantRepository(&DB{DB: f.db}).ListActiveOwners(ctx, f.tenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range owners {
			if o.UserID == owner {
				if o.CanUsePassword != want {
					t.Errorf("can use the password = %v, want %v", o.CanUsePassword, want)
				}
				return
			}
		}
		t.Errorf("owner not listed: %+v", owners)
	}

	check(false)
	f.exec(t, `INSERT INTO user_mfa_organizations (user_id, tenant_id) VALUES ($1, $2)`, owner.String(), f.tenant.String())
	check(true)
}

func enrolled(people []mfa.Person, id shared.ID) bool {
	for _, p := range people {
		if p.UserID == id {
			return p.Enrolled
		}
	}
	return false
}

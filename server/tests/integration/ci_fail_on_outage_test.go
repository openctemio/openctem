package integration

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// docs/specs/ci-fail-on-outage.md: the answer at sign-in tells a job to fail
// when the platform stops answering, only where the policy blocks and an
// administrator turned it on, and for no other repository.
func TestCIFailOnOutage(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	admin := cirunapp.Actor{Email: "admin@acme.test"}
	const sha = "9999999999999999999999999999999999999999"
	projects := map[string]string{"acme/one": "71", "acme/two": "72"}
	job := 0
	signIn := func(repo string, aggregate bool) (failOnOutage any, asset shared.ID) {
		t.Helper()
		job++
		resp, out := r.post("/api/v1/ci/oidc/exchange", "", map[string]any{"tenant_id": r.tenant.String(), "aggregate": aggregate,
			"id_token": r.idp.token(t, cfg.Audience, repo, "main", sha, map[string]any{"job_id": strings.Repeat("o", job),
				"project_id": projects[repo]})})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("sign-in of %s: %d %v", repo, resp.StatusCode, out)
		}
		return out["fail_on_outage"], shared.MustIDFromString(out["repository_asset_id"].(string))
	}
	want := func(what, repo string, on bool) shared.ID {
		t.Helper()
		var id shared.ID
		for _, aggregate := range []bool{false, true} {
			got, asset := signIn(repo, aggregate)
			// Left out when it does not apply: an older runner sees nothing new.
			if on && got != true || !on && got != nil {
				t.Fatalf("%s (%s, aggregate %v): fail_on_outage = %v, want on = %v", what, repo, aggregate, got, on)
			}
			id = asset
		}
		return id
	}

	// Nothing set: off, with and without blocking.
	one := want("no policy", "acme/one", false)
	org, err := r.svc.CreateGatePolicy(ctx, r.tenant, cirunapp.GatePolicyInput{ScopeType: cirun.ScopeTenant, Mode: cirun.ModeEnforce}, admin)
	if err != nil {
		t.Fatal(err)
	}
	want("blocking only", "acme/one", false)

	// One repository turns it on: the others keep today's behavior.
	yes, no := true, false
	only := []string{cirun.FieldFailOnOutage}
	repo, err := r.svc.CreateGatePolicy(ctx, r.tenant, cirunapp.GatePolicyInput{ScopeType: cirun.ScopeRepository, ScopeID: &one,
		FailOnOutage: &yes, Fields: &only}, admin)
	if err != nil {
		t.Fatal(err)
	}
	want("its own setting", "acme/one", true)
	want("another repository", "acme/two", false)

	// The organization turns it on and locks it: a repository cannot leave.
	if _, err := r.svc.UpdateGatePolicy(ctx, r.tenant, org.ID, cirunapp.GatePolicyInput{FailOnOutage: &yes, LockedFields: &only}, admin); err != nil {
		t.Fatal(err)
	}
	want("the organization's setting", "acme/two", true)
	if _, err := r.svc.UpdateGatePolicy(ctx, r.tenant, repo.ID, cirunapp.GatePolicyInput{FailOnOutage: &no, Fields: &only,
		Reason: "this one should not wait"}, admin); !errors.Is(err, cirun.ErrFieldLocked) {
		t.Fatalf("turning off a locked setting: %v", err)
	}

	// Not blocking: a job never fails for an outage.
	if _, err := r.svc.UpdateGatePolicy(ctx, r.tenant, org.ID, cirunapp.GatePolicyInput{Mode: cirun.ModeWarn}, admin); err != nil {
		t.Fatal(err)
	}
	want("not blocking", "acme/two", false)
}

// An organization policy stored before the setting existed can still be
// changed after the upgrade.
func TestCIFailOnOutage_EarlierOrganizationPolicy(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	admin := cirunapp.Actor{Email: "admin@acme.test"}
	org, err := r.svc.CreateGatePolicy(ctx, r.tenant, cirunapp.GatePolicyInput{ScopeType: cirun.ScopeTenant}, admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(ctx, `UPDATE ci_gate_policies SET fields = array_remove(fields, 'fail_on_outage') WHERE id = $1`, org.ID.String()); err != nil {
		t.Fatal(err)
	}
	got, err := r.svc.UpdateGatePolicy(ctx, r.tenant, org.ID, cirunapp.GatePolicyInput{FailOnSeverity: "critical"}, admin)
	if err != nil {
		t.Fatalf("saving a policy of an earlier release: %v", err)
	}
	if got.FailOnOutage || !got.Sets(cirun.FieldFailOnOutage) {
		t.Fatalf("after saving: on = %v, fields = %v", got.FailOnOutage, got.Fields)
	}
}

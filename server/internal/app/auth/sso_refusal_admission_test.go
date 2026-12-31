package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fullMembers is an organization without a free seat.
type fullMembers struct{ *cbMembers }

func (fullMembers) CreateMembership(context.Context, *tenantdom.Membership) error {
	return &limits.ErrLimitReached{Key: "members", Limit: 1, Used: 1}
}

// signInOutcome names the answer of a sign-in as the specification does.
func signInOutcome(err error) string {
	var lim *limits.ErrLimitReached
	switch {
	case err == nil:
		return "in"
	case errors.Is(err, ErrSSOSignInRefused):
		return "refused"
	case errors.Is(err, ErrSSOAwaitingApproval):
		return "awaiting approval"
	case errors.As(err, &lim):
		return "no seat"
	case errors.Is(err, ErrAccountSuspended):
		return "suspended"
	}
	return err.Error()
}

// The table under "Known limits" of the specification: the answer to a person
// who has an account elsewhere on this installation, beside the answer to an
// unknown address, in every state of automatic admission. Without automatic
// admission, and for an address on a domain the organization has not proved,
// there is one answer.
func TestFederatedRefusal_AccountElsewhereAndAutomaticAdmission(t *testing.T) {
	const email = "alice@contoso.com"
	people := func(t *testing.T) map[string]*userdom.User {
		all := refusedPeople(t, email)
		return map[string]*userdom.User{
			"unknown": nil, "password": all["password"], "invited": all["invited, no password"],
			"other provider":     all["made with another provider"],
			"suspended password": suspendedCopy(all["password"]),
			"suspended invited":  suspendedCopy(all["invited, no password"]),
		}
	}
	settings := []struct {
		name                       string
		admits, proved, hold, full bool
		oidc, saml                 map[string]string
	}{
		{name: "off", proved: true},
		{name: "on, domain not proved", admits: true},
		{name: "on", admits: true, proved: true,
			oidc: map[string]string{"unknown": "in", "invited": "in", "suspended invited": "suspended"},
			saml: map[string]string{"unknown": "in"}},
		{name: "on, with approval", admits: true, proved: true, hold: true,
			oidc: map[string]string{"unknown": "awaiting approval", "invited": "awaiting approval", "suspended invited": "awaiting approval"},
			saml: map[string]string{"unknown": "awaiting approval"}},
		{name: "on, no free seat", admits: true, proved: true, full: true,
			oidc: map[string]string{"unknown": "no seat", "invited": "no seat", "suspended invited": "no seat"},
			saml: map[string]string{"unknown": "no seat"}},
	}
	check := func(t *testing.T, want map[string]string, person string, err error) {
		t.Helper()
		expected := want[person]
		if expected == "" {
			expected = "refused"
		}
		if got := signInOutcome(err); got != expected {
			t.Errorf("%s: got %q, want %q", person, got, expected)
		}
	}
	for _, s := range settings {
		verified := map[string]bool{"contoso.com": s.proved}
		t.Run("oidc/"+s.name, func(t *testing.T) {
			for person, u := range people(t) {
				f := newEntraFixture(t, entraOrgDir, goodEntraToken(), verified)
				f.svc.refusalFloor = 0
				tn, _ := f.svc.tenantRepo.GetBySlug(context.Background(), "acme")
				f.svc.ipRepo.(*fakeIPRepo).byProvider[identityproviderdom.ProviderEntraID].SetAutoProvision(s.admits)
				if s.hold {
					requireApproval(t, tn)
				}
				if s.full {
					f.svc.SetTenantMemberRepo(stepMembers{fullMembers{f.members}, f.svc})
				}
				if u != nil {
					f.users.byEmail[email] = u
				}
				_, err := f.signIn(t)
				check(t, s.oidc, person, err)
			}
		})
		t.Run("saml/"+s.name, func(t *testing.T) {
			for person, u := range people(t) {
				f := newSAMLACSFixture(t)
				f.repo.byTenant[f.tenant.ID()].SetAutoProvision(s.admits)
				members := &cbMembers{created: map[string]*tenantdom.Membership{}}
				users := &cbUserRepo{byEmail: map[string]*userdom.User{}}
				// The fixture's own service has no session store: borrow one.
				full := newEntraFixture(t, entraOrgDir, goodEntraToken(), verified).svc
				f.svc.sso = full
				full.refusalFloor, full.userRepo = 0, users
				full.SetTenantMemberRepo(stepMembers{members, full})
				if s.hold {
					requireApproval(t, f.tenant)
				}
				if s.full {
					full.SetTenantMemberRepo(stepMembers{fullMembers{members}, full})
				}
				if u != nil {
					users.byEmail[email] = u
				}
				check(t, s.saml, person, f.signInAs(t, email))
			}
		})
	}
}

// The log line of a refusal holds the fixed reason, never the text around it,
// which may quote an address or what the identity provider sent.
func TestFederatedRefusal_LogHoldsTheFixedReasonOnly(t *testing.T) {
	var logs bytes.Buffer
	f := newEntraFixture(t, entraOrgDir, goodEntraToken(), nil)
	f.svc.refusalFloor = 0
	f.svc.logger = logger.New(logger.Config{Level: "info", Format: "json", Output: &logs})
	tn, _ := f.svc.tenantRepo.GetBySlug(context.Background(), "acme")
	err := fmt.Errorf("person@elsewhere.example said \"text\nfrom outside\": %w", ErrSSODifferentMethod)
	_ = f.svc.refuseSignIn(context.Background(), tn, time.Now(), err)
	line := logs.String()
	if !strings.Contains(line, ErrSSODifferentMethod.Error()) || !strings.Contains(line, tn.ID().String()) {
		t.Fatalf("the log line misses the reason or the organization: %s", line)
	}
	if strings.Contains(line, "elsewhere.example") || strings.Contains(line, "from outside") {
		t.Fatalf("the log line quotes the text around the reason: %s", line)
	}
}

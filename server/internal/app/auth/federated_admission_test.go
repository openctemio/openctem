package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/admission"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
)

// oneStepMembers stores an admission all or nothing, as the database does.
type oneStepMembers struct {
	*cbMembers
	users userdom.Repository
	ids   *memIdentities
	full  bool
}

func (m *oneStepMembers) CreateMembership(ctx context.Context, ms *tenantdom.Membership) error {
	if m.full {
		return &limits.ErrLimitReached{Key: limits.Seats, Limit: 1, Used: 1}
	}
	return m.cbMembers.CreateMembership(ctx, ms)
}

func (m *oneStepMembers) Admit(ctx context.Context, a admission.Admission) error {
	if a.Membership != nil {
		if err := m.CreateMembership(ctx, a.Membership); err != nil {
			return err
		}
	}
	if a.NewUser != nil {
		if err := m.users.Create(ctx, a.NewUser); err != nil {
			return err
		}
	}
	if a.Identity != nil {
		return m.ids.Create(ctx, a.Identity)
	}
	return nil
}

// A sign-in that is refused leaves nothing behind: no account, no link, no
// membership. Admission (also one that waits for approval) stores all of them.
func TestFederatedAdmission_AllOrNothing(t *testing.T) {
	const email = "alice@contoso.com"
	cases := []struct {
		name                        string
		invited, admits, hold, full bool
		answer                      string
		account, linked, member     bool
	}{
		{name: "unknown, no free seat", admits: true, full: true, answer: "no seat"},
		{name: "unknown, no automatic admission", answer: "refused"},
		{name: "unknown, admitted", admits: true, answer: "in", account: true, linked: true, member: true},
		{name: "unknown, waits for approval", admits: true, hold: true, answer: "awaiting approval", account: true, linked: true, member: true},
		{name: "invited elsewhere, no free seat", invited: true, admits: true, full: true, answer: "no seat", account: true},
		{name: "invited elsewhere, no automatic admission", invited: true, answer: "refused", account: true},
		{name: "invited elsewhere, admitted", invited: true, admits: true, answer: "in", account: true, linked: true, member: true},
	}
	check := func(t *testing.T, users *cbUserRepo, ids *memIdentities, members *cbMembers, err error, want string, account, linked, member bool) {
		t.Helper()
		if got := signInOutcome(err); got != want {
			t.Errorf("answer %q, want %q", got, want)
		}
		if got := users.byEmail[email] != nil; got != account {
			t.Errorf("account stored: %v, want %v", got, account)
		}
		if got := len(ids.rows) > 0; got != linked {
			t.Errorf("link stored: %v, want %v", got, linked)
		}
		if got := len(members.created) > 0; got != member {
			t.Errorf("membership stored: %v, want %v", got, member)
		}
	}
	verified := map[string]bool{"contoso.com": true}
	person := func(t *testing.T, users *cbUserRepo) {
		t.Helper()
		u, err := userdom.New(email, "Alice")
		if err != nil {
			t.Fatal(err)
		}
		users.byEmail[email] = u
	}
	for _, c := range cases {
		t.Run("oidc/"+c.name, func(t *testing.T) {
			f := newEntraFixture(t, entraOrgDir, goodEntraToken(), verified)
			ids := newMemIdentities()
			f.svc.refusalFloor, f.svc.identities = 0, ids
			f.svc.SetTenantMemberRepo(&oneStepMembers{cbMembers: f.members, users: f.users, ids: ids, full: c.full})
			f.svc.ipRepo.(*fakeIPRepo).byProvider[identityproviderdom.ProviderEntraID].SetAutoProvision(c.admits)
			if c.hold {
				tn, _ := f.svc.tenantRepo.GetBySlug(context.Background(), "acme")
				requireApproval(t, tn)
			}
			if c.invited {
				person(t, f.users)
			}
			_, err := f.signIn(t)
			check(t, f.users, ids, f.members, err, c.answer, c.account, c.linked, c.member)
		})
		if c.invited {
			continue // a SAML provider signs in only its own members
		}
		t.Run("saml/"+c.name, func(t *testing.T) {
			svc, users, members, ids := samlHarness(t, verified)
			svc.SetTenantMemberRepo(&oneStepMembers{cbMembers: members, users: users, ids: ids, full: c.full})
			tn := samlTenant(t, "acme")
			if c.hold {
				requireApproval(t, tn)
			}
			_, err := svc.completeFederatedLogin(context.Background(), tn, email, "Alice", "viewer", c.admits, federatedBinding{}, samlKey(tn, "nid-1"), "")
			if errors.Is(err, ErrSSONotAMember) {
				err = ErrSSOSignInRefused // the ACS gives the one answer
			}
			check(t, users, ids, members, err, c.answer, c.account, c.linked, c.member)
		})
	}
}

// A person who waits for approval gets that answer at every sign-in, not only
// at the first one, and opens no session.
func TestFederatedAdmission_WaitingPersonSignsInAgain(t *testing.T) {
	svc, users, members, ids := samlHarness(t, map[string]bool{"contoso.com": true})
	svc.SetTenantMemberRepo(&oneStepMembers{cbMembers: members, users: users, ids: ids})
	tn := samlTenant(t, "acme")
	requireApproval(t, tn)
	for n := range 3 {
		_, err := svc.completeFederatedLogin(context.Background(), tn, "alice@contoso.com", "Alice", "viewer", true, federatedBinding{}, samlKey(tn, "nid-1"), "")
		if !errors.Is(err, ErrSSOAwaitingApproval) {
			t.Fatalf("sign-in %d: got %v, want waiting for approval", n+1, err)
		}
	}
	if len(users.byEmail) != 1 || len(ids.rows) != 1 || len(members.created) != 1 {
		t.Fatalf("%d accounts, %d links, %d memberships, want one of each", len(users.byEmail), len(ids.rows), len(members.created))
	}
}

// seatOnRetry has no free seat at the first attempt and one at the second.
type seatOnRetry struct {
	oneStepMembers
	attempts int
}

func (m *seatOnRetry) Admit(ctx context.Context, a admission.Admission) error {
	m.attempts++
	m.full = m.attempts == 1
	return m.oneStepMembers.Admit(ctx, a)
}

// A seat that becomes free between the first and the second decision is given
// to the person, once: the first attempt left nothing.
func TestFederatedAdmission_SeatFreedBetweenTheDecisions(t *testing.T) {
	svc, users, members, ids := samlHarness(t, map[string]bool{"contoso.com": true})
	store := &seatOnRetry{oneStepMembers: oneStepMembers{cbMembers: members, users: users, ids: ids}}
	svc.SetTenantMemberRepo(store)
	tn := samlTenant(t, "acme")
	if _, err := svc.completeFederatedLogin(context.Background(), tn, "alice@contoso.com", "Alice", "viewer", true, federatedBinding{}, samlKey(tn, "nid-1"), ""); err != nil {
		t.Fatalf("a seat became free: %v", err)
	}
	if store.attempts != 2 || len(users.byEmail) != 1 || len(ids.rows) != 1 || len(members.created) != 1 {
		t.Fatalf("%d attempts, %d accounts, %d links, %d memberships, want 2 and one of each",
			store.attempts, len(users.byEmail), len(ids.rows), len(members.created))
	}
}

// A store that fails is not "not a member": the answer says that something
// went wrong, and the person is asked nothing about the account.
func TestFederatedAdmission_StoreFailureIsItsOwnError(t *testing.T) {
	svc, users, members, ids := samlHarness(t, map[string]bool{"contoso.com": true})
	down := errors.New("database down")
	svc.SetTenantMemberRepo(&failingStore{oneStepMembers{cbMembers: members, users: users, ids: ids}, down})
	tn := samlTenant(t, "acme")
	_, err := svc.completeFederatedLogin(context.Background(), tn, "alice@contoso.com", "Alice", "viewer", true, federatedBinding{}, samlKey(tn, "nid-1"), "")
	if !errors.Is(err, down) || len(users.byEmail) != 0 {
		t.Fatalf("got %v with %d accounts, want the failure and none", err, len(users.byEmail))
	}
	for reason, want := range map[error]error{
		useridentity.ErrConflict: ErrFederatedIdentityConflict, tenantdom.ErrBreakGlassMembership: ErrSSONotAMember,
	} {
		if got := admissionError(reason); !errors.Is(got, want) {
			t.Errorf("%v became %v, want %v", reason, got, want)
		}
	}
}

type failingStore struct {
	oneStepMembers
	err error
}

func (f *failingStore) Admit(context.Context, admission.Admission) error { return f.err }

package auth

import (
	"context"
	"errors"
	"reflect"
	"testing"

	refusedapp "github.com/openctemio/openctem/server/internal/app/refusedsignin"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// Refused sign-ins stay visible
// (docs/specs/refused-sign-ins-stay-visible.md).

type refusal struct {
	Address string
	Reason  refusedsignin.Reason
}

type refusals []refusal

func (r *refusals) Record(_ context.Context, address string, reason refusedsignin.Reason) {
	*r = append(*r, refusal{address, reason})
}

func (r *refusals) take() refusals {
	out := *r
	*r = nil
	return out
}

func expectRefusals(t *testing.T, got refusals, want ...refusal) {
	t.Helper()
	if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual([]refusal(got), want)) {
		t.Fatalf("recorded %+v, want %+v", got, want)
	}
}

// Scenarios 1 and 2: a password typed for an address without a password here
// is recorded; one for an account with a password is not (it is counted and
// audited already). The answer is the same for all.
func TestRefusedSignIn_PasswordTries_DB(t *testing.T) {
	h := newLockoutHarness(t)
	rec := &refusals{}
	h.svc.SetRefusedSignInRecorder(rec)
	try := func(address, pw string) {
		t.Helper()
		_, err := h.svc.Login(context.Background(), LoginInput{Email: address, Password: pw})
		if !errors.Is(err, ErrInvalidCredentials) || err.Error() != ErrInvalidCredentials.Error() {
			t.Fatalf("%v, want the wrong-password answer", err)
		}
	}
	noPassword := refusedsignin.PasswordNoLocalPassword

	nobody := "nobody-" + uniqueSuffix() + "@lock.example"
	try("  "+nobody, wrongPassword)
	expectRefusals(t, rec.take(), refusal{nobody, noPassword})

	google := h.account()
	h.exec(`UPDATE users SET auth_provider = 'google', password_hash = NULL WHERE id = $1`, google.ID().String())
	try(google.Email(), wrongPassword)
	expectRefusals(t, rec.take(), refusal{google.Email(), noPassword})

	notSet := h.account()
	h.exec(`UPDATE users SET password_hash = NULL WHERE id = $1`, notSet.ID().String())
	try(notSet.Email(), wrongPassword)
	expectRefusals(t, rec.take(), refusal{notSet.Email(), noPassword})

	local := h.account()
	try(local.Email(), wrongPassword)
	h.exec(`UPDATE users SET locked_until = now() + interval '10 minutes' WHERE id = $1`, local.ID().String())
	try(local.Email(), rightPassword)
	expectRefusals(t, rec.take())
}

// Scenarios 13 and 14: with the real recorder a refused try runs the
// statements it ran before, and none of the record's.
func TestRefusedSignIn_SameStatements_DB(t *testing.T) {
	h := newLockoutHarness(t)
	nobody := "nobody-" + uniqueSuffix() + "@lock.example"
	try := func() []string {
		t.Helper()
		h.statements.take()
		if _, err := h.svc.Login(context.Background(), LoginInput{Email: nobody, Password: wrongPassword}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		return h.statements.take()
	}
	before := try()
	service := refusedapp.NewService(postgres.NewRefusedSignInRepository(&postgres.DB{DB: h.db}), []byte("test-key"), nil)
	h.svc.SetRefusedSignInRecorder(service)
	after := try()
	// An unknown address runs the lookup and the counting of a known one:
	// the lookup, the standing, the transaction and its two counts.
	if len(before) != 5 || !reflect.DeepEqual(before, after) {
		t.Fatalf("statements before %q, after %q", before, after)
	}

	// Scenario 12: a stop writes what waits, and a new process with the same
	// secret finds it.
	service.Flush(context.Background())
	again := refusedapp.NewService(postgres.NewRefusedSignInRepository(&postgres.DB{DB: h.db}), []byte("test-key"), nil)
	got, _, err := again.ForAddress(context.Background(), nobody)
	if err != nil || len(got) != 1 || got[0].Tries != 1 || got[0].Reason != refusedsignin.PasswordNoLocalPassword {
		t.Fatalf("after a restart: %+v %v", got, err)
	}
}

type lapsedDomain string

func (l lapsedDomain) IsLapsedSSODomain(_ context.Context, domain string) (bool, error) {
	return domain == string(l), nil
}

// Scenario 4: "Forgot password" that sends no link.
func TestRefusedSignIn_ForgotPassword_DB(t *testing.T) {
	h := newLockoutHarness(t)
	rec := &refusals{}
	h.svc.SetRefusedSignInRecorder(rec)
	h.svc.SetManagedSignIn(postgres.NewUserRepository(&postgres.DB{DB: h.db}), nil)
	h.svc.SetLapsedDomainChecker(lapsedDomain("lapsed.example"))
	ctx := context.Background()
	ask := func(in ForgotPasswordInput) string {
		t.Helper()
		res, err := h.svc.ForgotPassword(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return res.Token
	}
	noLink := func(address string, want refusedsignin.Reason) {
		t.Helper()
		if ask(ForgotPasswordInput{Email: address}) != "" {
			t.Fatal("a link was made")
		}
		expectRefusals(t, rec.take(), refusal{address, want})
	}

	noLink("nobody-"+uniqueSuffix()+"@lock.example", refusedsignin.ResetNoAccount)

	google := h.account()
	h.exec(`UPDATE users SET auth_provider = 'google', password_hash = NULL WHERE id = $1`, google.ID().String())
	noLink(google.Email(), refusedsignin.ResetOtherSignIn)
	// An administrator who asks is told on the spot.
	if ask(ForgotPasswordInput{Email: google.Email(), ByAdministrator: true}) != "" {
		t.Fatal("a link was made")
	}
	expectRefusals(t, rec.take())

	managed := h.account()
	h.exec(`UPDATE users SET password_hash = NULL, sso_signed_in_at = now() WHERE id = $1`, managed.ID().String())
	noLink(managed.Email(), refusedsignin.ResetOtherSignIn)

	lapsed := h.account()
	address := "lapsed-" + uniqueSuffix() + "@lapsed.example"
	h.exec(`UPDATE users SET email = $2 WHERE id = $1`, lapsed.ID().String(), address)
	noLink(address, refusedsignin.ResetDomainLapsed)

	if ask(ForgotPasswordInput{Email: h.account().Email()}) == "" {
		t.Fatal("no link for an account with a password")
	}
	expectRefusals(t, rec.take())
}

// noAccounts has no account for any address.
type noAccounts struct{ *fakeUserRepo }

func (noAccounts) GetByEmail(_ context.Context, email string) (*userdom.User, error) {
	return nil, userdom.NotFoundByEmailError(email)
}

// Scenario 3: a refused social sign-in. The answer stays the one it was.
func TestRefusedSignIn_Social(t *testing.T) {
	rec := &refusals{}
	refuse := func(svc *OAuthService, provider OAuthProvider, info OAuthUserInfo, answer error, want ...refusal) {
		t.Helper()
		svc.SetRefusedSignInRecorder(rec)
		if _, err := svc.signIn(context.Background(), &info, provider, ""); !errors.Is(err, answer) {
			t.Fatalf("%v, want %v", err, answer)
		}
		expectRefusals(t, rec.take(), want...)
	}

	closed := newSocialSvc(&fakeUserRepo{}, signupdom.Policy{Mode: signupdom.ModeAdminOnly})
	closed.userRepo = noAccounts{&fakeUserRepo{}}
	closed.SetSignupDomainPolicy(nil)
	refuse(closed, OAuthProviderGoogle, OAuthUserInfo{Email: "New@gmail.com", Issuer: googleIssuer, Subject: "g-new"}, ErrSignupNotAvailable,
		refusal{"new@gmail.com", refusedsignin.SocialSignUpClosed})

	google, err := userdom.NewOAuthUser("v@example.com", "V", "", userdom.AuthProviderGoogle)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := newOAuthSvcWithUser(google)
	refuse(other, OAuthProviderGitHub, OAuthUserInfo{Email: "v@example.com"}, ErrOAuthAccountExists,
		refusal{"v@example.com", refusedsignin.SocialOtherSignIn})

	for _, c := range []struct {
		err  error
		want refusedsignin.Reason
	}{
		{ErrSignupSSORequired, refusedsignin.SocialUseOrganization},
		{ErrOAuthUseOrgSSO, refusedsignin.SocialUseOrganization},
		{ErrEmailNotAuthoritative, refusedsignin.SocialAddressUnproven},
		{&PendingLinkError{}, refusedsignin.SocialOtherSignIn},
		{shared.ErrInternal, ""},
	} {
		if got := socialRefusal(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

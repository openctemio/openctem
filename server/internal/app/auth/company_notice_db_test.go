package auth

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// endsAfterWrite ends the request right after a write, as a closed browser
// does.
type endsAfterWrite struct {
	mfa.CompanyRepository
	end func()
}

func (r endsAfterWrite) CreateProofCode(ctx context.Context, c *mfa.ProofCode) error {
	defer r.end()
	return r.CompanyRepository.CreateProofCode(ctx, c)
}

func (r endsAfterWrite) ActivateForOrganization(ctx context.Context, userID, tenantID shared.ID, pending string, step int64, codes []string) (bool, error) {
	defer r.end()
	return r.CompanyRepository.ActivateForOrganization(ctx, userID, tenantID, pending, step, codes)
}

func (r endsAfterWrite) AddFactorOrganization(ctx context.Context, userID, tenantID shared.ID) error {
	defer r.end()
	return r.CompanyRepository.AddFactorOrganization(ctx, userID, tenantID)
}

func (r endsAfterWrite) ReplaceActiveForOrganizations(ctx context.Context, userID shared.ID, pending string, step int64, codes []string) (bool, error) {
	defer r.end()
	return r.CompanyRepository.ReplaceActiveForOrganizations(ctx, userID, pending, step, codes)
}

// liveOwners, liveNotices and liveMail do nothing for a request that has
// ended, as the database and the mail relay do.
type liveOwners []ssochange.OwnerContact

func (o liveOwners) ListActiveOwners(ctx context.Context, _ shared.ID) ([]ssochange.OwnerContact, error) {
	return o, ctx.Err()
}

type liveNotices struct{ passwordNoticeInApp }

func (n *liveNotices) Notify(ctx context.Context, p notificationdom.NotificationParams) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return n.passwordNoticeInApp.Notify(ctx, p)
}

type liveMFAMail struct {
	passwordNoticeMail
	replaced []string
}

func (*liveMFAMail) NotifyMFAEnabled(context.Context, string, string, string) {}

func (m *liveMFAMail) NotifyMFAReplaced(ctx context.Context, email, _, _ string) {
	if ctx.Err() == nil {
		m.replaced = append(m.replaced, email)
	}
}

func TestCompanyNotices_SentAlsoWhenTheRequestEnds(t *testing.T) {
	f := newCompanyFixture(t)
	u, other := f.companyUser(), f.companyUser()
	first := f.org(u, tenantdom.RoleOwner, true)
	second := f.org(u, tenantdom.RoleOwner, true)
	inApp := &liveNotices{}
	mail := &liveMFAMail{}
	f.svc.SetSecurityNotifier(mail)
	f.svc.SetCompanySetupNotices(inApp, liveOwners{
		{UserID: u.ID(), Email: u.Email()}, {UserID: other.ID(), Email: other.Email()},
	})

	// Each act runs on a request that ends as soon as its write is stored.
	repo := f.svc.companyFactors
	act := func() {
		ctx, end := context.WithCancel(context.Background())
		t.Cleanup(end)
		f.ctx = ctx
		f.svc.companyFactors = endsAfterWrite{CompanyRepository: repo, end: end}
		inApp.got = nil
	}
	over := func() {
		f.ctx = context.Background()
		f.svc.companyFactors = repo
	}
	toldOther := func(name, code string) {
		t.Helper()
		n := 0
		for _, p := range inApp.got {
			if p.Message != nil && p.Message.Code == code && p.AudienceID != nil && *p.AudienceID == other.ID() {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: the other owner got %d notices, want 1", name, n)
		}
	}

	s := f.session(u, first.ID(), 0)
	code, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	setup, err := f.begin(u, s, SetupProof{EmailCode: code})
	if err != nil {
		t.Fatal(err)
	}
	totpCode := f.totpNow(u, setup.Secret)
	act()
	if _, err := f.enable(u, s, setup.SetupToken, totpCode); err != nil {
		t.Fatalf("enable: %v", err)
	}
	over()
	toldOther("set up", "mfa.company_setup")

	s2 := f.session(u, second.ID(), 0)
	code, err = f.send(u, s2)
	if err != nil {
		t.Fatal(err)
	}
	totpCode = f.totpNow(u, setup.Secret)
	act()
	rc, activated, err := f.svc.EnableMFAWithProof(f.ctx, f.actx(u, s2), u.ID().String(), s2.ID().String(),
		SetupProof{EmailCode: code}, "", totpCode)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if !activated || len(rc) != 0 {
		t.Errorf("add: activated %v with %d recovery codes, want activated and none", activated, len(rc))
	}
	over()
	toldOther("added to another organization", "mfa.company_setup")

	s3 := f.session(u, first.ID(), 0)
	code, err = f.send(u, s3)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := f.svc.BeginMFAReplacementWithProof(f.ctx, f.actx(u, s3), u.ID().String(), s3.ID().String(),
		SetupProof{EmailCode: code}, f.totpNow(u, setup.Secret), "")
	if err != nil {
		t.Fatal(err)
	}
	totpCode = f.totpNow(u, replacement.Secret)
	act()
	if _, err := f.svc.ConfirmMFAReplacementWithProof(f.ctx, f.actx(u, s3), u.ID().String(), s3.ID().String(),
		replacement.SetupToken, totpCode); err != nil {
		t.Fatalf("replace: %v", err)
	}
	over()
	if len(mail.replaced) != 1 {
		t.Errorf("replaced: the person got %d mails, want 1", len(mail.replaced))
	}

	act()
	if _, _, err := f.svc.IssueSetupCode(f.ctx, f.actx(u, s), shared.NewID(), u.ID(), first.ID()); err != nil {
		t.Fatalf("issue: %v", err)
	}
	over()
	toldOther("setup code", "mfa.setup_code_issued")
}

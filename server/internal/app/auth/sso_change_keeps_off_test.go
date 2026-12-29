package auth

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// waitingChanges keeps the last proposal and what its approval writes.
type waitingChanges struct {
	ssochange.Repository
	change *ssochange.Change
	write  ssochange.LiveWrite
}

func (r *waitingChanges) Create(_ context.Context, c *ssochange.Change) error {
	r.change = c
	return nil
}
func (r *waitingChanges) Get(context.Context, shared.ID, shared.ID) (*ssochange.Change, error) {
	return r.change, nil
}
func (r *waitingChanges) Approve(_ context.Context, _, _, _ shared.ID, w ssochange.LiveWrite) error {
	r.write = w
	return nil
}

type oneOwner struct{}

func (oneOwner) OwnerPresence(context.Context, shared.ID) (tenantdom.OwnerPresence, error) {
	return tenantdom.OwnerPresence{Any: true, Active: true}, nil
}
func (oneOwner) ListActiveOwners(context.Context, shared.ID) ([]ssochange.OwnerContact, error) {
	return nil, nil
}
func (oneOwner) IsActiveOwner(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil }

// storedProvider answers a copy, as a database does.
type storedProvider struct {
	identityproviderdom.Repository
	ip *identityproviderdom.IdentityProvider
}

func (r storedProvider) GetByID(context.Context, string, string) (*identityproviderdom.IdentityProvider, error) {
	c := *r.ip
	return &c, nil
}

// A form sends whether the connection is on with every change. A proposal that did
// not change that does not turn the connection on again when it is approved after
// the connection was turned off. One that asks to turn it on does.
func TestWaitingChange_LeavesTheConnectionOff(t *testing.T) {
	ctx, org := context.Background(), shared.NewID()
	on := true

	t.Run("OpenID Connect", func(t *testing.T) {
		ip := identityproviderdom.New(shared.NewID().String(), org.String(), identityproviderdom.ProviderOkta, "Okta", "client", "secret")
		ip.SetActive(true)
		sso := &SSOService{ipRepo: storedProvider{ip: ip}, encryptor: crypto.NewNoOpEncryptor(), logger: logger.NewNop()}
		repo := &waitingChanges{}
		svc := &SSOChangeService{repo: repo, sso: sso, owners: oneOwner{}, ttl: time.Hour, now: time.Now, logger: logger.NewNop()}
		approve := func(name string) *identityproviderdom.IdentityProvider {
			t.Helper()
			in := UpdateProviderInput{ID: ip.ID(), TenantID: org.String(), DisplayName: &name, IsActive: &on}
			if _, err := svc.SubmitUpdateProvider(ctx, in, SSOChangeRequester{}); err != nil {
				t.Fatal(err)
			}
			ip.SetActive(false)
			if _, err := svc.Approve(ctx, org, repo.change.ID, shared.NewID()); err != nil {
				t.Fatal(err)
			}
			return repo.write.IdPUpdate
		}
		if got := approve("Renamed"); got.IsActive() || got.DisplayName() != "Renamed" {
			t.Errorf("proposed while it was on: on %v, name %q", got.IsActive(), got.DisplayName())
		}
		if got := approve("Back"); !got.IsActive() { // it is off when this one is proposed
			t.Error("a proposal to turn it on does not")
		}
	})

	t.Run("SAML", func(t *testing.T) {
		saml := newFakeSAMLRepo()
		repo := &waitingChanges{}
		sso := &SSOService{logger: logger.NewNop()}
		svc := &SSOChangeService{repo: repo, sso: sso, saml: NewSAMLService(saml, nil, sso, logger.NewNop()),
			owners: oneOwner{}, ttl: time.Hour, now: time.Now, logger: logger.NewNop()}
		in := samlInput(t)
		in.Enabled = true
		if _, err := svc.saml.UpsertConfig(ctx, org, in); err != nil {
			t.Fatal(err)
		}
		approve := func() bool {
			t.Helper()
			if _, err := svc.SubmitSAML(ctx, org, in, SSOChangeRequester{}); err != nil {
				t.Fatal(err)
			}
			saml.byTenant[org].SetEnabled(false)
			if _, err := svc.Approve(ctx, org, repo.change.ID, shared.NewID()); err != nil {
				t.Fatal(err)
			}
			return repo.write.SAML.Enabled()
		}
		if approve() {
			t.Error("proposed while it was on: turned on again")
		}
		if !approve() {
			t.Error("a proposal to turn it on does not")
		}
	})
}

package auth

// A SAML connection identifies a returning person by a stable subject (a
// persistent NameID, or Entra ID's object id), never by the email address
// alone. Threat: a person at the organization's identity provider whose
// email attribute names another member (an address reassigned after someone
// left, or an attribute the user can edit) must not sign in as that member.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/saml"

	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
)

// newStrictSAMLFixture is the ACS fixture as a connection created or saved
// since stable subjects became required, with an identity store.
func newStrictSAMLFixture(t *testing.T) *samlACSFixture {
	t.Helper()
	f := newSAMLACSFixture(t)
	f.repo.byTenant[f.tenant.ID()].WithLegacyEmailMatch(false)
	f.svc.sso.SetIdentityRepo(newMemIdentities())
	return f
}

func withNameIDFormat(format, value string) func(*saml.IdpAuthnRequest) {
	return func(a *saml.IdpAuthnRequest) {
		a.Assertion.Subject.NameID.Format = format
		a.Assertion.Subject.NameID.Value = value
	}
}

// The SP metadata the administrator imports asks for a persistent NameID.
func TestSAMLSPMetadataAsksPersistentNameID(t *testing.T) {
	f := newSAMLACSFixture(t)
	md := f.svc.baseServiceProvider(f.key, samlACSBase).Metadata()
	if got := md.SPSSODescriptors[0].NameIDFormats; len(got) != 1 || got[0] != saml.PersistentNameIDFormat {
		t.Fatalf("SP metadata NameID formats = %v, want [persistent]", got)
	}
	doc, err := f.svc.Metadata(context.Background(), f.key, samlACSBase)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(doc, string(saml.PersistentNameIDFormat)) || strings.Contains(doc, string(saml.EmailAddressNameIDFormat)) {
		t.Fatalf("published metadata must ask for persistent, never emailAddress:\n%s", doc)
	}
}

// The AuthnRequest names no NameID format: the identity provider uses the
// one its application is configured with (never asked for the email).
func TestSAMLAuthnRequestHasNoNameIDFormat(t *testing.T) {
	f := newSAMLACSFixture(t)
	authn, _ := f.respond(t, false, time.Now(), nil)
	if p := authn.Request.NameIDPolicy; p != nil && p.Format != nil && *p.Format != "" {
		t.Fatalf("AuthnRequest NameIDPolicy Format = %q, want none", *p.Format)
	}
	if strings.Contains(string(authn.RequestBuffer), "emailAddress") {
		t.Fatal("AuthnRequest still asks for an email NameID")
	}
}

// A new connection refuses a valid, signed assertion without a stable
// subject, before any account is looked up.
func TestSAMLACS_NewConnectionRefusesAssertionWithoutStableSubject(t *testing.T) {
	for name, format := range map[string]string{
		"emailAddress": string(saml.EmailAddressNameIDFormat),
		"transient":    string(saml.TransientNameIDFormat),
		"unspecified":  string(saml.UnspecifiedNameIDFormat),
	} {
		t.Run(name, func(t *testing.T) {
			f := newStrictSAMLFixture(t)
			_, resp := f.respond(t, false, time.Now(), withNameIDFormat(format, "owner@acme.com"))
			if err := f.post(resp); !errors.Is(err, ErrSAMLNoStableSubject) {
				t.Fatalf("got %v, want ErrSAMLNoStableSubject", err)
			}
		})
	}
}

// A persistent NameID passes the rule and reaches the account checks (here
// the password-account guard, which proves the assertion was accepted).
func TestSAMLACS_NewConnectionAcceptsPersistentNameID(t *testing.T) {
	f := newStrictSAMLFixture(t)
	_, resp := f.respond(t, false, time.Now(), withNameIDFormat(string(saml.PersistentNameIDFormat), "nid-owner"))
	if err := f.post(resp); !errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("got %v, want the account checks after an accepted assertion", err)
	}
}

// A connection that existed before the upgrade reads legacy_email_match
// false (the migration default), so it refuses an email NameID too: no
// email-matching grace period.
func TestSAMLACS_PreUpgradeConnectionRefusesEmailNameID(t *testing.T) {
	f := newSAMLACSFixture(t)
	f.repo.byTenant[f.tenant.ID()].WithLegacyEmailMatch(false) // as the migration leaves it
	_, resp := f.respond(t, false, time.Now(), nil)
	if err := f.post(resp); !errors.Is(err, ErrSAMLNoStableSubject) {
		t.Fatalf("a pre-upgrade connection accepted an email NameID: %v", err)
	}
}

// samlMember adds a password-less member of tn with email.
func samlMember(t *testing.T, users *cbUserRepo, members *cbMembers, tn *tenantdom.Tenant, email string, role tenantdom.Role) *userdom.User {
	t.Helper()
	u, err := userdom.New(email, "Member")
	if err != nil {
		t.Fatal(err)
	}
	users.byEmail[email] = u
	m, _ := tenantdom.NewMembership(u.ID(), tn.ID(), role, nil)
	members.created[u.ID().String()] = m
	return u
}

// An older connection: alice has a stable
// subject bound; an assertion naming the alice's email without one, or with
// another subject, is refused and binds nothing.
func TestSAMLLogin_EmailNeverOpensAnAccountWithAStableSubject(t *testing.T) {
	svc, users, members, ids := samlHarness(t, map[string]bool{"corp.com": true})
	tn := samlTenant(t, "acme")
	alice := samlMember(t, users, members, tn, "admin@corp.com", tenantdom.RoleAdmin)
	ident, _ := useridentity.New(alice.ID(), samlKey(tn, "nid-alice"))
	if err := ids.Create(context.Background(), ident); err != nil {
		t.Fatal(err)
	}

	if res, err := svc.completeFederatedLogin(context.Background(), tn, "admin@corp.com", "Other Person", "viewer", true,
		federatedBinding{}, useridentity.Key{}, ""); !errors.Is(err, ErrFederatedIdentityConflict) || res != nil {
		t.Fatalf("email-only assertion for a bound account: res=%v err=%v, want ErrFederatedIdentityConflict", res, err)
	}
	if res, err := svc.completeFederatedLogin(context.Background(), tn, "admin@corp.com", "Other Person", "viewer", true,
		federatedBinding{}, samlKey(tn, "nid-other"), ""); !errors.Is(err, ErrFederatedIdentityConflict) || res != nil {
		t.Fatalf("other subject for a bound account: res=%v err=%v, want ErrFederatedIdentityConflict", res, err)
	}
	if keys := ids.keysOf(alice.ID()); len(keys) != 1 || keys[0].Subject != "nid-alice" {
		t.Fatalf("the refused attempts changed the bindings: %+v", keys)
	}
	// The alice's own subject still signs in.
	if _, err := svc.completeFederatedLogin(context.Background(), tn, "admin@corp.com", "Admin", "viewer", true,
		federatedBinding{}, samlKey(tn, "nid-alice"), ""); err != nil {
		t.Fatalf("the bound subject was refused: %v", err)
	}
}

// Upgrade path: an existing member with no subject bound signs in by email
// on an older connection; the first sign-in with a persistent NameID records
// it; from then on the email alone no longer opens the account.
func TestSAMLLogin_ExistingMemberBindsOnFirstStableSignIn(t *testing.T) {
	svc, users, members, ids := samlHarness(t, map[string]bool{"corp.com": true})
	tn := samlTenant(t, "acme")
	u := samlMember(t, users, members, tn, "person@corp.com", tenantdom.RoleMember)
	ctx := context.Background()

	if _, err := svc.completeFederatedLogin(ctx, tn, "person@corp.com", "P", "viewer", true, federatedBinding{}, useridentity.Key{}, ""); err != nil {
		t.Fatalf("older connection, unbound member: %v", err)
	}
	if len(ids.keysOf(u.ID())) != 0 {
		t.Fatal("an email-only sign-in bound a subject")
	}
	if _, err := svc.completeFederatedLogin(ctx, tn, "person@corp.com", "P", "viewer", true, federatedBinding{}, samlKey(tn, "nid-1"), ""); err != nil {
		t.Fatalf("first sign-in with a persistent NameID: %v", err)
	}
	if keys := ids.keysOf(u.ID()); len(keys) != 1 || keys[0].Subject != "nid-1" {
		t.Fatalf("subject not recorded: %+v", keys)
	}
	if _, err := svc.completeFederatedLogin(ctx, tn, "person@corp.com", "P", "viewer", true, federatedBinding{}, useridentity.Key{}, ""); !errors.Is(err, ErrFederatedIdentityConflict) {
		t.Fatalf("email-only sign-in after the subject was recorded: %v", err)
	}
}

// A subject is trusted only in the organization whose certificate signed it.
func TestSAMLLogin_ScopedKeyRefusedInAnotherOrganization(t *testing.T) {
	svc, _, _, _ := samlHarness(t, map[string]bool{"corp.com": true})
	a, b := samlTenant(t, "org-a"), samlTenant(t, "org-b")
	if _, err := svc.completeFederatedLogin(context.Background(), b, "x@corp.com", "X", "viewer", true,
		federatedBinding{}, samlKey(a, "nid-1"), ""); !errors.Is(err, ErrSSOFederatedNotMember) {
		t.Fatalf("org A's subject presented to org B: %v", err)
	}
}

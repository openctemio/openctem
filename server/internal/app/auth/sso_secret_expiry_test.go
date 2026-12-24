package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeSecretStore struct {
	recs []identityproviderdom.SecretExpiryRecord
}

func (f *fakeSecretStore) ListExpiringSecrets(_ context.Context, until time.Time, after string, limit int) ([]identityproviderdom.SecretExpiryRecord, error) {
	var out []identityproviderdom.SecretExpiryRecord
	for _, r := range f.recs {
		if !r.ExpiresOn.After(until) && r.ID > after && len(out) < limit {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeSecretStore) SetSecretExpiryNotice(_ context.Context, tenantID, id string, days int) error {
	for i := range f.recs {
		if f.recs[i].TenantID == tenantID && f.recs[i].ID == id {
			f.recs[i].NoticeDays = &days
		}
	}
	return nil
}

// Scenario 12: one notice per level, to the owners of that organization only.
func TestSecretExpiry_NoticeOncePerLevel(t *testing.T) {
	ctx := context.Background()
	acme, _ := tenantdom.NewTenant("Acme", "acme", shared.NewID().String())
	other := shared.NewID()
	day := time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC)
	store := &fakeSecretStore{recs: []identityproviderdom.SecretExpiryRecord{
		{ID: "a", TenantID: acme.ID().String(), Provider: identityproviderdom.ProviderEntraID, Name: "Contoso", ExpiresOn: day},
		{ID: "b", TenantID: other.String(), Provider: identityproviderdom.ProviderOkta, Name: "Other", ExpiresOn: day.AddDate(1, 0, 0)},
	}}
	owner := shared.NewID()
	inApp, mail := &capturedInApp{}, &capturedCertMail{}
	svc := &SSOService{tenantRepo: testTenants{cbTenantRepo{t: acme}}, logger: logger.NewNop()}
	svc.SetSecretExpiryAlerts(store, fakeCertOwners{
		acme.ID(): {{UserID: owner, Email: "owner@acme.example.com"}},
		other:     {{UserID: shared.NewID(), Email: "owner@other.example.com"}},
	}, inApp)
	svc.SetSecretExpiryMailer(mail)

	for _, step := range []struct {
		at    time.Time
		sent  int
		code  string
		title string
	}{
		{day.AddDate(0, 0, -31), 0, "", ""},
		{day.AddDate(0, 0, -29), 1, "sso.secret_expiring", "in 30 days"},
		{day.AddDate(0, 0, -29).Add(6 * time.Hour), 0, "", ""},
		{day.AddDate(0, 0, -7), 1, "sso.secret_expiring", "in 7 days"},
		{day.AddDate(0, 0, -1), 1, "sso.secret_expiring", "in 1 day"},
		{day.Add(12 * time.Hour), 0, "", ""}, // it still works on its last day
		{day.AddDate(0, 0, 1), 1, "sso.secret_expired", "secret expired"},
		{day.AddDate(0, 1, 0), 0, "", ""},
	} {
		before := len(inApp.got)
		n, err := svc.SweepSecretExpiry(ctx, step.at)
		if err != nil || n != step.sent || len(inApp.got)-before != step.sent {
			t.Fatalf("%s: n=%d, notices=%d, err=%v, want %d", step.at, n, len(inApp.got)-before, err, step.sent)
		}
		if step.sent == 0 {
			continue
		}
		got := inApp.got[len(inApp.got)-1]
		if got.TenantID != acme.ID() || *got.AudienceID != owner {
			t.Fatalf("%s: told %s in %s", step.at, got.AudienceID, got.TenantID)
		}
		if got.Message == nil || got.Message.Code != step.code || !strings.Contains(got.Title, step.title) {
			t.Fatalf("%s: message %+v, title %q", step.at, got.Message, got.Title)
		}
	}
	if len(mail.to) != 4 {
		t.Fatalf("e-mails: %v", mail.to)
	}
	for _, to := range mail.to {
		if to != "owner@acme.example.com" {
			t.Fatalf("another organization's owner was told: %v", mail.to)
		}
	}
}

// Scenario 13: a new secret forgets the old day; a wrong day is refused; and
// an unrelated change keeps it.
func TestSecretExpiry_FollowsItsSecret(t *testing.T) {
	svc := &SSOService{encryptor: crypto.NewNoOpEncryptor(), logger: logger.NewNop()}
	tenantID := shared.NewID().String()
	in := CreateProviderInput{TenantID: tenantID, Provider: "okta", DisplayName: "Okta", ClientID: "c", ClientSecret: "s",
		TenantIdentifier: "https://example.okta.com", ClientSecretExpiresOn: "2027-03-31"}
	ip, err := svc.BuildProvider(in)
	if err != nil {
		t.Fatal(err)
	}
	svc.ipRepo = &fakeProviderByID{ip: ip}
	stored := ""
	ptr := func(s string) *string { return &s }
	for _, step := range []struct {
		name string
		in   UpdateProviderInput
		want string
	}{
		{"unrelated change", UpdateProviderInput{DisplayName: ptr("New")}, "2027-03-31"},
		{"empty secret field", UpdateProviderInput{ClientSecret: ptr("")}, "2027-03-31"},
		{"new secret and day", UpdateProviderInput{ClientSecret: ptr("s2"), ClientSecretExpiresOn: ptr("2028-01-01")}, "2028-01-01"},
		{"new secret only", UpdateProviderInput{ClientSecret: ptr("s3")}, ""},
		{"day only", UpdateProviderInput{ClientSecretExpiresOn: ptr("2029-02-28")}, "2029-02-28"},
		{"cleared", UpdateProviderInput{ClientSecretExpiresOn: ptr("")}, ""},
	} {
		step.in.ID, step.in.TenantID = ip.ID(), tenantID
		got, uerr := svc.BuildProviderUpdate(context.Background(), step.in)
		if uerr != nil {
			t.Fatalf("%s: %v", step.name, uerr)
		}
		// An empty secret field never erases the stored secret.
		keep := "s"
		if step.in.ClientSecret != nil && *step.in.ClientSecret != "" {
			keep = *step.in.ClientSecret
		} else if stored != "" {
			keep = stored
		}
		if stored = got.ClientSecretEncrypted(); stored != keep {
			t.Fatalf("%s: stored secret %q, want %q", step.name, stored, keep)
		}
		day := ""
		if d := got.ClientSecretExpiresOn(); d != nil {
			day = d.Format(time.DateOnly)
		}
		if day != step.want {
			t.Fatalf("%s: day %q, want %q", step.name, day, step.want)
		}
	}
	for _, bad := range []string{"31/03/2027", "2027-02-30", "soon", "0001-01-01", "2027-03-31T00:00:00Z"} {
		in.ClientSecretExpiresOn = bad
		if _, berr := svc.BuildProvider(in); !errors.Is(berr, ErrSecretExpiryInvalid) {
			t.Errorf("%q: %v", bad, berr)
		}
	}
}

package auth

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// What an owner is told, and what a connection stores, before the
// organization's sign-in is turned on
// (server/docs/specs/organization-sign-in-own-provider.md).

type admissionsDomains struct {
	fakeDomainJIT
	rows    []*verifieddomain.VerifiedDomain
	listErr error
}

func (f *admissionsDomains) List(context.Context, shared.ID) ([]*verifieddomain.VerifiedDomain, error) {
	return f.rows, f.listErr
}

type admissionsTenants struct {
	tenantdom.Repository
	t *tenantdom.Tenant
}

func (f admissionsTenants) GetByID(context.Context, shared.ID) (*tenantdom.Tenant, error) {
	return f.t, nil
}

func admissions(t *testing.T, tn *tenantdom.Tenant, rows map[string]verifieddomain.Status) (*SSOService, *admissionsDomains) {
	t.Helper()
	d := &admissionsDomains{fakeDomainJIT: fakeDomainJIT{fakeDomainVerifier: fakeDomainVerifier{verified: map[string]bool{}},
		on: map[string]bool{}, role: map[string]string{}}}
	for domain, status := range rows {
		vd, err := verifieddomain.New(shared.NewID(), tn.ID(), domain, "token")
		if err != nil {
			t.Fatal(err)
		}
		if status == verifieddomain.StatusVerified {
			vd = verifieddomain.Reconstruct(vd.ID(), tn.ID(), domain, "token", status, nil, nil, vd.CreatedAt(), vd.UpdatedAt())
			d.verified[domain] = true
		}
		d.rows = append(d.rows, vd)
		d.on[domain] = true
	}
	return &SSOService{logger: logger.NewNop(), tenantRepo: admissionsTenants{t: tn}, domainVerifier: d}, d
}

func TestAdmissions_NewPeople(t *testing.T) {
	ctx := context.Background()
	verified, pending := verifieddomain.StatusVerified, verifieddomain.StatusPending
	rows := map[string]verifieddomain.Status{"corp.example": verified, "lab.example": verified, "other.example": pending}
	check := func(t *testing.T, s *SSOService, tn *tenantdom.Tenant, replaced *ssodraft.Replaced, hd string, want []string, wantRole string) {
		t.Helper()
		domains, role, err := s.NewPeople(ctx, tn.ID(), replaced, hd)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(domains, want) || role != wantRole {
			t.Fatalf("got %v %q, want %v %q", domains, role, want, wantRole)
		}
	}
	t.Run("proved domains only, as viewers", func(t *testing.T) {
		tn := jitTenant(t)
		s, _ := admissions(t, tn, rows)
		check(t, s, tn, nil, "", []string{"corp.example", "lab.example"}, "viewer")
	})
	t.Run("a workspace names its own domain only", func(t *testing.T) {
		tn := jitTenant(t)
		s, _ := admissions(t, tn, rows)
		check(t, s, tn, nil, "Corp.Example", []string{"corp.example"}, "viewer")
		check(t, s, tn, nil, "else.example", nil, "")
	})
	t.Run("the organization's own list narrows", func(t *testing.T) {
		tn := jitTenant(t, "lab.example")
		s, _ := admissions(t, tn, rows)
		check(t, s, tn, nil, "", []string{"lab.example"}, "viewer")
	})
	t.Run("a domain that admits no newcomers is left out", func(t *testing.T) {
		tn := jitTenant(t)
		s, d := admissions(t, tn, rows)
		d.on["corp.example"] = false
		check(t, s, tn, nil, "", []string{"lab.example"}, "viewer")
	})
	t.Run("the widest domain role is the one said", func(t *testing.T) {
		tn := jitTenant(t)
		s, d := admissions(t, tn, rows)
		d.role["lab.example"] = "member"
		check(t, s, tn, nil, "", []string{"corp.example", "lab.example"}, "member")
	})
	t.Run("a replaced connection keeps its own values", func(t *testing.T) {
		tn := jitTenant(t)
		s, _ := admissions(t, tn, rows)
		check(t, s, tn, &ssodraft.Replaced{AutoProvision: false, Role: "member"}, "", nil, "")
		check(t, s, tn, &ssodraft.Replaced{AutoProvision: true, Role: "fixer", Domains: []string{"lab.example"}}, "",
			[]string{"lab.example"}, "fixer")
	})
	t.Run("nothing to check against admits nobody", func(t *testing.T) {
		tn := jitTenant(t)
		s, _ := admissions(t, tn, rows)
		s.domainVerifier = nil
		check(t, s, tn, nil, "", nil, "")
	})
	t.Run("a lookup error is an error", func(t *testing.T) {
		tn := jitTenant(t)
		s, d := admissions(t, tn, rows)
		d.listErr = errors.New("db down")
		if _, _, err := s.NewPeople(ctx, tn.ID(), nil, ""); err == nil {
			t.Fatal("a failed lookup must not read as nobody new")
		}
	})
}

func TestAdmissions_SameWorkspace(t *testing.T) {
	ctx := context.Background()
	tn := jitTenant(t)
	s, d := admissions(t, tn, nil)
	d.verified = map[string]bool{"corp.example": true}
	for name, tc := range map[string]struct {
		domains []string
		hd      string
		want    bool
	}{
		"on the connection's list":     {[]string{"corp.example"}, "corp.example", true},
		"not on the connection's list": {[]string{"corp.example"}, "else.example", false},
		"no list, a proved domain":     {nil, "corp.example", true},
		"no list, an unproved domain":  {nil, "else.example", false},
		"no workspace":                 {nil, "", false},
	} {
		got, err := s.SameWorkspace(ctx, tn.ID(), &ssodraft.Replaced{Domains: tc.domains}, tc.hd)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v %v, want %v", name, got, err, tc.want)
		}
	}
}

type fullLimits struct{ limits.Checker }

func (fullLimits) Check(context.Context, shared.ID, limits.Key, int) error {
	return errors.New("no room")
}

func TestAdmissions_RoomForConnection(t *testing.T) {
	s := &SSOService{logger: logger.NewNop()}
	if err := s.RoomForConnection(context.Background(), shared.NewID()); err != nil {
		t.Fatal(err)
	}
	s.SetLimits(fullLimits{})
	if err := s.RoomForConnection(context.Background(), shared.NewID()); err == nil {
		t.Fatal("the connection limit must refuse")
	}
}

package apikey

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type createRepo struct {
	apikeydom.Repository
	created *apikeydom.APIKey
}

func (r *createRepo) Create(_ context.Context, k *apikeydom.APIKey) error {
	r.created = k
	return nil
}

type heldPerms struct {
	all  bool
	held []string
}

func (h heldPerms) HeldPermissions(context.Context, shared.ID, shared.ID) (bool, []string, error) {
	return h.all, h.held, nil
}

func importInput(tenantID, accountID shared.ID) CreateInput {
	return CreateInput{
		TenantID: tenantID.String(), UserID: accountID.String(), Name: "ci import",
		ExpiresInDays: 90, Access: "import", ForServiceAccount: true, CallerIsAdmin: true,
		CallerHolds: func(string) bool { return true },
	}
}

func TestImportScopesAreRealPermissions(t *testing.T) {
	for _, s := range apikeydom.ImportScopes() {
		if _, ok := permission.ParsePermission(s); !ok {
			t.Errorf("import scope %q is not a permission", s)
		}
	}
}

func TestCreate_ImportKey(t *testing.T) {
	ctx := context.Background()
	tid, account, group := shared.NewID(), shared.NewID(), shared.NewID()
	newSvc := func() (*Service, *createRepo) {
		repo := &createRepo{}
		s := NewService(repo, "pepper", logger.NewNop())
		s.SetHolderPermissions(heldPerms{held: apikeydom.ImportScopes()})
		s.SetImportGroupChecker(func(_ context.Context, tenantID, groupID shared.ID) (bool, error) {
			return tenantID == tid && groupID == group, nil
		})
		return s, repo
	}

	t.Run("minted with fixed scopes, limits, expiry and a rate limit", func(t *testing.T) {
		s, repo := newSvc()
		in := importInput(tid, account)
		in.ImportAssetGroupID, in.ImportFormat = group.String(), "mapping:scanner-x"
		res, err := s.Create(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		k := repo.created
		if !k.ImportOnly() || k.Access() != apikeydom.AccessImport {
			t.Fatalf("access = %s", k.Access())
		}
		if !slices.Equal(k.Scopes(), apikeydom.ImportScopes()) {
			t.Fatalf("scopes = %v", k.Scopes())
		}
		if k.ImportAssetGroupID() == nil || *k.ImportAssetGroupID() != group || k.ImportFormat() != "mapping:scanner-x" {
			t.Fatalf("limits = %v %q", k.ImportAssetGroupID(), k.ImportFormat())
		}
		if k.ExpiresAt() == nil || k.RateLimit() != DefaultImportRateLimit || res.Plaintext == "" {
			t.Fatalf("expiry %v rate %d", k.ExpiresAt(), k.RateLimit())
		}
	})

	cases := []struct {
		name string
		edit func(*CreateInput)
		want error
	}{
		{"a person's own key", func(in *CreateInput) { in.ForServiceAccount = false }, ErrImportKeyServiceAccount},
		{"not an administrator", func(in *CreateInput) { in.CallerIsAdmin = false }, ErrImportKeyAdmin},
		{"scopes sent", func(in *CreateInput) { in.Scopes = []string{"findings:read"} }, ErrImportKeyScopes},
		{"bad format", func(in *CreateInput) { in.ImportFormat = "../etc" }, ErrImportKeyFormat},
		{"group of another organization", func(in *CreateInput) { in.ImportAssetGroupID = shared.NewID().String() }, ErrImportKeyGroup},
		{"limits on a read key", func(in *CreateInput) { in.Access = ""; in.ImportFormat = "ctis"; in.Scopes = []string{"assets:read"} }, ErrImportKeyLimits},
		{"no expiry", func(in *CreateInput) { in.ExpiresInDays = 0 }, ErrExpiryRequired},
		{"more than a year", func(in *CreateInput) { in.ExpiresInDays = MaxExpiresInDays + 1 }, ErrExpiryRequired},
		{"caller lacks a right", func(in *CreateInput) { in.CallerHolds = func(s string) bool { return s != "assets:import" } }, ErrScopeNotHeld},
	}
	for _, c := range cases {
		t.Run("refused: "+c.name, func(t *testing.T) {
			s, repo := newSvc()
			in := importInput(tid, account)
			c.edit(&in)
			if _, err := s.Create(ctx, in); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if repo.created != nil {
				t.Fatal("a refused key was stored")
			}
		})
	}

	t.Run("refused: service account cannot import", func(t *testing.T) {
		s, _ := newSvc()
		s.SetHolderPermissions(heldPerms{held: []string{"findings:read"}})
		if _, err := s.Create(ctx, importInput(tid, account)); !errors.Is(err, ErrImportKeyRole) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("refused: rate limit above the import ceiling", func(t *testing.T) {
		s, _ := newSvc()
		in := importInput(tid, account)
		in.RateLimit = MaxImportRateLimit + 1
		if _, err := s.Create(ctx, in); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("err = %v", err)
		}
	})
}

// An import key never exercises more than the import rights, whatever its
// stored scopes say (a row edited by hand).
func TestAuthenticateWithPermissions_ImportKeyNarrowed(t *testing.T) {
	raw := "oct_" + "importimportimportimportimport12"
	uid := shared.NewID()
	k := apikeydom.Reconstruct(shared.NewID(), shared.NewID(), &uid, "k", "", crypto.HashTokenPeppered(raw, ""), "oct_impo",
		[]string{"findings:write", "assets:write", "assets:import", "findings:read", "team:admin", "settings:write"},
		100, apikeydom.StatusActive, nil, nil, "", 0, nil, time.Now(), time.Now(), nil, nil).
		WithImportAccess(apikeydom.AccessImport, nil, "")
	s := NewService(oneKeyRepo{key: k}, "", logger.NewNop())
	_, perms, err := s.AuthenticateWithPermissions(context.Background(), raw, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(perms)
	want := apikeydom.ImportScopes()
	slices.Sort(want)
	if !slices.Equal(perms, want) {
		t.Fatalf("perms = %v, want %v", perms, want)
	}
}

func TestWithImportAccess_UnknownReadsAsRead(t *testing.T) {
	g := shared.NewID()
	k := apikeydom.NewAPIKey(shared.NewID(), shared.NewID(), "k", "h", "p").WithImportAccess("write", &g, "ctis")
	if k.ImportOnly() || k.Access() != apikeydom.AccessRead || k.ImportAssetGroupID() != nil || k.ImportFormat() != "" {
		t.Fatalf("unknown access must read as a plain read key: %+v", k.Access())
	}
}

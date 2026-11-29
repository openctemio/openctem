package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/secretstore"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The secret store (scan credentials) against a migrated database: every
// read and write is scoped to the tenant that owns the credential. Another
// tenant that knows the credential's id or name can neither read, list,
// count, change, mark used nor delete it, and the same name is free in each
// tenant. Requires DATABASE_URL.
func TestSecretStoreRepository_TenantIsolation(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewSecretStoreRepository(&DB{DB: sqlDB})

	ids := seedTenants(ctx, t, sqlDB, 2)
	a, b := ids[0], ids[1]
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM credentials WHERE tenant_id = $1`, id.String())
			_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
		}
	})

	credA := secretstore.NewCredential(a, "scanner", secretstore.CredentialTypeAPIKey, []byte("ciphertext-a"), nil)
	if err := repo.Create(ctx, credA); err != nil {
		t.Fatalf("create in A: %v", err)
	}
	// The same name in another tenant is its own credential.
	credB := secretstore.NewCredential(b, "scanner", secretstore.CredentialTypeAPIKey, []byte("ciphertext-b"), nil)
	if err := repo.Create(ctx, credB); err != nil {
		t.Fatalf("same name in B: %v", err)
	}

	notFound := func(t *testing.T, what string, err error) {
		t.Helper()
		if !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("%s across tenants: %v, want not found", what, err)
		}
	}

	// Reads.
	_, err := repo.GetByTenantAndID(ctx, b, credA.ID)
	notFound(t, "get by id", err)
	got, err := repo.GetByTenantAndName(ctx, b, "scanner")
	if err != nil || got.ID != credB.ID || string(got.EncryptedData) != "ciphertext-b" {
		t.Fatalf("get by name in B returned %+v, %v; want B's own credential", got, err)
	}
	list, err := repo.List(ctx, secretstore.ListInput{TenantID: b, Page: 1, PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	if list.TotalCount != 1 || len(list.Items) != 1 || list.Items[0].ID != credB.ID {
		t.Fatalf("list in B: total %d, %d items", list.TotalCount, len(list.Items))
	}
	if n, _ := repo.CountByTenant(ctx, b); n != 1 {
		t.Fatalf("count in B = %d, want 1", n)
	}

	// Writes with A's id under tenant B.
	forged := *credA
	forged.TenantID = b
	forged.Name = "taken-over"
	forged.EncryptedData = []byte("attacker")
	notFound(t, "update", repo.Update(ctx, &forged))
	_ = repo.UpdateLastUsedByTenantAndID(ctx, b, credA.ID)
	notFound(t, "delete", repo.DeleteByTenantAndID(ctx, b, credA.ID))

	// A's credential is untouched.
	still, err := repo.GetByTenantAndID(ctx, a, credA.ID)
	if err != nil {
		t.Fatalf("A lost its credential: %v", err)
	}
	if still.Name != "scanner" || string(still.EncryptedData) != "ciphertext-a" || still.LastUsedAt != nil {
		t.Fatalf("A's credential changed from tenant B: name %q data %q last used %v", still.Name, still.EncryptedData, still.LastUsedAt)
	}

	// The owner can still change and delete it.
	still.Name = "scanner-renamed"
	if err := repo.Update(ctx, still); err != nil {
		t.Fatalf("owner update: %v", err)
	}
	if err := repo.DeleteByTenantAndID(ctx, a, credA.ID); err != nil {
		t.Fatalf("owner delete: %v", err)
	}
	if _, err := repo.GetByTenantAndID(ctx, b, credB.ID); err != nil {
		t.Fatalf("B's credential gone after A's delete: %v", err)
	}
}

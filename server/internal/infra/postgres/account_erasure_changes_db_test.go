package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Erasing an account removes the changes AI applications asked or made for
// it, waiting and answered: they hold text about findings. Another member's
// stay.
func TestAccountErasureRemovesConfirmations_DB(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	// The client, the connections and their changes go with the organization.
	tenant := seedTenant(ctx, t, db)
	gone, stays := seedUser(ctx, t, db), seedUser(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	client := shared.NewID().String()
	exec(`INSERT INTO mcp_oauth_clients (id, client_id, kind, tenant_id, name, redirect_uris)
		VALUES ($1, $2, 'organization', $3, 'Desk', '{http://127.0.0.1/cb}')`, client, "c-"+client, tenant.String())
	for _, user := range []shared.ID{gone, stays} {
		grant := shared.NewID().String()
		exec(`INSERT INTO mcp_oauth_grants (id, client_ref, tenant_id, user_id, resource, scopes, expires_at)
			VALUES ($1, $2, $3, $4, 'https://openctem.example/mcp', '{mcp:findings.read}', now() + interval '1 day')`,
			grant, client, tenant.String(), user.String())
		for _, status := range []string{"pending", "used", "denied"} {
			exec(`INSERT INTO mcp_action_confirmations (tenant_id, grant_id, user_id, tool, args_digest, summary, status, expires_at)
				VALUES ($1, $2, $3, 'add_finding_comment', 'd', 'about a finding', $4, now() + interval '5 minutes')`,
				tenant.String(), grant, user.String(), status)
		}
	}
	for _, user := range []shared.ID{gone, stays} {
		exec(`INSERT INTO sign_in_doors (user_id, kind, door_key) VALUES ($1, 'network', '\\x01')`, user.String())
	}
	exec(`INSERT INTO account_deletions (user_id, erase_after, claimed_at) VALUES ($1, now(), now())`, gone.String())
	if err := NewAccountDeletionRepository(db).EraseAccount(ctx, gone, "Erased user"); err != nil {
		t.Fatalf("erase: %v", err)
	}
	for user, want := range map[shared.ID]int{gone: 0, stays: 3} {
		var n int
		if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM mcp_action_confirmations WHERE user_id = $1`, user.String()).Scan(&n); err != nil || n != want {
			t.Errorf("%d left, want %d: %v", n, want, err)
		}
		// Keyed network hashes are erased with the person.
		if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM sign_in_doors WHERE user_id = $1`, user.String()).Scan(&n); err != nil || n != min(want, 1) {
			t.Errorf("%d sign-in rows left, want %d: %v", n, min(want, 1), err)
		}
	}
}

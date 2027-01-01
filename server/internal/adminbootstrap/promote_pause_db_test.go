package adminbootstrap

import (
	"bytes"
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// A pause after wrong passwords is anyone's to cause: the command on the
// server still promotes the account.
func TestPromote_PausedAccount_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "promote_pause", "../../migrations")
	ctx := context.Background()
	const email = "paused.promote@example.com"
	var id string
	if err := db.QueryRowContext(ctx, `INSERT INTO users (email, name, status, email_verified, locked_until)
		VALUES ($1, 'Paused', 'active', true, now() + interval '1 hour') RETURNING id`, email).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_mfa (user_id, secret_encrypted, enabled) VALUES ($1, 'x', true)`, id); err != nil {
		t.Fatal(err)
	}
	if err := Promote(ctx, db, PromoteOptions{Email: email, Role: "ops_admin", Reason: "first operator of this installation",
		Actor: Actor{OSUser: "alice", Hostname: "ops-host-1"}}, &bytes.Buffer{}); err != nil {
		t.Fatalf("promote a paused account: %v", err)
	}
}

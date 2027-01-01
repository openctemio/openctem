package adminbootstrap

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// An authenticator that counts only in some organizations is not a two-step
// sign-in for the console.
func TestPromote_RefusesAnOrganizationOnlyAuthenticator(t *testing.T) {
	db := testdb.PrivateDatabase(t, "promotefactor", "../../migrations")
	id, email := shared.NewID().String(), "owner@example.com"
	for _, q := range []string{
		`INSERT INTO users (id, email, name, status, email_verified, auth_provider) VALUES ('` + id + `', '` + email + `', 'Owner', 'active', TRUE, 'local')`,
		`INSERT INTO user_mfa (user_id, secret_encrypted, enabled, organization_only) VALUES ('` + id + `', 'x', TRUE, TRUE)`,
	} {
		if _, err := db.ExecContext(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	err := Promote(context.Background(), db, PromoteOptions{Email: email, Role: "readonly", Reason: "new on-call person"}, &out)
	if err == nil || !strings.Contains(err.Error(), "no two-step sign-in") {
		t.Fatalf("promote = %v, want refused for no two-step sign-in", err)
	}
}

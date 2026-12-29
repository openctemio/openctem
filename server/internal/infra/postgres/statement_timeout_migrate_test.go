package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/migrate"
)

// An upgrade stops the old server, and the statement it was running goes on in
// PostgreSQL until it ends or hits its limit. A migration that needs that
// table must still be trying then.
func TestMigrationWaitOutlastsTheLongestStatement(t *testing.T) {
	if migrate.DefaultBusyTableWait <= timeoutHeavy {
		t.Fatalf("migrate.DefaultBusyTableWait = %s must be longer than timeoutHeavy = %s", migrate.DefaultBusyTableWait, timeoutHeavy)
	}
}

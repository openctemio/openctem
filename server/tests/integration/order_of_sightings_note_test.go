package integration

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// followedUp records the findings whose reopening was followed up (fresh due
// date and announcement).
type followedUp struct{ ids []shared.ID }

func (f *followedUp) HandleRegressions(_ context.Context, _ shared.ID, reopened []vulnerability.ReopenedFinding, _ string) {
	for _, r := range reopened {
		f.ids = append(f.ids, r.ID)
	}
}

// A timeline note that cannot be written never costs a reopened finding its
// new due date and its announcement.
func TestOrder_ReopenIsFollowedUpWithoutTheNote(t *testing.T) {
	r, k, x := closedRig(t)
	f := &followedUp{}
	r.ing.SetRegressionHandler(f)
	mdb := testdb.OpenMigrator(t)
	ddl := func(q string) {
		t.Helper()
		if _, err := mdb.ExecContext(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	ddl(`CREATE FUNCTION test_refuse_note() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF current_query() LIKE '%Not reopened.%' THEN RAISE EXCEPTION 'the note is refused'; END IF;
			RETURN NULL;
		END $$`)
	t.Cleanup(func() {
		if _, err := mdb.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS test_refuse_note() CASCADE`); err != nil {
			t.Error(err)
		}
	})
	ddl(`CREATE TRIGGER test_refuse_note BEFORE INSERT ON finding_activities FOR EACH STATEMENT EXECUTE FUNCTION test_refuse_note()`)

	r.whole(t, "develop", 2003, "", k, x)
	r.want(t, "the newest pipeline reports it again", "go.back", true)
	if len(f.ids) != 1 {
		t.Errorf("%d reopened findings were followed up, want 1", len(f.ids))
	}
}

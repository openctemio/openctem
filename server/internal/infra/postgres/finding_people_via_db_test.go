package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// The agent label of a triage decision on the finding is the one the history
// shows for the same entry: whether somebody gave the work, and the person's
// name of that time.
func TestFindingPeople_LabelAsInTheHistory_DB(t *testing.T) {
	f := newLabelFixture(t)
	f.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, f.finding.String())
	aiAgent, owner := shared.NewID(), f.owner(aianalysis.OwnerUser)
	decide := func(ctx context.Context) shared.ID {
		t.Helper()
		id := shared.NewID()
		if _, err := f.db.ExecContext(ctx, `INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, source, changes)
			VALUES ($1, $2, $3, 'status_changed', $4, 'user', 'api', '{"old_status":"new","new_status":"confirmed"}')`,
			id.String(), f.tenant.String(), f.finding.String(), f.person.String()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	same := func(what string, id shared.ID, name string, automatic bool) {
		t.Helper()
		people, err := NewFindingRepository(f.db).FindingPeople(context.Background(), f.tenant, []shared.ID{f.finding})
		if err != nil {
			t.Fatal(err)
		}
		triage := people[f.finding].Triage
		if triage == nil || triage.Via == nil || triage.Via.Person == nil {
			t.Fatalf("%s: no label on the finding: %+v", what, triage)
		}
		got, want := *triage.Via, f.read(id)
		if got.Person.Name != name || got.Automatic != automatic {
			t.Errorf("%s: %q, ran by itself %v; want %q, %v", what, got.Person.Name, got.Automatic, name, automatic)
		}
		if *got.Person != *want.Person {
			t.Errorf("%s: person %+v, the history shows %+v", what, *got.Person, *want.Person)
		}
		got.Person, want.Person = nil, nil
		if got != want {
			t.Errorf("%s: %+v, the history shows %+v", what, got, want)
		}
	}
	given := decide(f.run(aiAgent, &f.person, owner))
	same("given", given, "Example Person", false)
	auto := decide(f.run(aiAgent, nil, owner))
	same("ran by itself", auto, "Example Person", true)
	f.rename("Second Name")
	same("renamed since", auto, "Example Person", true)
	f.rename("Third Name")
	same("renamed twice", auto, "Example Person", true)
	same("written after the renames", decide(vialabel.With(context.Background(),
		vialabel.Connected(f.tenant, f.person, "https://assistant.example/client.json", "Desk Assistant"))), "Third Name", false)
}

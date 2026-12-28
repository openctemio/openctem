package postgres

// Who stands behind a built-in AI agent, and names as they were at the time
// (docs/specs/via-person-and-names.md).

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// write adds an entry of f.person under ctx's label.
func (f *labelFixture) write(ctx context.Context) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	if _, err := f.db.ExecContext(ctx, insertActivitySQL, id.String(), f.tenant.String(), f.finding.String(), f.person.String()); err != nil {
		f.t.Fatal(err)
	}
	return id
}

// run is the context of an agent run; by is who gave the work (nil: nobody).
func (f *labelFixture) run(aiAgent shared.ID, by *shared.ID, owners ...aianalysis.OwnerRef) context.Context {
	return aianalysis.WithProvenance(context.Background(), aianalysis.Provenance{
		TenantID: f.tenant, AIAgentID: aiAgent, AIAgentName: "Triage helper", RunID: shared.NewID(), TriggeredBy: by, Accountable: owners})
}

func (f *labelFixture) read(id shared.ID) vialabel.View {
	f.t.Helper()
	got, err := NewViaLabelRepository(f.db).LabelsOf(context.Background(), f.tenant, shared.FindingViewer{Admin: true}, vialabel.RecordFindingActivity, []shared.ID{id})
	if err != nil {
		f.t.Fatal(err)
	}
	return got[id]
}

// labelField is a column of the entry's label ("" when there is no such column).
func (f *labelFixture) labelField(id shared.ID, column string) string {
	f.t.Helper()
	var v sql.NullString
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT to_jsonb(l)->>$2 FROM finding_activities a JOIN via_labels l ON l.id = a.via_id WHERE a.id = $1`,
		id.String(), column).Scan(&v); err != nil {
		f.t.Fatal(err)
	}
	return v.String
}

// shownName is the name the history shows on the entry itself.
func (f *labelFixture) shownName(id shared.ID) string {
	f.t.Helper()
	page, err := NewFindingActivityRepository(f.db).ListByFinding(context.Background(), f.finding, f.tenant, vulnerability.NewFindingActivityFilter(), pagination.New(1, 100))
	if err != nil {
		f.t.Fatal(err)
	}
	for _, a := range page.Data {
		if a.ID() == id {
			return a.ActorName()
		}
	}
	f.t.Fatalf("entry %s is not in the history", id)
	return ""
}

func (f *labelFixture) owner(kind aianalysis.OwnerKind) aianalysis.OwnerRef {
	return aianalysis.OwnerRef{Kind: kind, ID: f.person, Name: "Example Person"}
}

func TestViaPerson_GivenWork(t *testing.T) {
	f := newLabelFixture(t)
	id := f.write(f.run(shared.NewID(), &f.person))
	if v := f.read(id); v.Person == nil || v.Person.ID != f.person || v.Kind != vialabel.KindAIAgent {
		t.Errorf("label %+v, want the person who gave the work", v)
	}
	if got := f.labelField(id, "automatic"); got != "false" {
		t.Errorf("automatic %q, want false", got)
	}
}

func TestViaPerson_RanByItself(t *testing.T) {
	f := newLabelFixture(t)
	aiAgent := shared.NewID()
	own := f.owner(aianalysis.OwnerUser)
	auto, given := f.write(f.run(aiAgent, nil, own)), f.write(f.run(aiAgent, &f.person, own))
	if v := f.read(auto); v.Person == nil || v.Person.ID != f.person {
		t.Errorf("label %+v, want the responsible person", v)
	}
	if got := f.labelField(auto, "automatic"); got != "true" {
		t.Errorf("automatic %q, want true", got)
	}
	if f.labelField(auto, "id") == f.labelField(given, "id") {
		t.Error("work a person gave and work that ran by itself share a label")
	}
}

func TestViaPerson_TeamAnswers(t *testing.T) {
	f := newLabelFixture(t)
	id := f.write(f.run(shared.NewID(), nil, f.owner(aianalysis.OwnerTeam)))
	if v := f.read(id); v.Person != nil || v.FormerMember {
		t.Errorf("label %+v, want no person", v)
	}
	if got := f.labelField(id, "automatic"); got != "true" {
		t.Errorf("automatic %q, want true", got)
	}
}

func (f *labelFixture) rename(name string) {
	f.exec(`UPDATE users SET name = $2 WHERE id = $1`, f.person.String(), name)
}

func TestNameOfTheTime_Rename(t *testing.T) {
	f := newLabelFixture(t)
	first := f.write(f.assistant())
	f.rename("Second Name")
	second := f.write(f.assistant())
	f.rename("Third Name")
	third := f.write(f.assistant())
	for id, want := range map[shared.ID]string{first: "Example Person", second: "Second Name", third: "Third Name"} {
		if got := f.shownName(id); got != want {
			t.Errorf("entry shows %q, want %q", got, want)
		}
		if v := f.read(id); v.Person == nil || v.Person.Name != want {
			t.Errorf("label shows %+v, want %q", v.Person, want)
		}
	}
}

// keptNames counts the former names kept of the person.
func (f *labelFixture) keptNames() int {
	f.t.Helper()
	var n int
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT count(*) FROM user_former_names WHERE user_id = $1`, f.person.String()).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

const erasedLabel = "Erased user"

// erasures are the two ways an account is erased.
var erasures = map[string]func(context.Context, *labelFixture) error{ //nolint:gochecknoglobals // fixed table
	"by the organization": func(ctx context.Context, f *labelFixture) error {
		return NewMemberLifecycleRepository(f.db).ErasePersonalData(ctx, f.tenant, f.person, erasedLabel)
	},
	"own account": func(ctx context.Context, f *labelFixture) error {
		return NewAccountDeletionRepository(f.db).EraseAccount(ctx, f.person, erasedLabel)
	},
}

func (f *labelFixture) offboard() {
	f.exec(`INSERT INTO tenant_members (tenant_id, user_id, role, status, offboarded_at) VALUES ($1, $2, 'member', 'offboarded', now())
		ON CONFLICT (user_id, tenant_id) DO UPDATE SET status = 'offboarded', offboarded_at = now()`, f.tenant.String(), f.person.String())
}

// prepareErasure is what both ways need before they run.
func (f *labelFixture) prepareErasure() {
	f.offboard()
	f.exec(`INSERT INTO account_deletions (user_id, erase_after, claimed_at) VALUES ($1, now(), now())`, f.person.String())
}

func TestNameOfTheTime_Erased(t *testing.T) {
	for way, erase := range erasures {
		t.Run(way, func(t *testing.T) {
			f := newLabelFixture(t)
			id := f.write(f.assistant())
			f.rename("Second Name")
			if f.keptNames() != 1 {
				t.Fatal("the former name is not kept")
			}
			f.prepareErasure()
			if err := erase(context.Background(), f); err != nil {
				t.Fatal(err)
			}
			if n := f.keptNames(); n != 0 {
				t.Errorf("%d former names left", n)
			}
			if got := f.shownName(id); got != erasedLabel {
				t.Errorf("entry shows %q", got)
			}
			if v := f.read(id); v.Name != "Desk Assistant" || (v.Person != nil && v.Person.Name != erasedLabel) {
				t.Errorf("label %+v", v)
			}
		})
	}
}

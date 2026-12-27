package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// A page of rows gets its labels in one read: labeled rows only, with the
// person's name, and never for another organization.
func TestViaLabelReader_LabelsOf(t *testing.T) {
	f := newLabelFixture(t)
	r := NewViaLabelRepository(f.db)
	ctx := context.Background()
	byAssistant, byPerson := shared.NewID(), shared.NewID()
	for id, c := range map[shared.ID]context.Context{byAssistant: f.assistant(), byPerson: ctx} {
		if _, err := f.db.ExecContext(c, insertActivitySQL, id.String(), f.tenant.String(), f.finding.String(), f.person.String()); err != nil {
			t.Fatal(err)
		}
	}
	ids := []shared.ID{byAssistant, byPerson, shared.NewID()}
	got, err := r.LabelsOf(ctx, f.tenant, shared.FindingViewer{Admin: true}, vialabel.RecordFindingActivity, ids)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := got[byAssistant]
	if len(got) != 1 || !ok || v.Name != "Desk Assistant" || v.Publisher != "assistant.example" || !v.Verified || v.Suggested ||
		v.Kind != vialabel.KindConnected || v.Person == nil || v.Person.ID != f.person || v.Person.Name != "Example Person" {
		t.Fatalf("labels %+v", got)
	}
	if got, err := r.LabelsOf(ctx, f.other, shared.FindingViewer{Admin: true}, vialabel.RecordFindingActivity, ids); err != nil || len(got) != 0 {
		t.Errorf("another organization reads %+v, %v", got, err)
	}
	if _, err := r.LabelsOf(ctx, f.tenant, shared.FindingViewer{Admin: true}, vialabel.Record("users"), ids); err == nil {
		t.Error("a table that is not labeled was read")
	}
	if got, err := r.LabelsOf(ctx, f.tenant, shared.FindingViewer{Admin: true}, vialabel.RecordFindingActivity, nil); err != nil || len(got) != 0 {
		t.Errorf("no ids: %+v, %v", got, err)
	}

	// The person's account is deleted: the label stays, without a name.
	f.exec(`DELETE FROM users WHERE id = $1`, f.person.String())
	got, err = r.LabelsOf(ctx, f.tenant, shared.FindingViewer{Admin: true}, vialabel.RecordFindingActivity, ids)
	if err != nil || got[byAssistant].Name != "Desk Assistant" || got[byAssistant].Person != nil || !got[byAssistant].FormerMember {
		t.Errorf("after the account was deleted: %+v, %v", got, err)
	}
}

// Every record kind reads its own table.
func TestViaLabelReader_KnowsEveryLabeledTable(t *testing.T) {
	f := newLabelFixture(t)
	r := NewViaLabelRepository(f.db)
	rows, err := f.db.DB.QueryContext(context.Background(), `SELECT table_name::text FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'via_id'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		n++
		if _, err := r.LabelsOf(context.Background(), f.tenant, shared.FindingViewer{Admin: true}, vialabel.Record(table), []shared.ID{shared.NewID()}); err != nil {
			t.Errorf("%s: %v", table, err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 12 {
		t.Errorf("%d labeled tables", n)
	}
}

// The agents that worked on a finding, last one first; other findings and
// other organizations do not show.
func TestViaLabelReader_Contributors(t *testing.T) {
	f := newLabelFixture(t)
	r := NewViaLabelRepository(f.db)
	ctx := context.Background()
	second := vialabel.With(ctx, vialabel.AIAgent(f.tenant, nil, shared.NewID(), "Triage helper"))
	key := vialabel.With(ctx, vialabel.APIKey(f.tenant, &f.person, shared.NewID().String(), "nightly import"))
	renamed := vialabel.With(ctx, vialabel.Connected(f.tenant, f.person, "https://assistant.example/client.json", "Desk Assistant 1"))
	for _, c := range []context.Context{key, renamed, f.assistant(), f.assistant(), second, ctx} {
		if _, err := f.db.ExecContext(c, `INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, source, created_at)
			VALUES ($1, $2, $3, 'comment_added', $4, 'user', 'api', clock_timestamp())`,
			shared.NewID().String(), f.tenant.String(), f.finding.String(), f.person.String()); err != nil {
			t.Fatal(err)
		}
	}
	admin := shared.FindingViewer{Admin: true}
	all, err := r.ContributorsOf(ctx, f.tenant, admin, []shared.ID{f.finding, shared.NewID()})
	if err != nil || len(all) != 1 {
		t.Fatalf("contributors %+v, %v", all, err)
	}
	got := all[f.finding]
	if len(got) != 2 || got[0].Name != "Triage helper" || got[1].Name != "Desk Assistant" || got[1].Actions != 3 ||
		got[1].Person == nil || !got[1].FirstAt.Before(got[1].LastAt) {
		t.Fatalf("contributors %+v", got)
	}
	if got, err := r.ContributorsOf(ctx, f.other, admin, []shared.ID{f.finding}); err != nil || len(got) != 0 {
		t.Errorf("another organization reads %+v, %v", got, err)
	}
}

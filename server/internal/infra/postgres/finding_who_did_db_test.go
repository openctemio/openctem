package postgres

import (
	"context"
	"strconv"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Who took each step on a finding since it was last reopened.

type whoDid struct {
	*labelFixture
	asset shared.ID
}

func newWhoDid(t *testing.T) *whoDid {
	t.Helper()
	f := newLabelFixture(t)
	w := &whoDid{labelFixture: f}
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT asset_id FROM findings WHERE id = $1`, f.finding.String()).Scan(&w.asset); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, f.finding.String())
	return w
}

// account adds a person; the finding's history may name them.
func (w *whoDid) account(name string) shared.ID {
	w.t.Helper()
	id := shared.NewID()
	w.exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text||'@who.test', $2)`, id.String(), name)
	w.t.Cleanup(func() {
		_, _ = w.db.DB.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id.String())
	})
	return id
}

// entry writes a timeline entry, ago minutes old. actor is nil for none.
func (w *whoDid) entry(activity, actorType string, actor *shared.ID, actorName, changes string, ago int) {
	w.t.Helper()
	var who any
	if actor != nil {
		who = actor.String()
	}
	w.exec(`INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, actor_name, source, changes, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), 'api', $8::jsonb, now() - ($9 || ' minutes')::interval)`,
		shared.NewID().String(), w.tenant.String(), w.finding.String(), activity, who, actorType, actorName, changes, strconv.Itoa(ago))
}

func status(from, to string) string {
	return `{"old_status":"` + from + `","new_status":"` + to + `"}`
}

func (w *whoDid) people() vulnerability.FindingPeople {
	w.t.Helper()
	got, err := NewFindingRepository(w.db).FindingPeopleSteps(context.Background(), w.tenant, []shared.ID{w.finding})
	if err != nil {
		w.t.Fatal(err)
	}
	return got[w.finding]
}

func wantActor(t *testing.T, what string, got vulnerability.FindingActor, kind vulnerability.FindingActorKind, name string) {
	t.Helper()
	if got.Kind != kind || got.Name != name {
		t.Errorf("%s: %s %q, want %s %q", what, got.Kind, got.Name, kind, name)
	}
}

func TestWhoDid_LaterFixReportAndReopen_DB(t *testing.T) {
	w := newWhoDid(t)
	first, second := w.account("First Person"), w.account("Second Person")
	w.entry("status_changed", "user", &first, "First Person", status("new", "confirmed"), 70)
	w.entry("status_changed", "user", &first, "First Person", status("confirmed", "fix_applied"), 60)
	w.entry("status_changed", "user", &second, "Second Person", status("fix_applied", "confirmed"), 50)
	w.entry("status_changed", "user", &second, "Second Person", status("confirmed", "fix_applied"), 40)
	p := w.people()
	if p.FixReported == nil {
		t.Fatal("no fix report")
	}
	wantActor(t, "the later report", p.FixReported.By, vulnerability.ActorPerson, "Second Person")

	// Closed, then reopened: nothing of the round before is current.
	w.entry("status_changed", "user", &first, "First Person", status("fix_applied", "resolved"), 30)
	w.exec(`INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by, approved_by, approved_at, status)
		VALUES ($1, $2, 'accepted', $3, $4, now() - interval '35 minutes', 'approved')`, w.tenant.String(), w.finding.String(), first.String(), second.String())
	w.retest(&first, "manual", "completed", "still_vulnerable", 33)
	w.entry("auto_reopened", "system", nil, "system: rescan", status("resolved", "confirmed"), 20)
	p = w.people()
	if p.FixReported != nil || p.Retest != nil || p.Approval != nil || p.Closed != nil || p.Triage != nil {
		t.Errorf("after the reopen: %+v", p)
	}

	// A step of the new round shows again.
	w.entry("status_changed", "user", &first, "First Person", status("confirmed", "fix_applied"), 10)
	if p = w.people(); p.FixReported == nil || p.FixReported.By.Name != "First Person" {
		t.Errorf("after the reopen and a new report: %+v", p.FixReported)
	}
	w.entry("status_changed", "user", &second, "Second Person", status("in_progress", "false_positive"), 5)
	if p = w.people(); p.Triage == nil || p.Triage.By.Name != "Second Person" {
		t.Errorf("a decision of the new round: %+v", p.Triage)
	}
}

// retest inserts an attempt made ago minutes ago.
func (w *whoDid) retest(by *shared.ID, trigger, state, outcome string, ago int) {
	w.t.Helper()
	var who any
	if by != nil {
		who = by.String()
	}
	w.exec(`INSERT INTO finding_retests (id, tenant_id, finding_id, asset_id, trigger, requested_by, status, outcome, prior_status, template_id, target, deadline_at, created_at, completed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7::varchar, NULLIF($8, ''), 'confirmed', 't', 'x.example.com', now() + interval '1 hour',
			now() - ($9 || ' minutes')::interval, CASE WHEN $7::varchar = 'completed' THEN now() - ($9 || ' minutes')::interval END)`,
		shared.NewID().String(), w.tenant.String(), w.finding.String(), w.asset.String(), trigger, who, state, outcome, strconv.Itoa(ago))
}

func TestWhoDid_LatestRetestAndPendingFirst_DB(t *testing.T) {
	w := newWhoDid(t)
	first, second := w.account("First Person"), w.account("Second Person")
	w.retest(&first, "manual", "completed", "inconclusive", 30)
	w.retest(&second, "manual", "completed", "still_vulnerable", 20)
	w.retest(nil, "auto", "completed", "confirmed_fixed", 10)
	r := w.people().Retest
	if r == nil || r.Pending || r.Outcome != "confirmed_fixed" {
		t.Fatalf("latest: %+v", r)
	}
	wantActor(t, "a retest by itself", r.RequestedBy, vulnerability.ActorAutomatic, "")

	w.retest(&first, "manual", "pending", "", 25)
	if r = w.people().Retest; r == nil || !r.Pending || r.Outcome != "" {
		t.Fatalf("pending beats done: %+v", r)
	}
	wantActor(t, "pending", r.RequestedBy, vulnerability.ActorPerson, "First Person")
}

func TestWhoDid_WhoClosed_DB(t *testing.T) {
	cases := []struct {
		name  string
		setup func(w *whoDid, person shared.ID)
		check func(t *testing.T, c vulnerability.FindingActor)
	}{
		{"a person", func(w *whoDid, p shared.ID) {
			w.entry("status_changed", "user", &p, "Name Then", status("fix_applied", "resolved"), 5)
		}, func(t *testing.T, c vulnerability.FindingActor) {
			wantActor(t, "person", c, vulnerability.ActorPerson, "Closing Person")
		}},
		{"the machine after a retest", func(w *whoDid, _ shared.ID) {
			w.exec(`UPDATE findings SET verification = 'retest' WHERE id = $1`, w.finding.String())
			w.entry("status_changed", "system", nil, "system: retest", status("fix_applied", "resolved"), 5)
		}, func(t *testing.T, c vulnerability.FindingActor) {
			wantActor(t, "retest", c, vulnerability.ActorAutomatic, "")
			if c.Reason != "retest" {
				t.Errorf("reason %q", c.Reason)
			}
		}},
		{"an import", func(w *whoDid, _ shared.ID) {
			w.entry("status_changed", "system", nil, "system: scan file import", status("confirmed", "resolved"), 5)
		}, func(t *testing.T, c vulnerability.FindingActor) {
			if c.Kind != vulnerability.ActorAutomatic || c.Reason != "import" {
				t.Errorf("%+v", c)
			}
		}},
		{"a bulk change with no history", func(w *whoDid, p shared.ID) {
			w.exec(`UPDATE findings SET resolved_by = $2 WHERE id = $1`, w.finding.String(), p.String())
		}, func(t *testing.T, c vulnerability.FindingActor) {
			wantActor(t, "resolved_by", c, vulnerability.ActorPerson, "Closing Person")
		}},
		{"nothing recorded", func(w *whoDid, _ shared.ID) {}, func(t *testing.T, c vulnerability.FindingActor) {
			wantActor(t, "nothing", c, vulnerability.ActorUnknown, "")
		}},
		{"a tracker", func(w *whoDid, _ shared.ID) {
			w.entry("status_changed", "integration", nil, "jira:5b10a2844c20165700ede21g", status("confirmed", "resolved"), 5)
		}, func(t *testing.T, c vulnerability.FindingActor) {
			if c.Kind != vulnerability.ActorTracker || c.Tool != "jira" || c.Account != "" || c.Name != "" {
				t.Errorf("%+v", c)
			}
		}},
		{"a tracker with a login", func(w *whoDid, _ shared.ID) {
			w.entry("status_changed", "integration", nil, "github:octo-fixer", status("confirmed", "resolved"), 5)
		}, func(t *testing.T, c vulnerability.FindingActor) {
			if c.Kind != vulnerability.ActorTracker || c.Tool != "github" || c.Account != "octo-fixer" {
				t.Errorf("%+v", c)
			}
		}},
		{"an account that is gone", func(w *whoDid, _ shared.ID) {
			w.entry("status_changed", "user", nil, "Left Person", status("confirmed", "resolved"), 5)
		}, func(t *testing.T, c vulnerability.FindingActor) {
			wantActor(t, "gone", c, vulnerability.ActorFormer, "Left Person")
		}},
		{"an address recorded as the name", func(w *whoDid, _ shared.ID) {
			w.entry("status_changed", "user", nil, "left@who.test", status("confirmed", "resolved"), 5)
		}, func(t *testing.T, c vulnerability.FindingActor) {
			wantActor(t, "address", c, vulnerability.ActorFormer, "")
		}},
		{"an approval that closed", func(w *whoDid, p shared.ID) {
			w.exec(`UPDATE findings SET status = 'accepted' WHERE id = $1`, w.finding.String())
			w.entry("approval_approved", "user", &p, "", `{"requested_status":"accepted"}`, 5)
		}, func(t *testing.T, c vulnerability.FindingActor) {
			wantActor(t, "approval", c, vulnerability.ActorPerson, "Closing Person")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWhoDid(t)
			person := w.account("Closing Person")
			w.exec(`UPDATE findings SET status = 'resolved' WHERE id = $1`, w.finding.String())
			tc.setup(w, person)
			c := w.people().Closed
			if c == nil {
				t.Fatal("a closed finding says nothing of its closer")
			}
			tc.check(t, c.By)
		})
	}
}

// An AI or an API key is always with its person.
func TestWhoDid_ThroughAnAssistant_DB(t *testing.T) {
	w := newWhoDid(t)
	id := shared.NewID()
	if _, err := w.db.ExecContext(w.assistant(), `INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, source, changes)
		VALUES ($1, $2, $3, 'status_changed', $4, 'user', 'api', $5::jsonb)`,
		id.String(), w.tenant.String(), w.finding.String(), w.person.String(), status("confirmed", "fix_applied")); err != nil {
		t.Fatal(err)
	}
	r := w.people().FixReported
	if r == nil || r.By.Kind != vulnerability.ActorPerson || r.By.Name != "Example Person" || r.By.Via == nil || r.By.Via.Name != "Desk Assistant" {
		t.Fatalf("%+v", r)
	}
}

func TestWhoDid_ApproverAndRequester_DB(t *testing.T) {
	w := newWhoDid(t)
	asked, approved := w.account("Asking Person"), w.account("Approving Person")
	w.exec(`INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by, approved_by, approved_at, status)
		VALUES ($1, $2, 'accepted', $3, $4, now(), 'approved')`, w.tenant.String(), w.finding.String(), asked.String(), approved.String())
	a := w.people().Approval
	if a == nil {
		t.Fatal("no approval")
	}
	wantActor(t, "approver", a.ApprovedBy, vulnerability.ActorPerson, "Approving Person")
	wantActor(t, "requester", a.RequestedBy, vulnerability.ActorPerson, "Asking Person")
}

// Another organization reads nothing, a campaign finding names nobody.
func TestWhoDid_OtherOrganizationAndCampaign_DB(t *testing.T) {
	w := newWhoDid(t)
	p := w.account("Some Person")
	w.entry("status_changed", "user", &p, "Some Person", status("confirmed", "fix_applied"), 10)
	w.retest(&p, "manual", "completed", "still_vulnerable", 8)
	w.exec(`INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by, approved_by, approved_at, status)
		VALUES ($1, $2, 'accepted', $3, $3, now(), 'approved')`, w.tenant.String(), w.finding.String(), p.String())
	w.exec(`UPDATE findings SET status = 'resolved', resolved_by = $2 WHERE id = $1`, w.finding.String(), p.String())

	theirs, err := NewFindingRepository(w.db).FindingPeopleSteps(context.Background(), w.other, []shared.ID{w.finding})
	if err != nil || len(theirs) != 0 {
		t.Errorf("another organization reads %v, %v", theirs, err)
	}
	w.exec(`UPDATE findings SET source = 'pentest' WHERE id = $1`, w.finding.String())
	got := w.people()
	if got.FixReported != nil || got.Retest != nil || got.Approval != nil || got.Closed != nil {
		t.Errorf("a campaign finding names people: %+v", got)
	}
}

// The people of a page are read by one statement, whatever its length.
func TestWhoDid_OneStatementForAPage_DB(t *testing.T) {
	w := newWhoDid(t)
	ids := []shared.ID{w.finding}
	for range 99 {
		id := shared.NewID()
		w.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, severity, status, title, fingerprint, tool_name, message)
			VALUES ($1, $2, $3, 'dast', 'low', 'resolved', 'p', $4, 'nuclei', 'm')`, id.String(), w.tenant.String(), w.asset.String(), id.String())
		w.exec(`INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, source, changes)
			VALUES ($1, $2, $3, 'status_changed', $4, 'user', 'api', $5::jsonb)`,
			shared.NewID().String(), w.tenant.String(), id.String(), w.account("P").String(), status("fix_applied", "resolved"))
		ids = append(ids, id)
	}
	db, log := openCountedDB(t)
	got, err := NewFindingRepository(&DB{DB: db}).FindingPeopleSteps(context.Background(), w.tenant, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < 99 || log.count() != 1 {
		t.Errorf("%d findings read with %d statements", len(got), log.count())
	}
}

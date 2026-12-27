package postgres

import (
	"context"
	"reflect"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Entries written together are the entries written one by one: every column
// but the id and the time is the same, in the same order, and each has its
// place in the organization's chain. An entry the database refuses leaves the
// others stored and chained.
func TestAuditLogEvents_EqualTheSingleOnes_DB(t *testing.T) {
	db := openSensorDB(t)
	base := context.Background()
	tenant := seedTestTenant(base, t, db)
	user := shared.NewID()
	if _, err := db.ExecContext(base, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'Ann')`, user.String(), user.String()+"@events.test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(base, `DELETE FROM users WHERE id = $1`, user.String()) })
	svc := auditapp.NewAuditService(NewAuditRepository(&DB{DB: db}), logger.NewNop())
	svc.SetActorEmailLookup(auditapp.NewUserActorEmails(NewUserRepository(&DB{DB: db})))

	event := func(id, title, before string) auditapp.AuditEvent {
		return auditapp.NewSuccessEvent(auditdom.ActionFindingReviewerSet, auditdom.ResourceTypeFinding, id).
			WithResourceName(title).WithMessage("Finding reviewer set").WithSeverity(auditdom.SeverityMedium).
			WithChanges(auditdom.NewChanges().Set("reviewer_id", before, user.String())).WithMetadata("asset_id", "asset of "+id)
	}
	actx := auditapp.AuditContext{TenantID: tenant.String(), ActorID: user.String(), UserAgent: "test/1", RequestID: "req-1", SessionID: "s-1", ActorRole: "admin"}
	read := func(action string, ids []string) (rows []string, positions []int64) {
		t.Helper()
		for _, id := range ids {
			var row string
			var pos int64
			if err := db.QueryRowContext(base, `SELECT (to_jsonb(l) - 'id' - 'logged_at' - 'created_at')::text, c.chain_position FROM audit_logs l
				JOIN audit_log_chain c ON c.audit_log_id = l.id AND c.tenant_id = l.tenant_id
				WHERE l.tenant_id = $1 AND l.resource_id = $2 ORDER BY c.chain_position DESC LIMIT 1`, tenant.String(), id).Scan(&row, &pos); err != nil {
				t.Fatalf("%s: %s: %v", action, id, err)
			}
			rows, positions = append(rows, row), append(positions, pos)
		}
		for i := 1; i < len(positions); i++ {
			if positions[i] <= positions[i-1] {
				t.Errorf("%s: the chain has another order than the events: %v", action, positions)
			}
		}
		return rows, positions
	}
	whole := func(what string, want int) {
		t.Helper()
		res, err := svc.VerifyChain(base, tenant, 0)
		if err != nil || !res.OK || res.Total != want || res.Verified != want {
			t.Errorf("%s: chain %+v, %v, want %d entries", what, res, err, want)
		}
	}

	ids := []string{"f-1", "f-2", "f-3"}
	events := []auditapp.AuditEvent{event("f-1", "one", ""), event("f-2", "two \"quoted\"", "someone"), event("f-3", "ba", "")}
	total := 0
	for name, ctx := range map[string]context.Context{
		"a person":       httpsec.WithClientIP(base, "192.0.2.7"),
		"an application": vialabel.With(base, vialabel.Connected(tenant, user, "https://agent.example/client", "Desk Assistant")),
		"an API key":     auditapp.WithAPIKeyActor(vialabel.With(base, vialabel.APIKey(tenant, &user, shared.NewID().String(), "nightly")), "key-1", "oct_1"),
	} {
		for _, e := range events {
			if err := svc.LogEvent(ctx, actx, e); err != nil {
				t.Fatal(err)
			}
		}
		single, _ := read(name+", one by one", ids)
		for i, err := range svc.LogEvents(ctx, actx, events) {
			if err != nil {
				t.Fatalf("%s: event %d: %v", name, i, err)
			}
		}
		together, _ := read(name+", together", ids)
		if !reflect.DeepEqual(single, together) {
			t.Errorf("%s:\none by one %v\ntogether   %v", name, single, together)
		}
		total += 2 * len(events)
		whole(name, total)
	}

	// PostgreSQL stores no NUL byte in a text.
	errs := svc.LogEvents(base, actx, []auditapp.AuditEvent{event("g-1", "one", ""), event("g-2", "two\x00", ""), event("g-3", "three", "")})
	if errs[0] != nil || errs[1] == nil || errs[2] != nil {
		t.Errorf("one refused entry: %v", errs)
	}
	read("one refused", []string{"g-1", "g-3"})
	whole("one refused", total+2)
}

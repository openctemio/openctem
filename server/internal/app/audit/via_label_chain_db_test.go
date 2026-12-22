package audit_test

import (
	"context"
	"encoding/json"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The database adds the label to an audit entry's metadata before it hashes
// the entry (docs/architecture/via-label.md). Entries written through the
// audit service by a person, an AI application, a person again and an API key
// make one chain that verifies, and the label is part of what is verified.
func TestDBChain_LabeledEntriesVerify(t *testing.T) {
	ctx := context.Background()
	db := openAuditDB(t)
	svc := auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())
	tenant, actor := seedRebaselineTenant(ctx, t, db)
	assistant := vialabel.With(ctx, vialabel.Connected(tenant, actor, "https://assistant.example/client.json", "Desk Assistant"))
	key := vialabel.With(ctx, vialabel.APIKey(tenant, &actor, shared.NewID().String(), "nightly import"))
	want := map[string]string{"person": "", "assistant": "Desk Assistant", "person again": "", "key": "nightly import"}
	for _, e := range []struct {
		ctx context.Context
		id  string
	}{{ctx, "person"}, {assistant, "assistant"}, {ctx, "person again"}, {key, "key"}} {
		ev := auditapp.NewSuccessEvent(auditdom.ActionSettingsUpdated, auditdom.ResourceTypeSettings, e.id).
			WithMetadata("kept", "Ünïcode").WithMetadata("via", "review_queue")
		if err := svc.LogEvent(e.ctx, auditapp.AuditContext{TenantID: tenant.String(), ActorID: actor.String()}, ev); err != nil {
			t.Fatalf("%s: %v", e.id, err)
		}
	}
	rows, err := db.QueryContext(ctx, `SELECT resource_id, metadata FROM audit_logs WHERE tenant_id = $1`, tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			t.Fatal(err)
		}
		n++
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		via, _ := m["via_label"].(map[string]any)
		name, _ := via["name"].(string)
		if name != want[id] || m["kept"] != "Ünïcode" || m["via"] != "review_queue" {
			t.Errorf("%s: metadata %s, want the label %q", id, raw, want[id])
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	res, err := svc.VerifyChain(ctx, tenant, 0)
	if err != nil || !res.OK || n != 4 || res.Verified != 4 {
		t.Fatalf("verify: ok=%v verified=%d of %d breaks=%+v err=%v", res != nil && res.OK, verified(res), n, breaks(res), err)
	}
}

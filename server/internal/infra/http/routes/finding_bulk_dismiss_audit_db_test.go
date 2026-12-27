package routes

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The service itself writes the audit entries of a dismissal of several
// findings and of its undo: a caller that is no route leaves the same trail,
// and a replay adds nothing.
func TestBulkDismiss_TheServiceAudits_DB(t *testing.T) {
	h := newBulkDismissHarness(t)
	org := h.org()
	setFPLevel(h.findingApprovalHarness, org, `{"fp_approval":"off"}`)
	admin := h.member(org, "admin")
	h.member(org, "owner")
	audits := func(action string) int {
		return h.countRows(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND actor_id = $2 AND action = $3`, org, admin.id, action)
	}
	want := func(when string, bulk, alone, undone int) {
		t.Helper()
		if b, a, u := audits("finding.bulk_dismissed"), audits("finding_approval.single_person_decided"), audits("finding.bulk_dismiss_undone"); b != bulk || a != alone || u != undone {
			t.Fatalf("%s: %d bulk, %d alone, %d undone; want %d, %d, %d", when, b, a, u, bulk, alone, undone)
		}
	}
	tid, uid := shared.MustIDFromString(org), shared.MustIDFromString(admin.id)
	in := finding.BulkDismissInput{TenantID: tid, UserID: uid, ClosureReason: "detection_error", Note: "checked", CanApprove: true,
		IdempotencyKey: uuid.NewString(), RequestHash: "h"}
	for _, id := range h.findings(org, "low", 3) {
		in.FindingIDs = append(in.FindingIDs, shared.MustIDFromString(id))
	}
	ctx := context.Background()
	if _, err := h.svc.PreviewBulkDismiss(ctx, in); err != nil {
		t.Fatal(err)
	}
	want("a preview", 0, 0, 0)
	out, err := h.svc.BulkDismiss(ctx, in)
	if err != nil || out.Counts.Decided != 3 {
		t.Fatalf("%v, %+v", err, out)
	}
	want("the dismissal", 1, 3, 0)
	if again, err := h.svc.BulkDismiss(ctx, in); err != nil || !again.Replay {
		t.Fatalf("%v, %+v", err, again)
	}
	want("a replay", 1, 3, 0)
	if _, err := h.svc.UndoBulkDismiss(ctx, finding.UndoBulkDismissInput{TenantID: tid, UserID: uid, BulkID: shared.MustIDFromString(out.BulkID), HasApprovePermission: true}); err != nil {
		t.Fatal(err)
	}
	want("the undo", 1, 3, 1)
}

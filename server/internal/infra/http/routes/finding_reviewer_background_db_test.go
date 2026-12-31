package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type rvOperation struct {
	brOperation
	Items []struct {
		ID, Outcome, Reason, Code, Person string
	} `json:"items"`
}

// byFilter starts a change of the reviewer for the findings of tool as who.
func (h *rvHarness) byFilter(who shared.ID, tool string, n int, extra map[string]any) (int, rvOperation, bfError, string) {
	h.t.Helper()
	body := map[string]any{"filter": map[string]any{"tool_name": tool}, "expected_count": n}
	for k, v := range extra {
		body[k] = v
	}
	code, raw := h.as(who, http.MethodPost, "bulk/by-filter/reviewer", body)
	var out struct {
		Operation rvOperation `json:"operation"`
	}
	var e bfError
	_ = json.Unmarshal([]byte(raw), &out)
	_ = json.Unmarshal([]byte(raw), &e)
	return code, out.Operation, e, raw
}

func (h *rvHarness) operation(who shared.ID, self string) (int, rvOperation) {
	h.t.Helper()
	code, raw := h.doPerms(who, h.perms[who], http.MethodGet, self, nil)
	var op rvOperation
	_ = json.Unmarshal([]byte(raw), &op)
	return code, op
}

func (h *rvHarness) ended(who shared.ID, self string) rvOperation {
	h.t.Helper()
	for deadline := time.Now().Add(5 * time.Minute); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if _, op := h.operation(who, self); op.Status != "running" {
			return op
		}
	}
	h.t.Fatal("the change never ended")
	return rvOperation{}
}

// many adds n new findings of tool on A1.
func (h *rvHarness) many(tool string, n int) {
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT g.id, $1, $2, 'sast', $3, 'many', 'low', g.id::text, 'new' FROM (SELECT uuid_generate_v7() AS id FROM generate_series(1, $4::int)) g`,
		h.tenant.String(), h.assetA.String(), tool, n)
}

func (h *rvHarness) checkedBy(tool string, who shared.ID) int {
	return h.count(`SELECT COUNT(*) FROM findings WHERE tenant_id = $1 AND tool_name = $2 AND reviewer_id = $3`, h.tenant.String(), tool, who.String())
}

func (h *rvHarness) hooked(after func(n int)) {
	ops := &hookedOperations{Store: postgres.NewOperationRepository(&postgres.DB{DB: h.db}), after: after}
	h.vuln.SetOperationStore(ops)
}

// Scenario 12: 10,000 by filter run in the background, as the person who
// started it. They read that it runs and what came out; what did not change
// has a code; the same request again changes nothing twice.
func TestReviewer_TenThousandInTheBackground_DB(t *testing.T) {
	const n = 10000
	h := newReviewerHarness(t)
	lead, ann, bob := h.member("Lead", rvVerify, rvAssign, rvBulk), h.member("Ann", rvVerify), h.member("Bob", rvVerify)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		lead.String(), h.tenant.String(), h.assetB.String())
	h.many("rvbg", n-6)
	special := map[string]string{}
	add := func(code string, asset shared.ID, source string) shared.ID {
		id := shared.NewID()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1::uuid, $2, $3, $4, 'rvbg', 'many', 'low', $1::text, 'new')`, id.String(), h.tenant.String(), asset.String(), source)
		special[id.String()] = code
		return id
	}
	taken, same := add("reviewer_taken", h.assetA, "sast"), add("nothing_to_change", h.assetA, "sast")
	add("person_not_possible", h.assetB, "sast")
	add("person_not_possible", h.assetB, "sast")
	left := add("not_found", h.assetA, "sast")
	pentest, camp := add("pentest_managed", h.assetA, "sast"), shared.NewID()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'rvbg')`, camp.String(), h.tenant.String())
	h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'lead')`, h.tenant.String(), camp.String(), lead.String())
	h.exec(`UPDATE findings SET source = 'pentest', pentest_campaign_id = $2, status = 'confirmed' WHERE id = $1`, pentest.String(), camp.String())
	for f, who := range map[shared.ID]shared.ID{taken: ann, same: bob} {
		if code, raw := h.give(lead, f, who, false); code != http.StatusOK {
			t.Fatalf("give = %d %s", code, raw)
		}
	}
	notices := h.notices(bob)

	// While it runs: after the first hundred one finding leaves the filter.
	var self string
	body := map[string]any{"user_id": bob.String(), "idempotency_key": "rvbg-1"}
	begun, looked := make(chan struct{}), make(chan struct{})
	h.hooked(func(step int) {
		if step == 1 {
			h.exec(`UPDATE findings SET tool_name = 'rvbg-left' WHERE id = $1`, left.String())
			close(begun)
			<-looked
		}
	})
	code, op, _, raw := h.byFilter(lead, "rvbg", n, body)
	if code != http.StatusAccepted || op.Kind != "findings_bulk_reviewer" || op.Status != "running" || op.Total != n {
		close(looked)
		t.Fatalf("start = %d %.400s", code, raw)
	}
	self = op.Self
	<-begun
	if code, now := h.operation(lead, self); code != http.StatusOK || now.Status != "running" || now.Processed != 100 || now.Remaining != n-100 {
		t.Errorf("while it runs = %d %+v", code, now)
	}
	if code, _ := h.operation(ann, self); code != http.StatusNotFound {
		t.Errorf("somebody else reads it = %d", code)
	}
	if code, again, _, raw := h.byFilter(lead, "rvbg", n, body); code != http.StatusAccepted || again.ID != op.ID {
		t.Errorf("the same press again = %d %.300s", code, raw)
	}
	if code, _, e, raw := h.byFilter(lead, "rvbg", n-1, map[string]any{"user_id": bob.String()}); code != http.StatusConflict || e.Code != "OPERATION_RUNNING" {
		t.Errorf("another start = %d %.300s", code, raw)
	}
	close(looked)

	op = h.ended(lead, self)
	if op.Status != "succeeded" || op.Processed != n || op.Succeeded != n-len(special) || op.Skipped != len(special) || op.Failed != 0 || len(op.Items) != len(special) {
		t.Fatalf("the end = %+v", op)
	}
	for _, it := range op.Items {
		if special[it.ID] != it.Code || it.Reason == "" || (it.Code == "reviewer_taken") != (it.Person == "Ann") {
			t.Errorf("%+v, want %q", it, special[it.ID])
		}
	}
	if code, again, _, raw := h.byFilter(lead, "rvbg", n, body); code != http.StatusOK || again.ID != op.ID || again.Succeeded != op.Succeeded {
		t.Errorf("the same press after the end = %d %.300s", code, raw)
	}
	changed := n - len(special)
	if got := h.checkedBy("rvbg", bob); got != changed+1 {
		t.Errorf("Bob checks %d, want %d", got, changed+1)
	}
	for what, q := range map[string]string{
		"timeline entries": `SELECT COUNT(*) FROM finding_activities a JOIN findings f ON f.id = a.finding_id WHERE f.tenant_id = $1
			AND f.tool_name = 'rvbg' AND a.activity_type = 'reviewer_set' AND a.actor_id = $2`,
		"audit entries": `SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.reviewer_set' AND actor_id = $2`,
	} {
		if got := h.count(q, h.tenant.String(), lead.String()); got != changed+2 {
			t.Errorf("%d %s by the lead, want %d", got, what, changed+2)
		}
	}
	if got := h.notices(bob) - notices; got != 1 {
		t.Errorf("%d notices, want 1", got)
	}
}

// The person who started it loses a right while it runs: nothing more is
// changed, and the operation says why.
func TestReviewer_RightLostInTheBackground_DB(t *testing.T) {
	for _, perm := range []string{rvVerify, rvAssign, rvBulk} {
		t.Run(perm, func(t *testing.T) {
			h := newReviewerHarness(t)
			lead, bob := h.member("Lead", rvVerify, rvAssign, rvBulk), h.member("Bob", rvVerify)
			h.many("rvlost", 1100)
			h.hooked(func(step int) {
				if step == 1 {
					h.exec(`DELETE FROM role_permissions WHERE permission_id = $2 AND role_id IN (SELECT role_id FROM user_roles WHERE user_id = $1)`, lead.String(), perm)
				}
			})
			code, op, _, raw := h.byFilter(lead, "rvlost", 1100, map[string]any{"user_id": bob.String()})
			if code != http.StatusAccepted {
				t.Fatalf("start = %d %.300s", code, raw)
			}
			op = h.ended(lead, op.Self)
			if op.Status != "stopped" || op.StopReason != "permission_lost" || op.Succeeded != 100 || op.Remaining != 1000 {
				t.Errorf("the end = %+v", op)
			}
			if got := h.checkedBy("rvlost", bob); got != 100 {
				t.Errorf("%d changed, want 100", got)
			}
		})
	}
}

// More ids than one request takes: refused with the limit before anything is
// looked at, and nothing is changed in part.
func TestReviewer_TooManyIDs_DB(t *testing.T) {
	h := newReviewerHarness(t)
	lead, ann := h.member("Lead", rvVerify, rvAssign, rvBulk), h.member("Ann", rvVerify)
	h.many("rvcap", 1001)
	rows, err := h.db.QueryContext(context.Background(), `SELECT id::text FROM findings WHERE tenant_id = $1 AND tool_name = 'rvcap'`, h.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	send := func(ids []string) (int, bfError, string) {
		code, raw := h.as(lead, http.MethodPost, "bulk/reviewer", map[string]any{"finding_ids": ids, "user_id": ann.String()})
		var e bfError
		_ = json.Unmarshal([]byte(raw), &e)
		return code, e, raw
	}
	long := make([]string, 40000)
	for i := range long {
		long[i] = "not an id " + strconv.Itoa(i)
	}
	for what, over := range map[string][]string{"1,001": ids, "a very long request": long} {
		code, e, raw := send(over)
		if code != http.StatusBadRequest || e.Code != "BULK_REVIEWER_TOO_LARGE" || e.Details["max"] != float64(1000) {
			t.Errorf("%s = %d %.300s", what, code, raw)
		}
	}
	if got := h.checkedBy("rvcap", ann); got != 0 {
		t.Errorf("%d changed by a refused request", got)
	}
	if code, _, raw := send(ids[:1000]); code != http.StatusOK || h.checkedBy("rvcap", ann) != 1000 {
		t.Errorf("1,000 = %d %.300s", code, raw)
	}
}

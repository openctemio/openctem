package routes

// A finding closed while it was held keeps the mark, and nothing says "held"
// about it: the list, the filter and the export ask for held and open. The
// preview of a ticket rule still leaves it out: it never got a ticket
// (docs/architecture/held-findings.md, "After a close").

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketpolicy"
)

func TestClosedFindingIsNotHeld(t *testing.T) {
	h := newGroupScopeHarness(t)
	ctx := context.Background()
	owner := flCaller{"owner", h.owner, true}
	open, closed, plain := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	for _, f := range [][3]string{{open, "new", "held"}, {closed, "resolved", "held"}, {plain, "new", "unchecked"}} {
		reasons := "{}"
		if f[2] == "held" {
			reasons = "{target_throttled}"
		}
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, verification_state, hold_reasons)
			SELECT $1::uuid, $2, asset_id, 'dast', 'held-tool', 'm', 'critical', $1::text, $3, $4, $5::text[] FROM findings WHERE id = $6`,
			f[0], h.tenant.String(), f[1], f[2], reasons, h.findingA.String())
	}

	for query, want := range map[string][]string{
		"verification_state=held":           {open},
		"verification_state=unchecked":      {closed, plain},
		"verification_state=held,unchecked": {open, closed, plain},
		"verification_state_not=held":       {closed, plain},
		"verification_state_not=unchecked":  {open},
		"verification_state=verified":       {},
	} {
		got, _, body := h.listIDs(t, owner, "tool_name=held-tool&"+query)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v (%.200s)", query, got, want, body)
		}
	}

	_, _, body := h.listIDs(t, owner, "tool_name=held-tool&status=resolved")
	var list struct {
		Data []struct {
			VerificationState string   `json:"verification_state"`
			HoldReasons       []string `json:"hold_reasons"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Data) != 1 {
		t.Fatalf("closed finding: %v %.300s", err, body)
	}
	if d := list.Data[0]; d.VerificationState != "unchecked" || !slices.Equal(d.HoldReasons, []string{"target_throttled"}) {
		t.Errorf("closed finding reads %+v, want unchecked with its hold reasons", d)
	}

	resp, body := h.export(t, owner, http.MethodGet, "tool_name=held-tool", nil, "")
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if resp.StatusCode != http.StatusOK || err != nil || len(rows) != 4 {
		t.Fatalf("export: %d %v %.300s", resp.StatusCode, err, body)
	}
	state, reasons := slices.Index(rows[0], "verification_state"), slices.Index(rows[0], "hold_reasons")
	want := map[string][2]string{open: {"held", "target_throttled"}, closed: {"unchecked", "target_throttled"}, plain: {"unchecked", ""}}
	for _, r := range rows[1:] {
		if got := [2]string{r[state], r[reasons]}; got != want[r[0]] {
			t.Errorf("export of %s: %v, want %v", r[0], got, want[r[0]])
		}
	}

	// The rule's preview: neither held finding got a ticket, closed or not.
	repo := postgres.NewTicketCreatePolicyRepository(&postgres.DB{DB: h.db})
	h.exec(`UPDATE findings SET created_at = now() - interval '60 days' WHERE tenant_id = $1 AND tool_name <> 'held-tool'`, h.tenant.String())
	p, err := repo.Preview(ctx, h.tenant, shared.NewID(), ticketpolicy.Default())
	if err != nil || p.Last30DaysTotal != 3 || p.Last30DaysPass != 1 {
		t.Errorf("preview %+v (%v), want 1 of 3 through", p, err)
	}
}

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// channelRows are the messages to the organization's channels about the
// requests on a finding, each as the whole stored row.
func (r *mcpPermRig) channelRows(finding string) []string {
	r.t.Helper()
	rows, err := r.db.QueryContext(context.Background(), `SELECT row_to_json(o)::text FROM notification_outbox o
		JOIN finding_status_approvals a ON a.id = o.aggregate_id AND a.tenant_id = o.tenant_id WHERE a.finding_id = $1 ORDER BY o.created_at`, finding)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

// An organization's channels (chat, webhook, a shared mailbox) hear that an
// AI asked for a decision, in the platform's words: neither what the AI wrote
// nor which finding it is about. A person's own request reads as before.
func TestRequestByAnAITellsChannelsNothingItWrote(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsPropose)
	seed := func() string {
		id := r.seedFinding(r.tenantA, r.assetIn)
		r.exec(`UPDATE findings SET title = 'TITLE-OF-IT', message = 'TITLE-OF-IT', severity = 'medium' WHERE id = $1`, id)
		return id
	}
	request := map[string]any{"closure_reason": "detection_error", "justification": "WORDS-OF-THE-REQUEST"}

	byHand := seed()
	request["requested_status"] = "false_positive"
	if code, body := r.call(p.web, http.MethodPost, "/api/v1/findings/"+byHand+"/approvals", request); code != http.StatusCreated {
		t.Fatalf("by hand: %d %.300s", code, body)
	}
	if got := r.channelRows(byHand); len(got) != 1 || !strings.Contains(got[0], `"title":"Approval requested: false positive"`) || !strings.Contains(got[0], "WORDS-OF-THE-REQUEST") {
		t.Errorf("a person's request reads differently: %s", got)
	}

	delete(request, "requested_status")
	byApp, byAIAgent := seed(), seed()
	request["status"], request["finding_id"] = "false_positive", byApp
	if _, out := r.appCall(p, "propose_finding_status", request); !strings.Contains(out, "approval_id") {
		t.Fatalf("propose: %.400s", out)
	}
	if err := (finding.AIAgentCommands{Findings: r.services.Vulnerability}).RequestFalsePositive(context.Background(), r.tenantA,
		shared.MustIDFromString(byAIAgent), p.id, "WORDS-OF-THE-REQUEST"); err != nil {
		t.Fatal(err)
	}
	for who, id := range map[string]string{"an application": byApp, "the platform's own AI": byAIAgent} {
		got := r.channelRows(id)
		if len(got) != 1 {
			t.Fatalf("%s: %d messages, want 1", who, len(got))
		}
		for _, no := range []string{"WORDS-OF", "TITLE-OF", id, "xo client"} {
			if strings.Contains(got[0], no) {
				t.Errorf("%s: the message says %s: %s", who, no, got[0])
			}
		}
		if !strings.Contains(got[0], `"event_type":"approval_requested"`) || !strings.Contains(got[0], "AI") || !strings.Contains(got[0], `"url":"/findings/approvals"`) {
			t.Errorf("%s: the message does not say what waits and where: %s", who, got[0])
		}
	}

	// What follows the decision has none of it either.
	owner := r.tokenA
	if code, body := r.call(owner, http.MethodPost, "/api/v1/approvals/"+r.approvalOf(byApp)+"/approve", nil); code != http.StatusOK {
		t.Fatalf("approve: %d %.300s", code, body)
	}
	if code, body := r.call(owner, http.MethodPost, "/api/v1/approvals/"+r.approvalOf(byAIAgent)+"/reject", map[string]any{"reason": "not this one"}); code != http.StatusOK {
		t.Fatalf("reject: %d %.300s", code, body)
	}
	for _, id := range []string{byApp, byAIAgent} {
		got := r.channelRows(id)
		if len(got) != 2 || strings.Contains(strings.Join(got, ""), "WORDS-OF") || strings.Contains(strings.Join(got, ""), "TITLE-OF") {
			t.Errorf("after the decision: %s", got)
		}
	}
}

func (r *mcpPermRig) approvalOf(finding string) string {
	r.t.Helper()
	var id string
	if err := r.db.QueryRowContext(context.Background(), `SELECT id FROM finding_status_approvals WHERE finding_id = $1`, finding).Scan(&id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

package retest

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

type oneFinding struct{ f *vulnerability.Finding }

func (o oneFinding) GetByID(context.Context, shared.ID, shared.ID) (*vulnerability.Finding, error) {
	return o.f, nil
}

type commentCapture struct{ bodies []string }

func (c *commentCapture) CommentOnFinding(_ context.Context, _, _ shared.ID, body string) error {
	c.bodies = append(c.bodies, body)
	return nil
}

type outboxCapture struct{ params []outbox.EnqueueParams }

func (o *outboxCapture) Enqueue(_ context.Context, p outbox.EnqueueParams) error {
	o.params = append(o.params, p)
	return nil
}

func newFinding(t *testing.T) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "nuclei",
		vulnerability.SeverityHigh, "Exposed admin panel")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestChangeAnnouncer_FixAndRegressionReachTicketAndNotifications(t *testing.T) {
	f := newFinding(t)
	tickets, notes := &commentCapture{}, &outboxCapture{}
	a := NewChangeAnnouncer(oneFinding{f}, tickets, notes, logger.NewNop())

	a.Announce(context.Background(), Change{TenantID: f.TenantID(), FindingID: f.ID(), Kind: ChangeFixed, Source: "retest", Detail: "template did not match"})
	a.Announce(context.Background(), Change{TenantID: f.TenantID(), FindingID: f.ID(), Kind: ChangeRegression, Source: "scan", Detail: strings.Repeat("x", 1000)})
	a.Announce(context.Background(), Change{TenantID: f.TenantID(), FindingID: f.ID(), Kind: ChangeFixRejected, Source: "retest"})

	if len(tickets.bodies) != 3 || !strings.HasPrefix(tickets.bodies[0], "Fixed:") || !strings.HasPrefix(tickets.bodies[1], "Regression:") {
		t.Fatalf("ticket comments = %q", tickets.bodies)
	}
	want := []string{"finding_fixed", "finding_reopened", "finding_reopened"}
	for i, p := range notes.params {
		if p.EventType != want[i] || p.AggregateType != "finding" || p.TenantID != f.TenantID() {
			t.Errorf("notification %d = %+v", i, p)
		}
	}
	if len(notes.params) != 3 {
		t.Fatalf("notifications = %d", len(notes.params))
	}
	// Free text is bounded: a long sensor reason never floods a ticket.
	if len(notes.params[1].Body) > maxDetail+4 {
		t.Errorf("detail not truncated: %d bytes", len(notes.params[1].Body))
	}
}

// The organization's channels hear that a pentest finding changed, not which
// one or what was seen: their readers are not the campaign's.
func TestChangeAnnouncer_PentestFindingUnnamedOnChannels(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourcePentest, "manual",
		vulnerability.SeverityHigh, "SECRET-MESSAGE")
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle("SECRET-TITLE")
	for _, kind := range []ChangeKind{ChangeFixed, ChangeRegression, ChangeVerifiedRegression, ChangeFixRejected} {
		notes := &outboxCapture{}
		NewChangeAnnouncer(oneFinding{f}, nil, notes, logger.NewNop()).Announce(context.Background(),
			Change{TenantID: f.TenantID(), FindingID: f.ID(), Kind: kind, Source: "retest", Detail: "SECRET-DETAIL"})
		if len(notes.params) != 1 {
			t.Fatalf("%s: %d notifications", kind, len(notes.params))
		}
		if p := notes.params[0]; strings.Contains(p.Title+p.Body, "SECRET-") || !strings.Contains(p.Title, "Pentest finding") {
			t.Errorf("%s: title %q, body %q", kind, p.Title, p.Body)
		}
	}
}

type countingAnnouncer struct {
	mu sync.Mutex
	n  int
}

func (c *countingAnnouncer) Announce(context.Context, Change) { c.mu.Lock(); c.n++; c.mu.Unlock() }

type countingSLA struct{ ids int }

func (c *countingSLA) RestartForRegression(_ context.Context, _ shared.ID, ids []shared.ID, _ string) (int, error) {
	c.ids += len(ids)
	return len(ids), nil
}

// A scan that reopens hundreds of findings pages no one hundreds of times: the
// SLA restart covers all of them, announcements stop at the cap.
func TestScanRegressions_CapsAnnouncementsNotSLA(t *testing.T) {
	ann, sla := &countingAnnouncer{}, &countingSLA{}
	reopened := make([]vulnerability.ReopenedFinding, 0, 120)
	for i := 0; i < 120; i++ {
		reopened = append(reopened, vulnerability.ReopenedFinding{ID: shared.NewID(), PreviousStatus: vulnerability.FindingStatusResolved})
	}
	NewScanRegressions(sla, ann, logger.NewNop()).HandleRegressions(context.Background(), shared.NewID(), reopened, "nuclei")
	if sla.ids != 120 {
		t.Errorf("SLA restarted for %d, want 120", sla.ids)
	}
	if ann.n != maxAnnouncedPerScan {
		t.Errorf("announced %d, want the cap %d", ann.n, maxAnnouncedPerScan)
	}
}

func TestCleanDetail_FlattensAndBounds(t *testing.T) {
	got := cleanDetail("line one\n\x1b[31mred\x1b[0m\r\nline\ttwo  ")
	if strings.ContainsAny(got, "\n\r\t\x1b") || got != "line one [31mred [0m line two" {
		t.Fatalf("cleanDetail = %q", got)
	}
	if n := len([]rune(cleanDetail(strings.Repeat("é", 1000)))); n != maxDetail+1 {
		t.Fatalf("length = %d, want %d (cap + ellipsis)", n, maxDetail+1)
	}
}

type peopleCapture struct{ details []string }

func (p *peopleCapture) NotifyRegression(_ context.Context, _, _ shared.ID, _ bool, detail string) {
	p.details = append(p.details, detail)
}

// The reason of a retest reaches the ticket, the notification and the notice in
// the app without the secret in it, also where the text is cut.
func TestChangeAnnouncer_ReasonWithoutSecret(t *testing.T) {
	const value = "Kettle7Quarry"
	at := func(n int, s string) string { return strings.Repeat("a ", n/2) + s }
	for name, reason := range map[string]string{
		"assigned":            "still answers with password=" + value,
		"link":                "https://admin:" + value + "@app.example.test still answers",
		"link at the cut":     at(maxDetail-24, "https://admin:"+value+"@app.example.test"),
		"key block":           "-----BEGIN PRIVATE KEY-----\n" + value + "\n-----END PRIVATE KEY-----",
		"key block, new line": at(maxDetail-60, "-----BEGIN PRIVATE KEY-----\n"+value+"\n"+value+"\n-----END PRIVATE KEY-----"),
		"control character":   "still answers with password=Kettle7\x00Quarry",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFinding(t)
			tickets, notes, people := &commentCapture{}, &outboxCapture{}, &peopleCapture{}
			a := NewChangeAnnouncer(oneFinding{f}, tickets, notes, logger.NewNop())
			a.SetPeopleNotifier(people)
			a.Announce(context.Background(), Change{TenantID: f.TenantID(), FindingID: f.ID(), Kind: ChangeRegression, Source: "retest", Detail: reason})
			if len(tickets.bodies) != 1 || len(notes.params) != 1 || len(people.details) != 1 {
				t.Fatalf("told: ticket %d, notification %d, people %d", len(tickets.bodies), len(notes.params), len(people.details))
			}
			for where, text := range map[string]string{"ticket": tickets.bodies[0], "notification": notes.params[0].Body, "people": people.details[0]} {
				if strings.Contains(text, "Kettle7") || strings.Contains(text, "Quarry") {
					t.Errorf("%s: the value is in %q", where, text)
				}
			}
			if !strings.Contains(people.details[0], safetext.RedactionPlaceholder[:5]) {
				t.Errorf("nothing says that a value was hidden: %q", people.details[0])
			}
		})
	}
}

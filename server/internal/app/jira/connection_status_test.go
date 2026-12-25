package jira

import (
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketsync"
)

var statusNow = time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) *time.Time { t := statusNow.Add(-d); return &t }

// goodFacts is a connection where everything works and was checked lately.
func goodFacts() ConnectionFacts {
	return ConnectionFacts{
		Status: "connected", TestedAt: ago(time.Hour), HasDefaultProject: true,
		Switches: ticketsync.Settings{TicketFollowsFinding: true, TicketFollowsUnmapped: true},
		Reads: ReadState{FollowsTicket: true, HasLinks: true, StartedAt: statusNow.Add(-240 * time.Hour),
			LastSuccessAt: ago(time.Minute)},
		LastTicket: &LastTicket{Key: "PAY-9", CreatedAt: statusNow.Add(-time.Hour)},
	}
}

func lineOf(t *testing.T, s ConnectionStatus, id string) StatusLine {
	t.Helper()
	for _, l := range s.Lines {
		if l.ID == id {
			return l
		}
	}
	t.Fatalf("no line %q in %+v", id, s.Lines)
	return StatusLine{}
}

type wantLine struct{ id, result, code string }

func TestDescribeConnection(t *testing.T) {
	day := 24 * time.Hour
	for _, c := range []struct {
		name  string
		facts func(*ConnectionFacts)
		state string
		due   bool
		lines []wantLine
	}{
		{"all good", func(*ConnectionFacts) {}, StateWorking, false, []wantLine{
			{LineLogin, ResultGood, "proven"}, {LineRights, ResultGood, "all"}, {LineToJira, ResultGood, "on"},
			{LineFromJira, ResultGood, "reading"}, {LineLastTicket, ResultGood, "created"}, {LineLastProblem, ResultNeutral, "none"}}},
		{"login refused by the test", func(f *ConnectionFacts) { f.Status, f.StatusCode = "error", "INTEGRATION_AUTH_FAILED" },
			StateNotWorking, false, []wantLine{{LineLogin, ResultProblem, "failed"}, {LineRights, ResultWaiting, "after_login"},
				{LineToJira, ResultWaiting, "after_login"}, {LineFromJira, ResultWaiting, "after_login"}}},
		{"login refused while reading, the test was good", func(f *ConnectionFacts) {
			f.Reads.Problem, f.Reads.Failures = ReadProblemLogin, 1
		}, StateNotWorking, false, []wantLine{{LineLogin, ResultProblem, "refused_reading"}, {LineRights, ResultWaiting, "after_login"},
			{LineFromJira, ResultWaiting, "after_login"}}},
		{"the token cannot be read any more, the test was good", func(f *ConnectionFacts) {
			f.Reads.Problem, f.Reads.Failures = ReadProblemNoToken, 1
		}, StateNotWorking, false, []wantLine{{LineLogin, ResultProblem, "no_token"}, {LineRights, ResultWaiting, "after_login"},
			{LineToJira, ResultWaiting, "after_login"}, {LineFromJira, ResultWaiting, "after_login"}}},
		{"a right is missing", func(f *ConnectionFacts) {
			f.StatusCode, f.StatusMessage = integration.StatusCodeMissingRights, "create_issues"
		}, StateNeedsAttention, false, []wantLine{{LineLogin, ResultGood, "proven"}, {LineRights, ResultProblem, "missing"}}},
		{"no default project", func(f *ConnectionFacts) { f.HasDefaultProject = false },
			StateWorking, false, []wantLine{{LineRights, ResultNeutral, "no_project"}}},

		// Age of the proof.
		{"test a month old, ticket an hour ago", func(f *ConnectionFacts) {
			f.TestedAt, f.Reads.FollowsTicket = ago(30*day), false
		}, StateWorking, false, []wantLine{{LineLogin, ResultGood, "proven"}, {LineRights, ResultNeutral, "old"}}},
		{"test a month old, reading answered a minute ago", func(f *ConnectionFacts) {
			f.TestedAt, f.LastTicket.CreatedAt = ago(30*day), statusNow.Add(-20*day)
		}, StateWorking, false, []wantLine{{LineLogin, ResultGood, "proven"}}},
		{"newest proof 25 hours old", func(f *ConnectionFacts) {
			f.TestedAt, f.LastTicket.CreatedAt, f.Reads.FollowsTicket = ago(25*time.Hour), statusNow.Add(-40*day), false
			f.Reads.LastSuccessAt = nil
		}, StateNeedsAttention, true, []wantLine{{LineLogin, ResultNeutral, "old"}}},
		{"a webhook message proves no login", func(f *ConnectionFacts) {
			f.TestedAt, f.LastTicket, f.Reads.LastSuccessAt = ago(25*time.Hour), nil, ago(26*time.Hour)
			f.Reads.WebhookWorks, f.Reads.LastMessageAt = true, ago(time.Minute)
		}, StateNeedsAttention, true, []wantLine{{LineLogin, ResultNeutral, "old"}}},
		{"never checked", func(f *ConnectionFacts) {
			f.Status, f.TestedAt, f.LastTicket, f.Reads = "pending", nil, nil, ReadState{}
		}, StateNeedsAttention, true, []wantLine{{LineLogin, ResultNeutral, "never"}, {LineRights, ResultWaiting, "after_login"}}},

		{"turned on again, the last test failed", func(f *ConnectionFacts) {
			f.Status, f.TestedAt, f.LastTicket, f.Reads = "pending", ago(time.Minute), nil, ReadState{}
		}, StateNeedsAttention, true, []wantLine{{LineLogin, ResultNeutral, "never"}, {LineRights, ResultWaiting, "after_login"}}},
		{"a new token, not tested yet: the last ticket was the old token's", func(f *ConnectionFacts) {
			f.Status, f.TestedAt = "pending", nil
		}, StateNeedsAttention, true, []wantLine{{LineLogin, ResultNeutral, "never"}, {LineRights, ResultWaiting, "after_login"}}},
		{"a new token, Jira did not answer yet", func(f *ConnectionFacts) {
			f.Status, f.TestedAt, f.StatusCode = "pending", nil, "INTEGRATION_UNREACHABLE"
		}, StateNeedsAttention, true, []wantLine{{LineLogin, ResultNeutral, "no_answer"}, {LineRights, ResultWaiting, "after_login"},
			{LineToJira, ResultWaiting, "after_login"}, {LineFromJira, ResultWaiting, "after_login"}}},
		{"the tracker did not answer about the rights", func(f *ConnectionFacts) {
			f.StatusCode = integration.StatusCodeRightsNotChecked
		}, StateWorking, false, []wantLine{{LineLogin, ResultGood, "proven"}, {LineRights, ResultNeutral, "unchecked"}}},

		// Changes from Jira.
		{"changes by webhook", func(f *ConnectionFacts) { f.Reads.WebhookWorks = true },
			StateWorking, false, []wantLine{{LineFromJira, ResultGood, "webhook"}}},
		{"reading stopped", func(f *ConnectionFacts) { f.Reads.LastSuccessAt = ago(2 * time.Hour) },
			StateNeedsAttention, false, []wantLine{{LineFromJira, ResultProblem, ReadProblemLate}}},
		{"reading never answered", func(f *ConnectionFacts) { f.Reads.LastSuccessAt = nil },
			StateNeedsAttention, false, []wantLine{{LineFromJira, ResultProblem, ReadProblemLate}}},
		{"a project cannot be seen", func(f *ConnectionFacts) { f.Reads.Problem, f.Reads.Failures = ReadProblemProject, 1 },
			StateNeedsAttention, false, []wantLine{{LineLogin, ResultGood, "proven"}, {LineFromJira, ResultProblem, ReadProblemProject}}},
		{"changes off", func(f *ConnectionFacts) { f.Reads.FollowsTicket = false },
			StateWorking, false, []wantLine{{LineFromJira, ResultOff, "off"}}},
		{"changes off but messages arrive", func(f *ConnectionFacts) {
			f.Reads.FollowsTicket, f.Reads.LastIgnoredMessageAt = false, ago(time.Minute)
		}, StateWorking, false, []wantLine{{LineFromJira, ResultNeutral, "off_ignored"}}},

		// Changes to Jira.
		{"moves off", func(f *ConnectionFacts) { f.Switches.TicketFollowsFinding = false },
			StateWorking, false, []wantLine{{LineToJira, ResultOff, "off"}}},
		{"moves only where mapped", func(f *ConnectionFacts) { f.Switches.TicketFollowsUnmapped = false },
			StateWorking, false, []wantLine{{LineToJira, ResultGood, "on_mapped"}}},

		// Tickets.
		{"no ticket yet", func(f *ConnectionFacts) { f.LastTicket = nil },
			StateWorking, false, []wantLine{{LineLastTicket, ResultNeutral, "none"}}},
		{"refused after the last ticket", func(f *ConnectionFacts) {
			f.Refusals = []TicketRefusal{{Kind: "finding", IssueType: "Bug", Fields: []string{"Severity"}, At: statusNow.Add(-time.Minute)}}
		}, StateNeedsAttention, false, []wantLine{{LineLastProblem, ResultProblem, "refused"}}},
		{"a ticket was created after the refusal", func(f *ConnectionFacts) {
			f.Refusals = []TicketRefusal{{Kind: "finding", Fields: []string{"Severity"}, At: statusNow.Add(-2 * time.Hour)}}
		}, StateWorking, false, []wantLine{{LineLastProblem, ResultNeutral, "solved"}}},
		{"creates held after a failure", func(f *ConnectionFacts) { f.Waiting, f.WaitingSince = 4, ago(time.Minute) },
			StateNeedsAttention, false, []wantLine{{LineLastProblem, ResultProblem, "waiting"}}},

		{"disconnected", func(f *ConnectionFacts) { f.Status = "disconnected" }, StateDisconnected, false,
			[]wantLine{{LineLogin, ResultOff, "disconnected"}, {LineRights, ResultWaiting, "after_login"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := goodFacts()
			c.facts(&f)
			s := DescribeConnection(f, statusNow)
			if s.State != c.state || s.CheckDue != c.due {
				t.Errorf("state %s, check due %v; want %s, %v", s.State, s.CheckDue, c.state, c.due)
			}
			for _, w := range c.lines {
				if l := lineOf(t, s, w.id); l.Result != w.result || l.Code != w.code {
					t.Errorf("%s = %s %s, want %s %s", w.id, l.Result, l.Code, w.result, w.code)
				}
			}
			ids := make([]string, 0, len(s.Lines))
			for _, l := range s.Lines {
				ids = append(ids, l.ID)
				if s.State == StateWorking && l.Result == ResultProblem {
					t.Errorf("working with a problem on %s", l.ID)
				}
			}
			if want := []string{LineLogin, LineRights, LineToJira, LineFromJira, LineLastTicket, LineLastProblem}; !slices.Equal(ids, want) {
				t.Errorf("lines %v, want %v", ids, want)
			}
		})
	}
}

// The time of a test that failed is when it failed, never a proof.
func TestDescribeConnection_FailedTestProvesNothing(t *testing.T) {
	f := goodFacts()
	f.Status, f.StatusCode, f.TestedAt = "error", "INTEGRATION_AUTH_FAILED", ago(time.Minute)
	s := DescribeConnection(f, statusNow)
	if s.LoginProvenAt == nil || !s.LoginProvenAt.Equal(*f.Reads.LastSuccessAt) {
		t.Errorf("proven at %v, want the newest answer Jira gave", s.LoginProvenAt)
	}
	f.LastTicket, f.Reads = nil, ReadState{}
	if s = DescribeConnection(f, statusNow); s.LoginProvenAt != nil {
		t.Errorf("proven at %v by a failed test", s.LoginProvenAt)
	}
	if l := lineOf(t, s, LineLogin); l.At == nil || !l.At.Equal(*f.TestedAt) {
		t.Errorf("the failed login says %v, want the time of the test", l.At)
	}
}

// Rights the console knows are named; the others are counted for the person
// and named for the log.
func TestDescribeConnection_UnknownRights(t *testing.T) {
	for _, c := range []struct {
		message string
		known   []string
		more    int
		unknown []string
	}{
		{"create_issues,manage_moon", []string{"create_issues"}, 1, []string{"manage_moon"}},
		{"manage_moon", nil, 1, []string{"manage_moon"}},
		{"move_issues, add_comments", []string{"move_issues", "add_comments"}, 0, nil},
		{"", nil, 1, nil},
	} {
		f := goodFacts()
		f.StatusCode, f.StatusMessage = integration.StatusCodeMissingRights, c.message
		s := DescribeConnection(f, statusNow)
		l := lineOf(t, s, LineRights)
		if l.Result != ResultProblem || !slices.Equal(l.Rights, c.known) || l.MoreRights != c.more || !slices.Equal(s.UnknownRights, c.unknown) {
			t.Errorf("%q: %+v, unknown %v", c.message, l, s.UnknownRights)
		}
	}
}

// The lines carry what the sentence needs: which way, how often and when.
func TestDescribeConnection_ReadingSaysHowAndWhen(t *testing.T) {
	l := lineOf(t, DescribeConnection(goodFacts(), statusNow), LineFromJira)
	if l.EverySeconds != 120 || l.At == nil || !l.At.Equal(statusNow.Add(-time.Minute)) {
		t.Errorf("reading = %+v", l)
	}
	f := goodFacts()
	f.Reads.LastSuccessAt = ago(3 * time.Hour)
	if l := lineOf(t, DescribeConnection(f, statusNow), LineFromJira); l.At == nil || !l.At.Equal(statusNow.Add(-3*time.Hour)) {
		t.Errorf("a stopped reading must say when it last answered: %+v", l)
	}
}

// Every finished test ends the reason for another one: the page of a
// connection checks an old login by itself and must not go on doing it.
func TestDescribeConnection_AFinishedTestIsNotDueAgain(t *testing.T) {
	for name, finish := range map[string]func(*integration.Integration){
		"good": (*integration.Integration).SetConnected,
		"right missing": func(i *integration.Integration) {
			i.SetConnectedWithWarning(integration.StatusCodeMissingRights, "move_issues")
		},
		"refused": func(i *integration.Integration) { i.SetFailure("INTEGRATION_AUTH_FAILED", "refused") },
		"no answer": func(i *integration.Integration) {
			i.SetUnanswered("INTEGRATION_UNREACHABLE", "no answer", time.Now().Add(time.Minute))
		},
	} {
		t.Run(name, func(t *testing.T) {
			i := integration.NewIntegration(shared.NewID(), shared.NewID(), "Jira", integration.CategoryTicketing, integration.ProviderJira, integration.AuthTypeToken)
			i.SetConnected()
			now := time.Now().Add(25 * time.Hour)
			facts := func() ConnectionFacts {
				return ConnectionFacts{Status: i.Status().String(), StatusCode: i.StatusCode(), StatusMessage: i.StatusMessage(), TestedAt: i.LastSyncAt(), HasDefaultProject: true}
			}
			if !DescribeConnection(facts(), now).CheckDue {
				t.Fatal("a proof of 25 hours ago must be due")
			}
			finish(i)
			if s := DescribeConnection(facts(), time.Now()); s.CheckDue {
				t.Fatalf("still due after the test: %+v", lineOf(t, s, LineLogin))
			}
		})
	}
}

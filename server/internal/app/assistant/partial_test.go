package assistant

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
)

// page is a findings result of n rows, starting at row from, of total.
func page(from, n, total int, extra string) string {
	rows := make([]string, 0, n)
	for i := from; i < from+n; i++ {
		rows = append(rows, fmt.Sprintf(`{"id":"cccccccc-0000-4000-8000-%012d","title":"Row %c%c"}`, i, 'a'+i/26, 'a'+i%26))
	}
	return fmt.Sprintf(`{"total":%d%s,"untrusted_data":{"findings":[%s]}}`, total, extra, strings.Join(rows, ","))
}

// Scenario 27: an answer says how much it read of what matches.
func TestSteps_HowMuchWasRead(t *testing.T) {
	ctx := context.Background()
	list := func(args string) func(string) string { return tool("list_findings", args) }
	t.Run("one page", func(t *testing.T) {
		r := newRig(t, list(`{"severity":"high"}`), answer("Here."))
		r.who.results["list_findings"] = page(0, 20, 30, "")
		r.ask(t, ctx, "q")
		v, err := r.svc.Conversation(ctx, r.caller, r.conv, r.who) // as reopened
		if err != nil {
			t.Fatal(err)
		}
		m := v.Messages[1]
		if s := m.Steps[0]; !m.PartOfData || s.Read != 20 || s.Total != 30 || s.Cut || s.Capped {
			t.Errorf("part %v step %+v", m.PartOfData, m.Steps[0])
		}
	})
	t.Run("every page", func(t *testing.T) {
		r := newRig(t, list(`{"severity":"high","page":1}`), list(`{"page":2,"severity":"high"}`), answer("Here."))
		pages := []string{page(0, 20, 30, ""), page(20, 10, 30, "")}
		r.who.onCall = func(p *person) { p.results["list_findings"] = pages[len(p.calls)-1] }
		if m, _ := r.ask(t, ctx, "q"); m.PartOfData || m.Steps[0].Read != 30 || m.Steps[1].Total != 0 {
			t.Errorf("part %v steps %+v", m.PartOfData, m.Steps)
		}
	})
	t.Run("the same page twice", func(t *testing.T) {
		r := newRig(t, list(`{"severity":"high"}`), list(`{"severity":"high"}`), answer("Here."))
		r.who.results["list_findings"] = page(0, 20, 30, "")
		if m, _ := r.ask(t, ctx, "q"); !m.PartOfData || m.Steps[0].Read != 20 {
			t.Errorf("part %v steps %+v", m.PartOfData, m.Steps)
		}
	})
	t.Run("a total that is a lower bound", func(t *testing.T) {
		r := newRig(t, list(`{}`), answer("Here."))
		r.who.results["list_findings"] = page(0, 20, 10000, `,"total_capped":true`)
		if m, _ := r.ask(t, ctx, "q"); !m.PartOfData || !m.Steps[0].Capped || m.Steps[0].Total != 10000 {
			t.Errorf("steps %+v", m.Steps)
		}
	})
	t.Run("too long to use whole", func(t *testing.T) {
		r := newRig(t, list(`{}`), answer("Here."))
		r.who.results["list_findings"] = strings.Replace(page(0, 2, 2, ""), "Row aa", "Row "+strings.Repeat("long ", 60000), 1)
		if m, _ := r.ask(t, ctx, "q"); !m.PartOfData || !m.Steps[0].Cut {
			t.Errorf("part %v cut %v", m.PartOfData, m.Steps[0].Cut)
		}
	})
}

// A source's asset is a name like any other: masked on the way out when an
// earlier answer holds it, and a trace of the record in the text.
func TestHistory_TheAssetOfASourceIsMaskedAndCounts(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, tool("list_findings", `{}`), answer("Look at [[finding:"+findingA+"]] on buildhost."), answer("It is on buildhost."))
	r.who.assets = map[Ref]string{{RefFinding, findingA}: "buildhost"}
	r.ask(t, ctx, "One?")
	m, _ := r.ask(t, ctx, "Where?")
	if strings.Contains(r.model.sent[2].UserPrompt, "buildhost") {
		t.Error("the asset of an earlier source left unmasked")
	}
	if !slices.ContainsFunc(m.Citations, func(c Citation) bool { return c.ID == findingA && c.Asset == "buildhost" }) {
		t.Errorf("the answer names the asset, the record is not among its sources: %+v", m.Citations)
	}
}

// Scenario 30.
func TestStatus_BudgetSaysWhenItStartsAgain(t *testing.T) {
	r := newRig(t)
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r.org.reason, r.org.resets = aitriage.ConfigReasonBudgetExhausted, &at
	st, err := r.svc.Status(context.Background(), r.caller.TenantID)
	if err != nil || st.Enabled || st.Reason != ReasonBudget || st.ResetsAt == nil || !st.ResetsAt.Equal(at) {
		t.Fatalf("status %+v, %v", st, err)
	}
	r.org.reason = ""
	if st, _ := r.svc.Status(context.Background(), r.caller.TenantID); !st.Enabled || st.ResetsAt != nil {
		t.Fatalf("status %+v", st)
	}
}

// Nobody chose yet, or an administrator chose off: only the first is offered
// to be set up.
func TestStatus_DeclinedOnlyWhenChosen(t *testing.T) {
	for _, reason := range []string{"", aitriage.ConfigReasonNotEnabled} {
		r := newRig(t)
		r.org.reason, r.org.set.Enabled, r.org.set.UpdatedAt = reason, false, nil
		if st, err := r.svc.Status(context.Background(), r.caller.TenantID); err != nil || st.Enabled || st.Declined {
			t.Fatalf("nobody chose: %+v, %v", st, err)
		}
		at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		r.org.set.UpdatedAt = &at
		if st, err := r.svc.Status(context.Background(), r.caller.TenantID); err != nil || !st.Declined {
			t.Fatalf("chosen off: %+v, %v", st, err)
		}
	}
}

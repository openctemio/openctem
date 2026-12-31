package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// manyReader knows several findings, each read by its own id.
type manyReader struct {
	moveReader
	findings map[string]*vulnerability.Finding
}

func (m manyReader) GetFindingWithScope(_ context.Context, _, id, _ string, _ bool) (*vulnerability.Finding, error) {
	if f := m.findings[id]; f != nil {
		return f, nil
	}
	return nil, shared.ErrNotFound
}

type manyBench struct {
	h      *MCPHandler
	conf   *fakeConfirmer
	ids    []string
	moved  []string
	fails  map[string]error
	policy tenant.MCPSettings
	asks   bool // the person switched asking on
	now    time.Time
	takes  time.Duration // what one change takes, on the fake clock
}

// moverOf records which findings were moved, with what.
type moverOf struct {
	*fakeMover
	b *manyBench
}

func (m moverOf) UpdateFindingStatus(ctx context.Context, id, tenantID string, in finding.UpdateFindingStatusInput) (*vulnerability.Finding, error) {
	if err := m.b.fails[id]; err != nil {
		return nil, err
	}
	m.b.moved = append(m.b.moved, id+" "+in.Status+" "+in.Resolution)
	m.b.now = m.b.now.Add(m.b.takes)
	return m.fakeMover.UpdateFindingStatus(ctx, id, tenantID, in)
}

func newManyBench(t *testing.T, n int) *manyBench {
	t.Helper()
	b := &manyBench{conf: &fakeConfirmer{approved: map[string]string{}}, fails: map[string]error{}}
	findings := map[string]*vulnerability.Finding{}
	for range n {
		f := makeScannerFinding(t)
		findings[f.ID().String()] = f
		b.ids = append(b.ids, f.ID().String())
	}
	m := &fakeMover{moved: makeScannerFinding(t)}
	b.h = newTestMCP(&fakeFindingReader{})
	b.h.SetWriteTools(b.conf, &fakeCommenter{})
	b.h.SetFindingStatusTool(moverOf{m, b}, m)
	b.h.findings = manyReader{moveReader{&fakeFindingReader{finding: m.moved}, []findinglifecycle.Decision{moveTo(vulnerability.FindingStatusConfirmed)}}, findings}
	return b
}

// args gives every finding its own reason.
func (b *manyBench) args(ids ...string) string {
	entries := make([]string, len(ids))
	for i, id := range ids {
		entries[i] = fmt.Sprintf(`{"finding_id":%q,"status":"confirmed","reason":"reason %d"}`, id, slices.Index(b.ids, id))
	}
	return `{"changes":[` + strings.Join(entries, ",") + `]}`
}

var bulkPerms = []string{"findings:read", "findings:status", "findings:bulk_update"}

func (b *manyBench) ctx(perms []string) context.Context {
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, wtTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, wtUser)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
	ctx = context.WithValue(ctx, mcpPolicyKey{}, b.policy)
	return context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: "g1", TenantID: wtTenant, UserID: wtUser, ClientID: "c1",
		HeldAll: true, Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, Permissions: perms, RunsAtOnce: !b.asks})
}

// call runs the tool as the server does: the decision first, then the tool.
func (b *manyBench) call(t *testing.T, perms []string, args string) (map[string]any, string, bool) {
	t.Helper()
	ctx, tool := b.ctx(perms), b.h.toolNamed("update_findings")
	res, canonical, done := b.h.beforeAct(httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", nil), tool, wtTenant, json.RawMessage(args))
	var text string
	var isErr bool
	if done {
		var wire map[string]any
		blob, _ := json.Marshal(map[string]any{"result": res})
		_ = json.Unmarshal(blob, &wire)
		text, isErr = resultText(wire)
	} else {
		raw, terr := b.h.callTool(ctx, wtTenant, tool, canonical)
		if terr != nil {
			return nil, terr.Code + ": " + terr.Message, true
		}
		text = string(raw)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(text), &out)
	return out, text, isErr
}

// Eight findings, eight reasons: one call, done at once, each with its own.
func TestUpdateFindings_ManyAtOnce(t *testing.T) {
	b := newManyBench(t, 8)
	out, text, isErr := b.call(t, bulkPerms, b.args(b.ids...))
	if isErr || out["state"] != answerDone || out["done"] != float64(8) || len(b.moved) != 8 || b.conf.requests != 0 {
		t.Fatalf("%s, moved %v, %d confirmations", text, b.moved, b.conf.requests)
	}
	for i, id := range b.ids {
		if want := fmt.Sprintf("%s confirmed reason %d", id, i); b.moved[i] != want {
			t.Errorf("moved %q, want %q", b.moved[i], want)
		}
	}
}

// What cannot be changed is named with why, and the others change.
func TestUpdateFindings_ManyPartly(t *testing.T) {
	b := newManyBench(t, 3)
	b.fails[b.ids[1]] = shared.ErrConflict // it moved while the list ran
	gone := shared.NewID().String()
	out, text, isErr := b.call(t, bulkPerms, b.args(append(slices.Clone(b.ids), gone)...))
	if isErr || out["state"] != answerPartly || out["done"] != float64(2) || len(b.moved) != 2 || !strings.HasPrefix(out["say"].(string), "PARTLY DONE. 2 of 4") {
		t.Fatalf("%s, moved %v", text, b.moved)
	}
	why := map[string]any{}
	for _, u := range out["unchanged"].([]any) {
		m := u.(map[string]any)
		why[m["finding_id"].(string)] = m["why"]
	}
	if len(why) != 2 || why[b.ids[1]] != leftChanged || why[gone] != mcpErrNotFound {
		t.Errorf("unchanged %v", why)
	}

	b.moved, b.fails = nil, map[string]error{}
	out, text, _ = b.call(t, bulkPerms, b.args(gone, shared.NewID().String()))
	if out["state"] != answerNothingChanged || len(out["unchanged"].([]any)) != 2 || len(b.moved) != 0 {
		t.Errorf("none can change: %s", text)
	}
}

// More than one finding needs the right to update in bulk; one does not.
func TestUpdateFindings_ManyNeedsBulkPermission(t *testing.T) {
	b := newManyBench(t, 2)
	few := []string{"findings:read", "findings:status"}
	_, text, isErr := b.call(t, few, b.args(b.ids...))
	if !isErr || !strings.Contains(text, "findings:bulk_update") || !strings.Contains(text, "once for each finding") || len(b.moved) != 0 {
		t.Fatalf("%s, moved %v", text, b.moved)
	}
	if out, text, isErr := b.call(t, few, b.args(b.ids[0])); isErr || out["state"] != answerDone || out["finding_id"] == nil {
		t.Errorf("one: %s", text)
	}
}

// Where the person is asked first, or many at once is not for AI, a list does
// nothing and says to send one finding in each call; one is as before.
func TestUpdateFindings_ManyOnlyWhereItRunsAtOnce(t *testing.T) {
	for name, c := range map[string]struct {
		asks bool
		pol  tenant.MCPSettings
		one  int // confirmations a single finding still asks for
	}{
		"the person asks":                        {asks: true, one: 1},
		"the organization asks for many at once": {pol: tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupBulk): string(aiact.WayAsk)}}},
		"the organization keeps many from AI":    {pol: tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupBulk): string(aiact.WayNever)}}},
	} {
		b := newManyBench(t, 2)
		b.asks, b.policy = c.asks, c.pol
		_, text, isErr := b.call(t, bulkPerms, b.args(b.ids...))
		if !isErr || !strings.Contains(text, "one record in each call") || len(b.moved) != 0 || b.conf.requests != 0 {
			t.Errorf("%s: %s, moved %v, %d confirmations", name, text, b.moved, b.conf.requests)
		}
		// one finding is asked about, or done where only many are held back
		_, text, _ = b.call(t, bulkPerms, b.args(b.ids[0]))
		if b.conf.requests != c.one || len(b.moved) != 1-c.one {
			t.Errorf("%s, one: %s, moved %v, %d confirmations", name, text, b.moved, b.conf.requests)
		}
	}
}

// The daily limit counts findings, not only calls, and refuses a whole call.
func TestActLimit_CountsRecords(t *testing.T) {
	b := newManyBench(t, 200)
	if MCPActRecordsPerDay != 50_000 {
		t.Fatalf("records a day: %d", MCPActRecordsPerDay)
	}
	for i := range MCPActRecordsPerDay / 200 {
		if _, text, isErr := b.call(t, bulkPerms, b.args(b.ids...)); isErr {
			t.Fatalf("call %d: %s", i, text)
		}
	}
	b.moved = nil
	_, text, isErr := b.call(t, bulkPerms, b.args(b.ids[0]))
	if !isErr || !strings.Contains(text, mcpErrRateLimited) || !strings.Contains(text, "50000 records a day") ||
		!strings.Contains(text, `"retry_after_seconds"`) || len(b.moved) != 0 {
		t.Errorf("record 50001: %s, moved %v", text, b.moved)
	}

	b = newManyBench(t, 3)
	b.h.SetActRecordLimit(newMemoryActCounter(2, time.Hour))
	if _, text, isErr := b.call(t, bulkPerms, b.args(b.ids...)); !isErr || len(b.moved) != 0 {
		t.Errorf("three of two left: %s, moved %v", text, b.moved)
	}
	if reportedFindings(json.RawMessage(`{"finding_ids":["a","b"]}`)) != 2 {
		t.Error("a report of two findings counts one")
	}
}

// The earlier shape of a call for one finding still works, with one digest.
func TestUpdateFindings_EarlierShapeSameDigest(t *testing.T) {
	b := newManyBench(t, 1)
	tool, id := b.h.toolNamed("update_findings"), b.ids[0]
	_, was, err := strictArgs(tool, json.RawMessage(`{"finding_ids":["`+id+`"],"status":"confirmed","reason":"why"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, now, err := strictArgs(tool, json.RawMessage(`{"changes":[{"finding_id":"`+strings.ToUpper(id)+`","status":"confirmed","reason":" why "}]}`))
	if err != nil || string(was) != string(now) {
		t.Errorf("%s / %s (%v)", was, now, err)
	}
}

// A call that names too many findings, or is too large, costs nothing.
func TestActLimit_MalformedCostsNothing(t *testing.T) {
	b := newManyBench(t, 201)
	b.h.SetActRecordLimit(newMemoryActCounter(250, time.Hour))
	long := make([]string, 150)
	for i, id := range b.ids[:150] {
		long[i] = fmt.Sprintf(`{"finding_id":%q,"status":"confirmed","reason":%q}`, id, strings.Repeat("x", 900))
	}
	for want, args := range map[string]string{
		"1 to 200":  b.args(b.ids...),
		"too large": `{"changes":[` + strings.Join(long, ",") + `]}`,
	} {
		_, text, isErr := b.call(t, bulkPerms, args)
		if !isErr || !strings.Contains(text, want) || !strings.Contains(text, mcpErrInvalidArgument) {
			t.Fatalf("%s: %s", want, text)
		}
	}
	if _, text, isErr := b.call(t, bulkPerms, b.args(b.ids[:200]...)); isErr || len(b.moved) != 200 {
		t.Errorf("after the refusals: %s, moved %d", text, len(b.moved))
	}
}

// The same call sent again with the confirmation the person gave is carried out.
func TestUpdateFindings_ConfirmedCallRuns(t *testing.T) {
	b := newManyBench(t, 1)
	b.asks = true
	// The fake confirmer keeps no card to compare the finding with.
	b.h.toolNamed("update_findings").changed = nil
	raw := strings.TrimSuffix(b.args(b.ids...), "}") + `,"confirmation_id":"` + wtConfirmation + `"}`
	args, _, err := strictArgs(b.h.toolNamed("update_findings"), json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	b.conf.approved[wtConfirmation] = mcpoauthapp.ArgsDigest("update_findings", args)
	if _, text, isErr := b.call(t, bulkPerms, raw); isErr || len(b.moved) != 1 {
		t.Fatalf("%s, moved %v", text, b.moved)
	}
}

// A list stops starting changes well before the request times out, names what
// it did not reach, and still tells people about what it changed.
func TestUpdateFindings_StopsBeforeTheRequestTimesOut(t *testing.T) {
	for name, c := range map[string]struct {
		timeout time.Duration // of the request, 0 = none set
		reached int
	}{
		"the budget":              {0, 3},
		"a shorter request limit": {15 * time.Second, 2},
	} {
		t.Run(name, func(t *testing.T) {
			b := newManyBench(t, 5)
			b.now, b.takes = time.Now(), 8*time.Second
			b.h.listClock = func() time.Time { return b.now }
			var timed, sent bool
			b.h.gatherNotices = func(ctx context.Context) (context.Context, func()) {
				_, timed = ctx.Deadline()
				return ctx, func() { sent = true }
			}
			ctx := b.ctx(bulkPerms)
			if c.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, c.timeout)
				defer cancel()
			}
			res, err := b.h.toolFindingStatus(ctx, wtTenant, json.RawMessage(b.args(b.ids...)))
			if err != nil {
				t.Fatal(err)
			}
			blob, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			out := string(blob)
			if len(b.moved) != c.reached || strings.Count(out, `"why":"not_reached"`) != 5-c.reached {
				t.Fatalf("moved %d: %s", len(b.moved), out)
			}
			for _, id := range b.ids {
				if strings.Count(out, id) != 1 {
					t.Errorf("%s is not named exactly once: %s", id, out)
				}
			}
			if !strings.Contains(out, `partly_done`) || !strings.Contains(out, "not reached in time; send it again") || !strings.Contains(out, "Send those again") {
				t.Errorf("answer: %s", out)
			}
			if timed || !sent {
				t.Errorf("notices: gathered on a context with a limit = %t, sent = %t", timed, sent)
			}
		})
	}
}

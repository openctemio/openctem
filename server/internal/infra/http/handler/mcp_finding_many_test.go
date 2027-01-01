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
	tool   string
	conf   *fakeConfirmer
	m      *fakeMover
	read   manyReader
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
	b := &manyBench{tool: "update_findings", conf: &fakeConfirmer{}, fails: map[string]error{}}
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
	b.m = m
	b.read = manyReader{moveReader{&fakeFindingReader{finding: m.moved}, []findinglifecycle.Decision{moveTo(vulnerability.FindingStatusConfirmed)}}, findings}
	b.h.findings = b.read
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
	return context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: wtGrant, TenantID: wtTenant, UserID: wtUser, ClientID: "c1",
		HeldAll: true, Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, Permissions: perms, RunsAtOnce: !b.asks})
}

// call runs the tool as the server does: the decision first, then the tool.
func (b *manyBench) call(t *testing.T, perms []string, args string) (map[string]any, string, bool) {
	t.Helper()
	ctx, tool := b.ctx(perms), b.h.toolNamed(b.tool)
	res, run := b.h.beforeAct(httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", nil), tool, wtTenant, json.RawMessage(args))
	var text string
	var isErr bool
	if run == nil {
		var wire map[string]any
		blob, _ := json.Marshal(map[string]any{"result": res})
		_ = json.Unmarshal(blob, &wire)
		text, isErr = resultText(wire)
	} else {
		raw, terr := run(ctx)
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
	if isErr || out["state"] != answerDone || out["done"] != float64(8) || len(b.moved) != 8 || b.conf.asked() != 0 {
		t.Fatalf("%s, moved %v, %d confirmations", text, b.moved, b.conf.asked())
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
	if isErr || out["state"] != answerPartlyDone || out["done"] != float64(2) || len(b.moved) != 2 || !strings.HasPrefix(out["say"].(string), "DONE ONLY IN PART. 2 of 4") {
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

// Where the person is asked first, a list waits for them on one page; where
// many at once is not for AI, it does nothing and says to send one finding in
// each call.
func TestUpdateFindings_ManyWhereItDoesNotRunAtOnce(t *testing.T) {
	for name, c := range map[string]struct {
		asks bool
		pol  tenant.MCPSettings
		list int // confirmations a list asks for
		one  int // confirmations a single finding asks for
	}{
		"the person asks":                        {asks: true, list: 1, one: 1},
		"the organization asks for many at once": {pol: tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupBulk): string(aiact.WayAsk)}}, list: 1},
		"the organization keeps many from AI":    {pol: tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupBulk): string(aiact.WayNever)}}},
	} {
		b := newManyBench(t, 2)
		b.asks, b.policy = c.asks, c.pol
		out, text, isErr := b.call(t, bulkPerms, b.args(b.ids...))
		if len(b.moved) != 0 || b.conf.asked() != c.list {
			t.Errorf("%s: %s, moved %v, %d confirmations", name, text, b.moved, b.conf.asked())
		}
		if c.list == 1 && (isErr || out["status"] != statusConfirmationRequired) {
			t.Errorf("%s: %s", name, text)
		}
		if c.list == 0 && (!isErr || !strings.Contains(text, "one record in each call")) {
			t.Errorf("%s: %s", name, text)
		}
		// naming a confirmation that is not of this call does not get a list through
		withID := strings.TrimSuffix(b.args(b.ids...), "}") + `,"confirmation_id":"` + shared.NewID().String() + `"}`
		if _, text, isErr := b.call(t, bulkPerms, withID); !isErr || len(b.moved) != 0 {
			t.Errorf("%s, with an id: %s, moved %v", name, text, b.moved)
		}
		// one finding is asked about, or done where only many are held back
		_, text, _ = b.call(t, bulkPerms, b.args(b.ids[0]))
		if b.conf.asked() != c.list+c.one || len(b.moved) != 1-c.one {
			t.Errorf("%s, one: %s, moved %v, %d confirmations", name, text, b.moved, b.conf.asked())
		}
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
	b.policy.ActsLimits = map[string]int{"day": 250}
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

// asked counts the confirmations that wait for the person.
func (f *fakeConfirmer) asked() int {
	n := 0
	for _, v := range f.rows {
		if v.Status == mcpoauth.ConfirmationPending {
			n++
		}
	}
	return n
}

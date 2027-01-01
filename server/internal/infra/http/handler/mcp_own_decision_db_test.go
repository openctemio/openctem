package handler

// A person's decision through their own AI connection, against real Postgres
// (docs/rfcs/RFC-062-mcp-authorization.md, "Proposal tools";
// docs/specs/ai-acts.md). It is evaluated with the rules of the person's own
// request in the console, narrowed by what the connection was granted: where
// the organization lets one person decide, the person confirms the exact
// action and it is applied; everywhere else it is a request. The person may
// settle their own earlier request of an application on the web only where no
// second person is demanded. Automations decide nothing.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// pageConfirmer is the confirmation page of the person, safe for calls sent at
// once. A press acts with the rights of the connection that called last.
type pageConfirmer struct {
	mu     sync.Mutex
	f      fakeConfirmer
	pages  int // confirmations a person was asked for
	caller *mcpoauthapp.Principal
}

func (c *pageConfirmer) RequestConfirmation(ctx context.Context, o mcpoauthapp.Origin, a mcpoauthapp.Proposal, actor mcpoauthapp.Actor) (*mcpoauthapp.PendingConfirmation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pages++
	return c.f.RequestConfirmation(ctx, o, a, actor)
}

func (c *pageConfirmer) RecordChange(ctx context.Context, o mcpoauthapp.Origin, a mcpoauthapp.Proposal) (shared.ID, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.RecordChange(ctx, o, a)
}

func (c *pageConfirmer) GetConfirmation(ctx context.Context, tenantID, userID, id shared.ID) (*mcpoauthapp.ConfirmationView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.GetConfirmation(ctx, tenantID, userID, id)
}

func (c *pageConfirmer) ConfirmationStatus(ctx context.Context, p *mcpoauthapp.Principal, id string) (*mcpoauthapp.ConfirmationView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.ConfirmationStatus(ctx, p, id)
}

func (c *pageConfirmer) ConfirmationPage(tenantID, id string) string {
	return c.f.ConfirmationPage(tenantID, id)
}

func (c *pageConfirmer) ReplaceConfirmation(ctx context.Context, v *mcpoauthapp.ConfirmationView, a mcpoauthapp.Proposal) (*mcpoauthapp.ConfirmationView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.ReplaceConfirmation(ctx, v, a)
}

func (c *pageConfirmer) ClaimConfirmation(ctx context.Context, v *mcpoauthapp.ConfirmationView, actor mcpoauthapp.Actor, chosen ...string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.ClaimConfirmation(ctx, v, actor, chosen...)
}

func (c *pageConfirmer) SaveConfirmationResult(ctx context.Context, tenantID, id shared.ID, result json.RawMessage) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.SaveConfirmationResult(ctx, tenantID, id, result)
}

func (c *pageConfirmer) ConfirmationStopped(ctx context.Context, tenantID, userID, id shared.ID, reason string, actor mcpoauthapp.Actor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.f.ConfirmationStopped(ctx, tenantID, userID, id, reason, actor)
}

func (c *pageConfirmer) PrincipalOfConnection(context.Context, shared.ID, shared.ID, shared.ID) (*mcpoauthapp.Principal, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := *c.caller
	return &p, nil
}

// newest is the id of the newest confirmation, code what its page said.
func (c *pageConfirmer) newest() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.last
}

func (c *pageConfirmer) code(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.rows[id].SummaryCode
}

// press presses Confirm as the person in the console, with the organization's
// choice for AI changes.
func (o *ownFixture) press(p ownPerson, id string) error {
	ctx := context.WithValue(o.session(p), mcpPolicyKey{}, tenantdom.MCPSettings{ActsMode: p.orgMode, Acts: p.orgActs})
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp-access/confirmations/"+id+"/approve", nil)
	tenantID, userID, cid := shared.MustIDFromString(p.tenant), shared.MustIDFromString(p.user), shared.MustIDFromString(id)
	v, err := o.conf.GetConfirmation(ctx, tenantID, userID, cid)
	if err != nil {
		return err
	}
	_, err = o.mcp.Press(r, tenantID, userID, cid, v.ViewDigest)
	return err
}

// dbApprovalSettings reads the organization's levels as the tenant service does.
type dbApprovalSettings struct{ db *sql.DB }

func (s dbApprovalSettings) GetFindingApprovalSettings(ctx context.Context, tenantID string) (*tenantdom.FindingApprovalSettings, error) {
	var raw []byte
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(settings->'finding_approvals', '{}'::jsonb) FROM tenants WHERE id = $1`, tenantID).Scan(&raw); err != nil {
		return nil, err
	}
	var out tenantdom.FindingApprovalSettings
	return &out, json.Unmarshal(raw, &out)
}

type anyCodeTOTP struct{}

func (anyCodeTOTP) VerifyFreshTOTP(context.Context, string, string, string) error { return nil }

// ownPerson is a signed-in person with their rights and what their connection
// was granted.
type ownPerson struct {
	tenant, user string
	admin        bool
	held         []string
	scopes       []mcpoauth.Scope
	// asks is "Ask me before each change", switched on for this connection.
	asks bool
	// orgMode and orgActs are the organization's choice for AI changes.
	orgMode string
	orgActs map[string]string
}

type ownFixture struct {
	*wfDB
	t    *testing.T
	mcp  *MCPHandler
	conf *pageConfirmer
	rest *VulnerabilityHandler
}

var ownConnPerms = []string{"findings:read", "findings:write", "findings:request"}

const (
	ownGrant   = "018f5a1e-0000-7000-8000-0000000000c1"
	ownClient  = "Claude Desktop"
	ownApprove = "findings:approve"
)

func newOwnFixture(t *testing.T) *ownFixture {
	t.Helper()
	f := newWFDB(t)
	db := &postgres.DB{DB: f.raw}
	f.vuln.SetApprovalRepository(postgres.NewFindingApprovalRepository(db))
	f.vuln.SetSoloApproval(postgres.NewScopeActorRepository(db), anyCodeTOTP{}, dbApprovalSettings{f.raw})
	mcp := NewMCPHandler(f.vuln, nil, nil, nil, nil, nil, nil, logger.NewNop())
	conf := &pageConfirmer{}
	mcp.SetWriteTools(conf, f.vuln)
	mcp.SetProposalTools(f.vuln, "https://openctem.example")
	mcp.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop()))
	rest := NewVulnerabilityHandler(f.vuln, validator.New(), logger.NewNop())
	o := &ownFixture{wfDB: f, t: t, mcp: mcp, conf: conf, rest: rest}
	o.levels(f.tenantA, "off", "off")
	return o
}

func (o *ownFixture) levels(tenant, fp, accept string) {
	o.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{finding_approvals}',
		jsonb_build_object('fp_approval', $2::text, 'accept_approval', $3::text)) WHERE id = $1`, tenant, fp, accept)
}

// owner is the admin of tenant A with a connection that may change things.
func (o *ownFixture) owner() ownPerson {
	return ownPerson{tenant: o.tenantA, user: o.admin, admin: true, held: []string{ownApprove},
		scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}}
}

func (o *ownFixture) finding(tenant, asset, severity string, kev bool) string {
	id := shared.NewID().String()
	o.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, severity, message, fingerprint, is_in_kev)
		VALUES ($1, $2, $3, 'manual', 'mcpp', $4, 'mcpp', $5, $6)`, id, tenant, asset, severity, "mcpp-"+id, kev)
	return id
}

func (o *ownFixture) context(p ownPerson) context.Context {
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, p.tenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, p.user)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, ownConnPerms)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, p.admin)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
	ctx = context.WithValue(ctx, mcpPolicyKey{}, tenantdom.MCPSettings{ActsMode: p.orgMode, Acts: p.orgActs})
	return context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{
		GrantID: ownGrant, TenantID: p.tenant, UserID: p.user, ClientID: "claude", ClientName: ownClient,
		Permissions: ownConnPerms, Held: append(append([]string{}, ownConnPerms...), p.held...),
		Scopes: p.scopes, RunsAtOnce: !p.asks,
	})
}

// confirmed moves a finding to the state an accepted risk starts from.
func (o *ownFixture) confirmed(id string) string {
	o.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, id)
	return id
}

// session is the person's own session in the console.
func (o *ownFixture) session(p ownPerson) context.Context {
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, p.tenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, p.user)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderLocal)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, p.admin)
	perms := append(append([]string{}, ownConnPerms...), p.held...)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
	return context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
}

type ownAnswer struct {
	isErr bool
	text  string
	data  map[string]any
}

func (a ownAnswer) status() string { s, _ := a.data["status"].(string); return s }

func (o *ownFixture) propose(p ownPerson, args map[string]any) ownAnswer {
	o.t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "propose_finding_status", "arguments": args}})
	if err != nil {
		o.t.Error(err)
		return ownAnswer{isErr: true}
	}
	ctx := o.context(p)
	o.conf.mu.Lock()
	o.conf.caller = middleware.GetMCPPrincipal(ctx)
	o.conf.mu.Unlock()
	rec := httptest.NewRecorder()
	o.mcp.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", bytes.NewReader(body)))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["result"] == nil {
		return ownAnswer{isErr: true, text: rec.Body.String()}
	}
	text, isErr := resultText(out)
	a := ownAnswer{isErr: isErr, text: text}
	_ = json.Unmarshal([]byte(text), &a.data)
	if d, ok := a.data["data"].(map[string]any); ok {
		a.data = d
	}
	return a
}

// ownEnd is an end of an accepted risk within every cap.
func ownEnd() string { return time.Now().Add(14 * 24 * time.Hour).UTC().Format(time.RFC3339) }

func fpArgs(finding string) map[string]any {
	return map[string]any{"finding_id": finding, "status": "false_positive", "closure_reason": "detection_error",
		"justification": "The banner is from the load balancer; the backend is patched."}
}

func riskArgs(finding string) map[string]any {
	return map[string]any{"finding_id": finding, "status": "accepted",
		"closure_reason": string(vulnerability.PersonClosureReasons(vulnerability.FindingStatusAccepted)[0]),
		"justification":  "The service is retired next month; the risk is accepted until then.", "expires_at": ownEnd()}
}

func withConfirmation(args map[string]any, id string) map[string]any {
	out := map[string]any{"confirmation_id": id}
	for k, v := range args {
		out[k] = v
	}
	return out
}

// decide runs the whole exchange: the call, the press when the page asked for
// one, and the call with the confirmation. It returns the last answer and the
// code of the page, empty when none was asked.
func (o *ownFixture) decide(p ownPerson, args map[string]any) (ownAnswer, string) {
	o.t.Helper()
	a := o.propose(p, args)
	if a.status() != statusConfirmationRequired {
		return a, ""
	}
	id := o.conf.newest()
	if err := o.press(p, id); err != nil {
		o.t.Fatalf("press: %v", err)
	}
	return o.propose(p, withConfirmation(args, id)), o.conf.code(id)
}

func (o *ownFixture) statusOf(finding string) string {
	o.t.Helper()
	var s string
	if err := o.raw.QueryRowContext(context.Background(), `SELECT status FROM findings WHERE id = $1`, finding).Scan(&s); err != nil {
		o.t.Fatal(err)
	}
	return s
}

type storedRequest struct {
	id, status, via, approvedBy string
	alone                       bool
}

func (o *ownFixture) requests(finding string) []storedRequest {
	o.t.Helper()
	rows, err := o.raw.QueryContext(context.Background(), `SELECT id::text, status, COALESCE(requested_via, ''), COALESCE(approved_by::text, ''), single_person
		FROM finding_status_approvals WHERE finding_id = $1 ORDER BY created_at`, finding)
	if err != nil {
		o.t.Fatal(err)
	}
	defer rows.Close()
	var out []storedRequest
	for rows.Next() {
		var r storedRequest
		if err := rows.Scan(&r.id, &r.status, &r.via, &r.approvedBy, &r.alone); err != nil {
			o.t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		o.t.Fatal(err)
	}
	return out
}

// wantState is the machine state of an answer and the words that open it.
func (o *ownFixture) wantState(a ownAnswer, state, say string) {
	o.t.Helper()
	got, _ := a.data["say"].(string)
	if a.data["state"] != state || !strings.HasPrefix(got, say) {
		o.t.Errorf("state %v say %q, want %s %q", a.data["state"], got, state, say)
	}
}

func (o *ownFixture) wantApplied(finding, by, status string, a ownAnswer, code string) {
	o.t.Helper()
	if code != "" && code != "mcp.decide_finding_status."+status {
		o.t.Errorf("the page said %q, want that the press marks the finding now", code)
	}
	if a.isErr || a.status() != "applied" {
		o.t.Errorf("answer: error=%v %s", a.isErr, a.text)
	}
	o.wantState(a, answerDone, sayDone)
	if got := o.statusOf(finding); got != status {
		o.t.Errorf("finding is %s, want %s", got, status)
	}
	r := o.requests(finding)
	if len(r) != 1 || r[0].status != "approved" || !r[0].alone || r[0].via != ownClient || r[0].approvedBy != by {
		o.t.Errorf("stored decision: %+v", r)
	}
}

func (o *ownFixture) wantPending(finding string, a ownAnswer, code string) {
	o.t.Helper()
	if strings.HasPrefix(code, "mcp.decide_") {
		o.t.Errorf("the page promised a decision (%s) for a request", code)
	}
	if a.isErr || a.status() != "proposed" {
		o.t.Errorf("answer: error=%v %s", a.isErr, a.text)
	}
	o.wantState(a, answerWaiting, sayNotDoneYet)
	if a.data["link"] == nil || a.data["link"] != a.data["review_url"] {
		o.t.Errorf("no link to the queue: %s", a.text)
	}
	if got := o.statusOf(finding); got == "false_positive" || got == "accepted" {
		o.t.Errorf("finding is %s, want unchanged", got)
	}
	if r := o.requests(finding); len(r) != 1 || r[0].status != "pending" || r[0].alone || r[0].via != ownClient {
		o.t.Errorf("stored request: %+v", r)
	}
}

func (o *ownFixture) approveOnWeb(ctx context.Context, approvalID string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", nil)
	r.SetPathValue("id", approvalID)
	w := httptest.NewRecorder()
	o.rest.ApproveApproval(w, r)
	return w
}

func TestMCPOwnDecision_DB(t *testing.T) {
	o := newOwnFixture(t)

	audited := func(t *testing.T, fid string) {
		t.Helper()
		var n int
		if err := o.raw.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding_approval.single_person_decided'
			AND actor_id = $2 AND metadata->>'finding_id' = $3 AND metadata->>'grant_id' = $4 AND metadata->>'client_name' = $5
			AND metadata->>'decided_alone' = 'true'`, o.tenantA, o.admin, fid, ownGrant, ownClient).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%d audit entries of the decision naming the person and the connection, want 1", n)
		}
	}

	for _, severity := range []string{"high", "critical"} {
		t.Run("asking off, "+severity+": done in one call", func(t *testing.T) {
			o.t = t
			fid := o.finding(o.tenantA, o.assetIn, severity, false)
			pages := o.conf.pages
			a := o.propose(o.owner(), fpArgs(fid))
			o.wantApplied(fid, o.admin, "false_positive", a, "")
			if o.conf.pages != pages {
				t.Error("the person was asked although nobody switched asking on")
			}
			audited(t, fid)
		})
	}

	personAsks := o.owner()
	personAsks.asks = true
	orgAsksAll := o.owner()
	orgAsksAll.orgMode = "ask_all"
	orgAsksStatus := o.owner()
	orgAsksStatus.orgActs = map[string]string{"status": "ask"}
	for name, who := range map[string]ownPerson{
		"the person asks": personAsks, "the organization asks": orgAsksAll, "the organization asks for status changes": orgAsksStatus,
	} {
		t.Run(name+": one press, then applied", func(t *testing.T) {
			o.t = t
			fid := o.finding(o.tenantA, o.assetIn, "critical", false)
			first := o.propose(who, fpArgs(fid))
			if first.status() != statusConfirmationRequired || o.statusOf(fid) == "false_positive" || len(o.requests(fid)) != 0 {
				t.Fatalf("the first call must only ask the person: %s (finding %s)", first.text, o.statusOf(fid))
			}
			id := o.conf.newest()
			// Without the press nothing happens.
			if a := o.propose(who, withConfirmation(fpArgs(fid), id)); a.status() == "applied" || o.statusOf(fid) == "false_positive" {
				t.Fatalf("ran without the press: %s", a.text)
			}
			if err := o.press(who, id); err != nil {
				t.Fatalf("the press is refused although nothing changed: %v", err)
			}
			if o.statusOf(fid) != "false_positive" {
				t.Fatalf("the press did not apply the decision: %s", o.statusOf(fid))
			}
			a := o.propose(who, withConfirmation(fpArgs(fid), id))
			if o.conf.code(id) == "" {
				t.Fatal("no page")
			}
			o.wantApplied(fid, o.admin, "false_positive", a, o.conf.code(id))
			audited(t, fid)
		})
	}

	t.Run("asking on for someone who may not approve: a request is filed", func(t *testing.T) {
		o.t = t
		member := ownPerson{tenant: o.tenantA, user: o.editor, scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, asks: true}
		fid := o.finding(o.tenantA, o.assetIn, "high", false)
		a, code := o.decide(member, fpArgs(fid))
		if code == "" {
			t.Fatalf("not asked: %s", a.text)
		}
		o.wantPending(fid, a, code)
	})

	t.Run("status changes kept from AI: a request, not a decision", func(t *testing.T) {
		o.t = t
		who := o.owner()
		who.orgActs = map[string]string{"status": "never"}
		fid := o.finding(o.tenantA, o.assetIn, "high", false)
		a, code := o.decide(who, fpArgs(fid))
		o.wantPending(fid, a, code)
	})

	t.Run("calls sent at once make one decision", func(t *testing.T) {
		o.t = t
		fid := o.finding(o.tenantA, o.assetIn, "high", false)
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				o.propose(o.owner(), fpArgs(fid))
			}()
		}
		wg.Wait()
		if r := o.requests(fid); len(r) != 1 || r[0].status != "approved" {
			t.Errorf("decisions: %+v", r)
		}
	})

	t.Run("who decides and who only asks", func(t *testing.T) {
		member := ownPerson{tenant: o.tenantA, user: o.editor, scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}}
		approver := member
		approver.held = []string{ownApprove}
		proposeOnly := o.owner()
		proposeOnly.scopes = []mcpoauth.Scope{mcpoauth.ScopeFindingsPropose}
		work := o.owner()
		work.scopes = []mcpoauth.Scope{mcpoauth.ScopeFindingsPropose, mcpoauth.ScopeFindingsWork}
		for name, c := range map[string]struct {
			who     ownPerson
			applied bool
		}{
			"member without the approve right":    {member, false},
			"member with the approve right":       {approver, true},
			"connection that only proposes":       {proposeOnly, false},
			"connection that works on findings":   {work, true},
			"connection that may change anything": {o.owner(), true},
		} {
			t.Run(name, func(t *testing.T) {
				o.t = t
				fid := o.finding(o.tenantA, o.assetIn, "high", false)
				a, code := o.decide(c.who, fpArgs(fid))
				if c.applied {
					o.wantApplied(fid, c.who.user, "false_positive", a, code)
				} else {
					o.wantPending(fid, a, code)
				}
			})
		}
	})

	t.Run("organization asks for a second person", func(t *testing.T) {
		o.t = t
		o.levels(o.tenantA, "all", "all")
		defer o.levels(o.tenantA, "off", "off")
		fid := o.finding(o.tenantA, o.assetIn, "high", false)
		a, code := o.decide(o.owner(), fpArgs(fid))
		o.wantPending(fid, a, code)
		reqs := o.requests(fid)
		if len(reqs) == 0 {
			t.Fatal("no request filed")
		}
		id := reqs[0].id
		if w := o.approveOnWeb(o.session(o.owner()), id); w.Code == http.StatusOK {
			t.Errorf("requester approved where a second person is demanded: %s", w.Body.String())
		}
		if _, err := o.vuln.SelfApproveSolo(o.session(o.owner()), findingapp.SelfApproveInput{TenantID: o.tenantA, ApprovalID: id, UserID: o.admin, Reason: "solo", Code: "000000"}); !errors.Is(err, vulnerability.ErrSoloApprovalNotAllowed) {
			t.Errorf("solo self-approval where a second person is demanded: %v", err)
		}
		if o.statusOf(fid) == "false_positive" {
			t.Error("finding was dismissed")
		}
	})

	t.Run("KEV under high_and_above waits, under off it is applied", func(t *testing.T) {
		o.t = t
		defer o.levels(o.tenantA, "off", "off")
		o.levels(o.tenantA, "high_and_above", "off")
		fid := o.finding(o.tenantA, o.assetIn, "low", true)
		a, code := o.decide(o.owner(), fpArgs(fid))
		o.wantPending(fid, a, code)
		o.levels(o.tenantA, "off", "off")
		fid = o.finding(o.tenantA, o.assetIn, "low", true)
		a, code = o.decide(o.owner(), fpArgs(fid))
		o.wantApplied(fid, o.admin, "false_positive", a, code)
	})

	t.Run("accepted risk keeps its end", func(t *testing.T) {
		o.t = t
		fid := o.confirmed(o.finding(o.tenantA, o.assetIn, "high", false))
		a, code := o.decide(o.owner(), riskArgs(fid))
		o.wantApplied(fid, o.admin, "accepted", a, code)
		var ends bool
		if err := o.raw.QueryRowContext(context.Background(), `SELECT expires_at IS NOT NULL FROM finding_status_approvals WHERE finding_id = $1`, fid).Scan(&ends); err != nil || !ends {
			t.Errorf("accepted risk without an end: %v %v", ends, err)
		}
	})

	t.Run("another tenant's finding does not exist", func(t *testing.T) {
		o.t = t
		a, code := o.decide(o.owner(), fpArgs(o.fB))
		if !a.isErr || !strings.Contains(a.text, "not_found") || code != "" {
			t.Errorf("%s (page %q)", a.text, code)
		}
		if o.statusOf(o.fB) == "false_positive" || len(o.requests(o.fB)) != 0 {
			t.Error("another tenant's finding was touched")
		}
	})

	t.Run("out of the person's data scope files nothing", func(t *testing.T) {
		o.t = t
		member := ownPerson{tenant: o.tenantA, user: o.operator, held: []string{ownApprove}, scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}}
		a, _ := o.decide(member, fpArgs(o.fOut))
		if !a.isErr || len(o.requests(o.fOut)) != 0 || o.statusOf(o.fOut) == "false_positive" {
			t.Errorf("out of scope: %s", a.text)
		}
	})

	t.Run("two presses of one confirmation make one decision", func(t *testing.T) {
		o.t = t
		fid := o.finding(o.tenantA, o.assetIn, "critical", false)
		if a := o.propose(personAsks, fpArgs(fid)); a.status() != statusConfirmationRequired {
			t.Fatalf("no confirmation asked: %s", a.text)
		}
		id := o.conf.newest()
		var wg sync.WaitGroup
		var pressed atomic.Int32
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if o.press(personAsks, id) == nil {
					pressed.Add(1)
				}
			}()
		}
		wg.Wait()
		if r := o.requests(fid); pressed.Load() != 1 || len(r) != 1 || r[0].status != "approved" {
			t.Errorf("%d presses, decisions: %+v", pressed.Load(), r)
		}
	})

	t.Run("the level changed after the page was shown", func(t *testing.T) {
		o.t = t
		defer o.levels(o.tenantA, "off", "off")
		fid := o.finding(o.tenantA, o.assetIn, "high", false)
		if a := o.propose(personAsks, fpArgs(fid)); a.status() != statusConfirmationRequired {
			t.Fatalf("no confirmation asked: %s", a.text)
		}
		id := o.conf.newest()
		o.levels(o.tenantA, "all", "all")
		if err := o.press(personAsks, id); err == nil {
			t.Error("the press of a page that promised a decision is accepted")
		}
		if o.statusOf(fid) == "false_positive" || len(o.requests(fid)) != 0 {
			t.Errorf("applied or filed although the page no longer says what happens: %s %+v", o.statusOf(fid), o.requests(fid))
		}
	})

	t.Run("an assignee without access to the asset decides their own", func(t *testing.T) {
		o.t = t
		defer o.levels(o.tenantA, "off", "off")
		member := ownPerson{tenant: o.tenantA, user: o.operator, held: []string{ownApprove}, scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}}
		assigned := func() string {
			fid := o.finding(o.tenantA, o.assetOut, "high", false)
			o.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, fid, o.operator)
			return fid
		}

		fid := assigned()
		a, code := o.decide(member, fpArgs(fid))
		o.wantApplied(fid, o.operator, "false_positive", a, code)

		// And settles one their application filed earlier.
		o.levels(o.tenantA, "all", "all")
		fid = assigned()
		a, code = o.decide(member, fpArgs(fid))
		o.wantPending(fid, a, code)
		o.levels(o.tenantA, "off", "off")
		reqs := o.requests(fid)
		if len(reqs) != 1 {
			t.Fatal("no request filed")
		}
		// The finding page offers it: without the offer there is no button.
		r := httptest.NewRequestWithContext(o.session(member), http.MethodGet, "/api/v1/findings/"+fid+"/approvals", nil)
		r.SetPathValue("id", fid)
		list := httptest.NewRecorder()
		o.rest.ListFindingApprovals(list, r)
		var offered []ApprovalResponse
		if err := json.Unmarshal(list.Body.Bytes(), &offered); err != nil || len(offered) != 1 || !offered[0].OwnDecisionAvailable {
			t.Errorf("the assignee is not offered their own decision: %d %s", list.Code, list.Body.String())
		}
		if w := o.approveOnWeb(o.session(member), reqs[0].id); w.Code != http.StatusOK {
			t.Fatalf("assignee cannot settle their own request: %d %s", w.Code, w.Body.String())
		}
		if o.statusOf(fid) != "false_positive" {
			t.Errorf("finding is %s", o.statusOf(fid))
		}
	})

	t.Run("an earlier request of the application is settled by its requester", func(t *testing.T) {
		o.t = t
		defer o.levels(o.tenantA, "off", "off")
		o.levels(o.tenantA, "all", "all")
		fid := o.finding(o.tenantA, o.assetIn, "high", false)
		a, code := o.decide(o.owner(), fpArgs(fid))
		o.wantPending(fid, a, code)
		o.levels(o.tenantA, "off", "off")
		reqs := o.requests(fid)
		if len(reqs) == 0 {
			t.Fatal("no request filed")
		}
		id := reqs[0].id
		// Not by a token of theirs.
		if w := o.approveOnWeb(o.context(o.owner()), id); w.Code == http.StatusOK {
			t.Fatalf("a delegated credential settled the request: %s", w.Body.String())
		}
		if w := o.approveOnWeb(o.session(o.owner()), id); w.Code != http.StatusOK {
			t.Fatalf("requester cannot settle their own request: %d %s", w.Code, w.Body.String())
		}
		got := o.requests(fid)
		if o.statusOf(fid) != "false_positive" || len(got) != 1 || !got[0].alone || got[0].status != "approved" {
			t.Errorf("after: finding %s %+v", o.statusOf(fid), got)
		}
	})

	t.Run("an automation decides nothing", func(t *testing.T) {
		o.t = t
		fid := o.finding(o.tenantA, o.assetIn, "low", false)
		got, err := o.vuln.RequestApproval(o.session(o.owner()), findingapp.RequestApprovalInput{
			TenantID: o.tenantA, FindingID: fid, RequestedStatus: "false_positive", Justification: "rule matched",
			RequestedBy: o.admin, ClosureReason: "detection_error", CanApprove: true, ByAutomation: true,
		})
		if err != nil || got.Status != vulnerability.ApprovalStatusPending {
			t.Errorf("automation request: %+v %v", got, err)
		}
	})
}

// The only member of an organization can always finish alone: an accepted
// risk made through their application waits for their own approval with an
// authenticator code, as one made in the console does.
func TestMCPOwnDecisionSoleMember_DB(t *testing.T) {
	o := newOwnFixture(t)
	tn, user, asset := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	o.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'solo', $2)`, tn, "solo-"+tn)
	o.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'solo')`, user, user+"@example.com")
	o.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'owner')`, user, tn)
	o.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'solo.example.com', 'domain', 'private', 'low')`, asset, tn)
	t.Cleanup(func() {
		bg := context.Background()
		for _, q := range []string{`DELETE FROM finding_status_approvals WHERE tenant_id = $1`, `DELETE FROM findings WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
			_, _ = o.raw.ExecContext(bg, q, tn)
		}
		_, _ = o.raw.ExecContext(bg, `DELETE FROM users WHERE id = $1`, user)
	})
	o.levels(tn, "off", "off")
	owner := ownPerson{tenant: tn, user: user, admin: true, held: []string{ownApprove}, scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}}

	// A false positive needs nobody else.
	fid := o.finding(tn, asset, "high", false)
	a, code := o.decide(owner, fpArgs(fid))
	o.wantApplied(fid, user, "false_positive", a, code)

	risk := o.confirmed(o.finding(tn, asset, "high", false))
	a, code = o.decide(owner, riskArgs(risk))
	o.wantPending(risk, a, code)
	reqs := o.requests(risk)
	if len(reqs) == 0 {
		t.Fatal("no request filed")
	}
	res, err := o.vuln.SelfApproveSolo(o.session(owner), findingapp.SelfApproveInput{TenantID: tn, ApprovalID: reqs[0].id,
		UserID: user, Reason: "only member", Code: "000000"})
	if err != nil || res.Approval.Status != vulnerability.ApprovalStatusApproved || o.statusOf(risk) != "accepted" {
		t.Fatalf("the only member cannot finish: %v (finding %s)", err, o.statusOf(risk))
	}
}

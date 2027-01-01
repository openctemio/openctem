package routes

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	ssoBase      = "/api/v1/organization/settings/sso"
	ssoSecret    = "s3cret-value-never-answered"
	ssoEntraBody = `{"provider":"entra_id","client_id":"6f9a1c52-7d0e-4b1a-9a35-1d7f0c2b8a11",` +
		`"directory_id":"0b3c6d4e-2a18-4f57-8c9a-5e21b7d04f33","client_secret":"` + ssoSecret + `"}`
)

type draftRoutes struct {
	*chainHarness
	drafts *postgres.SSODraftRepository
}

// newDraftRoutes serves the sign-in settings over the real stores; the
// provider, the proof and the sealing are stood in for.
func newDraftRoutes(t *testing.T, stepUp middleware.RecentAuthChecker) draftRoutes {
	t.Helper()
	var drafts *postgres.SSODraftRepository
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		drafts = postgres.NewSSODraftRepository(db)
		hs.OrganizationSSO = handler.NewOrganizationSSOHandler(ownersso.NewService(ownersso.Deps{
			Store:      postgres.NewSSODisconnectRepository(db),
			Usage:      postgres.NewConnectionUsageRepository(db),
			Locks:      postgres.NewSSOLockRepository(db),
			Drafts:     drafts,
			TurnOns:    postgres.NewSSOTurnOnRepository(db),
			Setup:      openSetup{},
			Proofs:     codeProofs{},
			Tester:     startedTests{draft: new(shared.ID)},
			Sealer:     markedSealer{},
			Admissions: nobodyNew{},
			AppURL:     "https://app.example.com",
		}, log), log)
		hs.StepUp = stepUp
	})
	prev := stepUpChecker
	t.Cleanup(func() { stepUpChecker = prev })
	return draftRoutes{chainHarness: h, drafts: drafts}
}

func (h draftRoutes) call(token, method, path, body string) (int, map[string]any, string) {
	h.t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, h.srv.URL+ssoBase+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(raw), ssoSecret) {
		h.t.Errorf("%s %s answered the client secret", method, path)
	}
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, string(raw)
}

func (h draftRoutes) count(org string) int {
	h.t.Helper()
	var n int
	if err := h.db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM tenant_sso_drafts WHERE tenant_id = $1`, org).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// prepare stores a Microsoft draft and answers its id.
func (h draftRoutes) prepare(token string) string {
	h.t.Helper()
	status, out, body := h.call(token, http.MethodPost, "/drafts", ssoEntraBody)
	if status != http.StatusCreated {
		h.t.Fatalf("prepare: status %d (%s)", status, body)
	}
	id, _ := out["id"].(string)
	return id
}

type codeProofs struct{}

func (codeProofs) StepUpMethodFor(context.Context, string, string) (authapp.StepUpMethod, error) {
	return authapp.StepUpTOTP, nil
}

func (codeProofs) StepUp(_ context.Context, _ auditapp.AuditContext, _, _ string, p authapp.StepUpProof) (time.Time, error) {
	if p.TOTP != "123456" {
		return time.Time{}, authapp.ErrStepUpFailed
	}
	return time.Now(), nil
}

func (codeProofs) CompanySetupFor(context.Context, string, string, string) (*authapp.CompanySetup, error) {
	return nil, nil
}

func (codeProofs) SignInConnection(context.Context, string, string) (shared.ID, shared.ID, error) {
	return shared.ID{}, shared.ID{}, nil
}

func (codeProofs) AnotherOwnerHasCode(context.Context, string, string) (bool, error) {
	return false, nil
}

func (codeProofs) EnableMFAWithProof(context.Context, auditapp.AuditContext, string, string, authapp.SetupProof, string, string) ([]string, bool, error) {
	return nil, false, authapp.ErrMFANotSupported
}

// startedTests remembers the draft of the test and, unlike the real store,
// answers any caller, so these tests show the check of the draft itself.
type startedTests struct{ draft *shared.ID }

func (s startedTests) StartDraftTest(_ context.Context, _ shared.ID, _, _ string, draftID shared.ID, _ int) (*authapp.SSOTestStart, error) {
	*s.draft = draftID
	return &authapp.SSOTestStart{TestID: "t1", URL: "/api/v1/auth/sso-test/entra_id", Token: "one-time"}, nil
}

func (s startedTests) DraftTestResult(context.Context, shared.ID, string, string) (*authapp.SSOTestResult, shared.ID, error) {
	return &authapp.SSOTestResult{TestID: "t1", Status: authapp.SSOTestPassed}, *s.draft, nil
}

type markedSealer struct{}

func (markedSealer) EncryptString(v string) (string, error) { return "sealed:" + v[:1], nil }

type nobodyNew struct{}

func (nobodyNew) NewPeople(context.Context, shared.ID, *ssodraft.Replaced, string) ([]string, string, error) {
	return nil, "", nil
}

func (nobodyNew) SameWorkspace(context.Context, shared.ID, *ssodraft.Replaced, string) (bool, error) {
	return true, nil
}

func (nobodyNew) RoomForConnection(context.Context, shared.ID) error { return nil }

// An administrator prepares and tests, an owner reviews, sends back and turns
// on, a member does nothing.
func TestSSOSettings_DraftRoutes(t *testing.T) {
	h := newDraftRoutes(t, alwaysSteppedUp{})
	org := h.organization(1)
	owner, admin, member := h.tenantToken(org, "owner"), h.tenantToken(org, "admin"), h.tenantToken(org, "member")

	if status, _, body := h.call(member, http.MethodPost, "/drafts", ssoEntraBody); status != http.StatusForbidden {
		t.Fatalf("a member prepares: status %d (%s)", status, body)
	}
	id := h.prepare(admin)
	draft := "/drafts/" + id

	expect := func(name, token, method, path, body string, want int, code string) map[string]any {
		t.Helper()
		status, out, raw := h.call(token, method, path, body)
		if status != want || (code != "" && out["code"] != code) {
			t.Errorf("%s: status %d, want %d %s (%s)", name, status, want, code, raw)
		}
		return out
	}

	second := expect("a second draft", owner, http.MethodPost, "/drafts", ssoEntraBody, http.StatusConflict, "DRAFT_EXISTS")
	if details, _ := second["details"].(map[string]any); details["draft_id"] != id {
		t.Errorf("DRAFT_EXISTS details %v, want draft_id %s", second["details"], id)
	}
	expect("an administrator reviews", admin, http.MethodGet, draft+"/review", "", http.StatusForbidden, "")
	expect("an administrator sends back", admin, http.MethodPost, draft+"/reject", `{"revision":1}`, http.StatusForbidden, "")
	expect("an administrator turns on", admin, http.MethodPost, draft+"/turn-on",
		`{"revision":1,"seen":"x","totp":"123456"}`, http.StatusForbidden, "")
	expect("an old revision", admin, http.MethodPut, draft,
		`{"client_id":"6f9a1c52-7d0e-4b1a-9a35-1d7f0c2b8a11","directory_id":"0b3c6d4e-2a18-4f57-8c9a-5e21b7d04f33","revision":9}`,
		http.StatusConflict, "DRAFT_CHANGED")
	expect("a value that is not valid", admin, http.MethodPut, draft,
		`{"client_id":"not-a-guid","directory_id":"0b3c6d4e-2a18-4f57-8c9a-5e21b7d04f33","revision":1}`,
		http.StatusBadRequest, "VALIDATION_FAILED")
	started := expect("start a test", admin, http.MethodPost, draft+"/tests", `{"revision":1}`, http.StatusCreated, "")
	if started["test_id"] != "t1" || started["token"] != "one-time" {
		t.Errorf("started test %v", started)
	}
	expect("read a test", admin, http.MethodGet, "/draft-tests/t1", "", http.StatusOK, "")
	expect("turn on without a test", owner, http.MethodPost, draft+"/turn-on",
		`{"revision":1,"seen":"x","totp":"123456"}`, http.StatusConflict, "TEST_NEEDED")
	expect("send back", owner, http.MethodPost, draft+"/reject", `{"revision":1}`, http.StatusOK, "")

	var ownerID string
	if err := h.db.QueryRowContext(context.Background(),
		`SELECT user_id FROM tenant_members WHERE tenant_id = $1 AND role = 'owner'`, org).Scan(&ownerID); err != nil {
		t.Fatal(err)
	}
	tenantID, _ := shared.IDFromString(org)
	draftID, _ := shared.IDFromString(id)
	by, _ := shared.IDFromString(ownerID)
	if ok, err := h.drafts.RecordPass(context.Background(), tenantID, draftID, 2,
		ssodraft.Test{By: by, Account: "alex@example.com", At: time.Now()}); err != nil || !ok {
		t.Fatalf("record a pass: %v %v", ok, err)
	}
	review := expect("review", owner, http.MethodGet, draft+"/review", "", http.StatusOK, "")
	seen, _ := review["seen"].(string)
	test, _ := review["test"].(map[string]any)
	if seen == "" || review["revision"] != float64(2) || test["account"] != "alex@example.com" || test["expires_at"] == nil {
		t.Errorf("review %v", review)
	}
	expect("a wrong code", owner, http.MethodPost, draft+"/turn-on",
		`{"revision":2,"seen":"`+seen+`","totp":"000000"}`, http.StatusForbidden, "STEP_UP_FAILED")
	done := expect("turn on", owner, http.MethodPost, draft+"/turn-on",
		`{"revision":2,"seen":"`+seen+`","totp":"123456"}`, http.StatusOK, "")
	connection, _ := done["connection"].(map[string]any)
	if connection["set_by"] != "organization" || connection["on"] != true {
		t.Errorf("turned on %v", done)
	}
	expect("the draft is gone", owner, http.MethodGet, draft+"/review", "", http.StatusNotFound, "")

	other := h.organization(1)
	admin2 := h.tenantToken(other, "admin")
	id2 := h.prepare(admin2)
	expect("discard an old revision", admin2, http.MethodDelete, "/drafts/"+id2+"?revision=7", "", http.StatusConflict, "DRAFT_CHANGED")
	expect("discard", admin2, http.MethodDelete, "/drafts/"+id2+"?revision=1", "", http.StatusNoContent, "")
	if n := h.count(other); n != 0 {
		t.Errorf("%d drafts after discard", n)
	}
}

// Nothing that says where to send people, or who gets in, can be typed.
func TestOwnerSetup_NoTypedAddress(t *testing.T) {
	h := newDraftRoutes(t, alwaysSteppedUp{})
	org := h.organization(1)
	owner := h.tenantToken(org, "owner")

	with := func(base, field string) string {
		return strings.TrimSuffix(base, "}") + `,"` + field + `":"https://elsewhere.example.com"}`
	}
	fields := []string{"issuer", "issuer_url", "host", "url", "tenant_identifier", "scopes",
		"allowed_domains", "role", "auto_provision"}
	refused := func(method, path, body string) {
		t.Helper()
		status, out, raw := h.call(owner, method, path, body)
		if status != http.StatusBadRequest || out["code"] != "BAD_REQUEST" {
			t.Errorf("%s %s %s: status %d, want 400 BAD_REQUEST (%s)", method, path, body, status, raw)
		}
	}
	for _, field := range fields {
		refused(http.MethodPost, "/drafts", with(ssoEntraBody, field))
	}
	google := `{"provider":"google_workspace","client_id":"1.apps.googleusercontent.com","client_secret":"x"}`
	status, out, raw := h.call(owner, http.MethodPost, "/drafts", with(google, "directory_id"))
	if status != http.StatusBadRequest || out["code"] != "VALIDATION_FAILED" {
		t.Errorf("a directory for Google: status %d (%s)", status, raw)
	}
	if n := h.count(org); n != 0 {
		t.Fatalf("%d drafts stored from refused bodies", n)
	}

	draft := "/drafts/" + h.prepare(owner)
	edit := `{"client_id":"6f9a1c52-7d0e-4b1a-9a35-1d7f0c2b8a11","directory_id":"0b3c6d4e-2a18-4f57-8c9a-5e21b7d04f33","revision":1}`
	for _, field := range append(fields, "provider") {
		refused(http.MethodPut, draft, with(edit, field))
	}
	refused(http.MethodPost, draft+"/tests", with(`{"revision":1}`, "url"))
	refused(http.MethodPost, draft+"/reject", with(`{"revision":1}`, "url"))
	refused(http.MethodPost, draft+"/turn-on", with(`{"revision":1,"seen":"x","totp":"123456"}`, "password"))
	refused(http.MethodPost, "/drafts", ssoEntraBody+`{"role":"owner"}`)
	var revision int
	if err := h.db.QueryRowContext(context.Background(),
		`SELECT revision FROM tenant_sso_drafts WHERE tenant_id = $1`, org).Scan(&revision); err != nil || revision != 1 {
		t.Errorf("revision %d after refused bodies: %v", revision, err)
	}
}

// Another organization's draft does not exist for a caller, its owner included.
func TestSSOSettings_CrossTenant(t *testing.T) {
	h := newDraftRoutes(t, alwaysSteppedUp{})
	org, other := h.organization(1), h.organization(1)
	draft := "/drafts/" + h.prepare(h.tenantToken(org, "owner"))
	stranger := h.tenantToken(other, "owner")

	edit := `{"client_id":"6f9a1c52-7d0e-4b1a-9a35-1d7f0c2b8a11","directory_id":"0b3c6d4e-2a18-4f57-8c9a-5e21b7d04f33","client_secret":"x","revision":1}`
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPut, draft, edit},
		{http.MethodDelete, draft + "?revision=1", ""},
		{http.MethodPost, draft + "/tests", `{"revision":1}`},
		{http.MethodGet, "/draft-tests/t1", ""},
		{http.MethodGet, draft + "/review", ""},
		{http.MethodPost, draft + "/reject", `{"revision":1}`},
		{http.MethodPost, draft + "/turn-on", `{"revision":1,"seen":"x","totp":"123456"}`},
	} {
		if status, _, raw := h.call(stranger, tc.method, tc.path, tc.body); status != http.StatusNotFound {
			t.Errorf("%s %s: status %d, want 404 (%s)", tc.method, tc.path, status, raw)
		}
	}
	_, out, raw := h.call(stranger, http.MethodGet, "", "")
	if drafts, ok := out["drafts"].([]any); !ok || len(drafts) != 0 {
		t.Errorf("another organization reads drafts: %s", raw)
	}
	var revision int
	if err := h.db.QueryRowContext(context.Background(),
		`SELECT revision FROM tenant_sso_drafts WHERE tenant_id = $1`, org).Scan(&revision); err != nil || revision != 1 {
		t.Errorf("the draft changed: revision %d, %v", revision, err)
	}
}

// The path of a test result names no draft: the draft is the one the test was
// of, and another organization's test id is as unknown as a made-up one.
func TestSSOSettings_CrossTenantDraftTest(t *testing.T) {
	h := newDraftRoutes(t, alwaysSteppedUp{})
	org, other := h.organization(1), h.organization(1)
	owner := h.tenantToken(org, "owner")
	draft := "/drafts/" + h.prepare(owner)
	if status, _, raw := h.call(owner, http.MethodPost, draft+"/tests", `{"revision":1}`); status != http.StatusCreated {
		t.Fatalf("start a test: status %d (%s)", status, raw)
	}
	if status, _, raw := h.call(owner, http.MethodGet, "/draft-tests/t1", ""); status != http.StatusOK {
		t.Errorf("own test: status %d (%s)", status, raw)
	}
	if status, _, raw := h.call(h.tenantToken(other, "owner"), http.MethodGet, "/draft-tests/t1", ""); status != http.StatusNotFound {
		t.Errorf("another organization's test: status %d, want 404 (%s)", status, raw)
	}
}

// Writes on a draft ask for a recent second factor. Turning on does not: it
// takes the code in the body, whatever window is open.
func TestSSOSettings_DraftsNeedStepUp(t *testing.T) {
	h := newDraftRoutes(t, steppedUpAt(time.Now().Add(-24*time.Hour)))
	org := h.organization(1)
	owner := h.tenantToken(org, "owner")
	draft := "/drafts/6f9a1c52-7d0e-4b1a-9a35-1d7f0c2b8a11"

	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/drafts", ssoEntraBody},
		{http.MethodPut, draft, `{}`},
		{http.MethodDelete, draft + "?revision=1", ""},
		{http.MethodPost, draft + "/tests", `{"revision":1}`},
		{http.MethodPost, draft + "/reject", `{"revision":1}`},
	} {
		status, out, raw := h.call(owner, tc.method, tc.path, tc.body)
		if code, _ := out["code"].(string); status != http.StatusForbidden || !strings.HasPrefix(code, "STEP_UP") {
			t.Errorf("%s %s: status %d, want a step-up refusal (%s)", tc.method, tc.path, status, raw)
		}
	}
	if status, _, raw := h.call(owner, http.MethodPost, draft+"/turn-on",
		`{"revision":1,"seen":"x","totp":"123456"}`); status != http.StatusNotFound {
		t.Errorf("turn on: status %d, want 404 for an unknown draft (%s)", status, raw)
	}
}

// Tests and turn-ons are limited per person and, for tests, per organization.
func TestSSOSettings_DraftLimits(t *testing.T) {
	h := newDraftRoutes(t, alwaysSteppedUp{})
	org := h.organization(1)
	people := []string{h.tenantToken(org, "owner"), h.tenantToken(org, "admin"), h.tenantToken(org, "admin")}
	draft := "/drafts/" + h.prepare(people[0])
	test := func(token string) int {
		status, _, _ := h.call(token, http.MethodPost, draft+"/tests", `{"revision":1}`)
		return status
	}
	for i := range 10 {
		if got := test(people[0]); got != http.StatusCreated {
			t.Fatalf("test %d: status %d", i+1, got)
		}
	}
	if got := test(people[0]); got != http.StatusTooManyRequests {
		t.Errorf("an eleventh test by one person: status %d, want 429", got)
	}
	// The organization takes 30: two more people use it up.
	for _, token := range people[1:] {
		for range 10 {
			test(token)
		}
	}
	if got := test(h.tenantToken(org, "admin")); got != http.StatusTooManyRequests {
		t.Errorf("a thirty-first test of one organization: status %d, want 429", got)
	}
	var last int
	for range 11 {
		last, _, _ = h.call(people[0], http.MethodPost, draft+"/turn-on", `{"revision":1,"seen":"x","totp":"123456"}`)
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("an eleventh turn-on: status %d, want 429", last)
	}
}

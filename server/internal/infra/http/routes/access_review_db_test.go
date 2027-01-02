package routes

// The access review (docs/architecture/access-review.md): owner or
// administrator only, scoped to the session's organization, records and never
// changes access.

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

	reviewapp "github.com/openctemio/openctem/server/internal/app/accessreview"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const accessReviewBase = "/api/v1/organization/access-reviews"

type arHarness struct {
	*grbHarness
	srv *httptest.Server
}

// arCaller is who a request comes from, as the session says.
type arCaller struct {
	user, tenant shared.ID
	role         string // membership role
}

// policy runs before the routes are built: they read the step-up rule then.
func newARHarness(t *testing.T, checker middleware.RecentAuthChecker, policy ...func()) *arHarness {
	t.Helper()
	g := newGRBHarness(t)
	withStepUpChecker(t, checker)
	for _, set := range policy {
		set()
	}
	auth := Middleware(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role := r.Header.Get("X-Test-Role")
			ctx := context.WithValue(r.Context(), middleware.UserIDKey, r.Header.Get("X-Test-User"))
			ctx = context.WithValue(ctx, middleware.TenantIDKey, r.Header.Get("X-Test-Tenant"))
			ctx = context.WithValue(ctx, middleware.RoleKey, role)
			ctx = context.WithValue(ctx, middleware.IsAdminKey, role == "owner" || role == "admin")
			// A member holds members:read through a role; that is not enough here.
			ctx = context.WithValue(ctx, middleware.PermissionsKey, []string{"team:members:read", "team:members:write"})
			ctx = context.WithValue(ctx, middleware.SessionIDKey, "s1")
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})
	db := &postgres.DB{DB: g.db}
	log := logger.NewNop()
	svc := reviewapp.NewService(postgres.NewAccessReviewRepository(db),
		auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	router := infrahttp.NewChiRouter()
	registerAccessReviewRoutes(router, handler.NewAccessReviewHandler(svc, log), auth, nil)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)
	for _, id := range []shared.ID{g.owner, g.admin, g.member, g.outsider, g.lead} {
		g.exec(`UPDATE users SET name = 'Person ' || left(id::text, 8), last_login_at = now() WHERE id = $1`, id.String())
	}
	g.exec(`UPDATE tenant_members SET role = 'admin' WHERE user_id = $1`, g.admin.String())
	return &arHarness{grbHarness: g, srv: srv}
}

func (h *arHarness) asOwner() arCaller { return arCaller{h.owner, h.tenant, "owner"} }
func (h *arHarness) asAdmin() arCaller { return arCaller{h.admin, h.tenant, "admin"} }

func (h *arHarness) do(c arCaller, method, path, body string, out any) (int, string) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, h.srv.URL+accessReviewBase+path, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("X-Test-User", c.user.String())
	req.Header.Set("X-Test-Tenant", c.tenant.String())
	req.Header.Set("X-Test-Role", c.role)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := res.Body.Read(buf)
		b.Write(buf[:n])
		if rerr != nil {
			break
		}
	}
	if out != nil && res.StatusCode < 300 {
		if err := json.Unmarshal([]byte(b.String()), out); err != nil {
			h.t.Fatalf("%s %s: %v in %q", method, path, err, b.String())
		}
	}
	return res.StatusCode, b.String()
}

// rows is every row of the open review, both groups, by user.
func (h *arHarness) rows(c arCaller) map[string]handler.AccessReviewRow {
	h.t.Helper()
	out := map[string]handler.AccessReviewRow{}
	for _, group := range []string{"to_check", "unchanged"} {
		var page handler.AccessReviewPage
		if code, body := h.do(c, http.MethodGet, "/current?group="+group, "", &page); code != http.StatusOK {
			h.t.Fatalf("current: %d %s", code, body)
		}
		for _, row := range page.Data {
			out[h.userOf(row.MemberID)] = row
		}
	}
	return out
}

func (h *arHarness) userOf(member string) string {
	h.t.Helper()
	var id string
	if err := h.db.QueryRowContext(context.Background(), `SELECT coalesce((SELECT user_id FROM tenant_members WHERE id = $1), $1)`, member).Scan(&id); err != nil {
		h.t.Fatal(err)
	}
	return id
}

func keepBody(rows ...handler.AccessReviewRow) string {
	d := make([]handler.AccessReviewDecision, len(rows))
	for i, r := range rows {
		d[i] = handler.AccessReviewDecision{MemberID: r.MemberID, Decision: "keep", AccessVersion: r.AccessVersion}
	}
	b, _ := json.Marshal(handler.AccessReviewDecisionsRequest{Decisions: d})
	return string(b)
}

func (h *arHarness) keep(c arCaller, rows ...handler.AccessReviewRow) []string {
	h.t.Helper()
	var res handler.AccessReviewDecisionsResponse
	if code, body := h.do(c, http.MethodPost, "/current/decisions", keepBody(rows...), &res); code != http.StatusOK {
		h.t.Fatalf("keep: %d %s", code, body)
	}
	out := make([]string, len(res.Data))
	for i, r := range res.Data {
		out[i] = r.Outcome
	}
	return out
}

// accessOf is everything that grants access in the organization.
func (h *arHarness) accessOf() string {
	h.t.Helper()
	var s string
	if err := h.db.QueryRowContext(context.Background(), `SELECT concat_ws('|',
		(SELECT string_agg(concat(user_id, role, status), ',' ORDER BY user_id) FROM tenant_members WHERE tenant_id = $1),
		(SELECT string_agg(concat(user_id, role_id), ',' ORDER BY user_id, role_id) FROM user_roles WHERE tenant_id = $1))`,
		h.tenant.String()).Scan(&s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

func (h *arHarness) audits(action string) []string {
	h.t.Helper()
	rows, err := h.db.QueryContext(context.Background(), `SELECT metadata::text FROM audit_logs WHERE tenant_id = $1 AND action = $2`,
		h.tenant.String(), action)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func TestAccessReview_OnlyOwnerAndAdministrator(t *testing.T) {
	h := newARHarness(t, alwaysSteppedUp{})
	if code, body := h.do(h.asOwner(), http.MethodPost, "/", "", nil); code != http.StatusCreated {
		t.Fatalf("start: %d %s", code, body)
	}
	id := shared.NewID().String()
	calls := []struct{ method, path string }{
		{http.MethodGet, "/current"},
		{http.MethodPost, "/"},
		{http.MethodPost, "/current/decisions"},
		{http.MethodPost, "/current/finish"},
		{http.MethodGet, "/" + id + "/export"},
	}
	for _, who := range []arCaller{{h.member, h.tenant, "member"}, {h.outsider, h.tenant, "viewer"}, {h.lead, h.tenant, "member"}} {
		for _, c := range calls {
			if code, _ := h.do(who, c.method, c.path, `{"decisions":[]}`, nil); code != http.StatusForbidden {
				t.Errorf("%s %s as %s = %d, want 403", c.method, c.path, who.role, code)
			}
		}
	}
	if code, _ := h.do(h.asAdmin(), http.MethodGet, "/current", "", nil); code != http.StatusOK {
		t.Errorf("administrator reads: %d", code)
	}
	if code, _ := h.do(h.asAdmin(), http.MethodPost, "/", "", nil); code != http.StatusConflict {
		t.Errorf("a second open review = %d, want 409", code)
	}
}

func TestAccessReview_Decisions(t *testing.T) {
	h := newARHarness(t, alwaysSteppedUp{})
	before := h.accessOf()
	if code, body := h.do(h.asOwner(), http.MethodPost, "/", "", nil); code != http.StatusCreated {
		t.Fatalf("start: %d %s", code, body)
	}
	rows := h.rows(h.asOwner())
	if len(rows) != 5 {
		t.Fatalf("%d rows, want the 5 members of this organization", len(rows))
	}
	for _, id := range []shared.ID{h.owner, h.admin, h.member, h.outsider, h.lead} {
		if _, ok := rows[id.String()]; !ok {
			t.Fatalf("no row for %s", id)
		}
	}
	admin, member, lead, outsider := rows[h.admin.String()], rows[h.member.String()], rows[h.lead.String()], rows[h.outsider.String()]
	if !slices.Contains(admin.Flags, "administrator") || !slices.Contains(outsider.Flags, "outside") || len(member.Flags) != 0 {
		t.Fatalf("flags: admin %v, outside %v, member %v", admin.Flags, outsider.Flags, member.Flags)
	}

	// Nobody reviews their own row, not even in a batch.
	if !rows[h.owner.String()].IsSelf {
		t.Error("the reader's own row is not marked")
	}
	if code, _ := h.do(h.asOwner(), http.MethodPost, "/current/decisions", keepBody(member, rows[h.owner.String()]), nil); code != http.StatusForbidden {
		t.Errorf("keeping the own row = %d, want 403", code)
	}

	// A flagged row is looked at on its own.
	if got := h.keep(h.asOwner(), member, admin); !slices.Equal(got, []string{"kept", "needs_single_check"}) {
		t.Errorf("batch = %v", got)
	}
	if got := h.keep(h.asOwner(), admin); !slices.Equal(got, []string{"kept"}) {
		t.Errorf("single = %v", got)
	}

	// A role that changed after the row was read is not kept on the old view.
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`,
		h.lead.String(), h.tenant.String(), h.analyst.String())
	if got := h.keep(h.asOwner(), lead); !slices.Equal(got, []string{"changed"}) {
		t.Errorf("stale keep = %v", got)
	}

	// Another organization's row, sent from this one.
	foreignUser := h.user(h.other, "internal", roledom.ViewerRoleID.String())
	foreignAdmin := h.user(h.other, "internal", roledom.OwnerRoleID.String())
	foreign := arCaller{foreignAdmin, h.other, "owner"}
	if code, _ := h.do(foreign, http.MethodPost, "/", "", nil); code != http.StatusCreated {
		t.Fatal("start in the other organization")
	}
	foreignRow := h.rows(foreign)[foreignUser.String()]
	if got := h.keep(h.asOwner(), foreignRow); !slices.Equal(got, []string{"not_found"}) {
		t.Errorf("a row of another organization = %v", got)
	}

	if code, _ := h.do(h.asOwner(), http.MethodPost, "/current/decisions", `{"decisions":[]}`, nil); code != http.StatusBadRequest {
		t.Errorf("no decisions = %d, want 400", code)
	}
	bad := fmt.Sprintf(`{"decisions":[{"member_id":%q,"decision":"removed","access_version":"x"}]}`, member.MemberID)
	if code, _ := h.do(h.asOwner(), http.MethodPost, "/current/decisions", bad, nil); code != http.StatusBadRequest {
		t.Errorf("a decision other than keep = %d, want 400", code)
	}

	var done handler.AccessReviewFinished
	if code, body := h.do(h.asOwner(), http.MethodPost, "/current/finish", "", &done); code != http.StatusOK {
		t.Fatalf("finish: %d %s", code, body)
	}
	// Silence removes nothing: the owner, the outsider and the changed lead
	// are listed as not checked, and everybody keeps what they had.
	if len(done.NotChecked) != 3 {
		t.Errorf("not checked = %+v", done.NotChecked)
	}
	h.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2 AND role_id = $3`,
		h.lead.String(), h.tenant.String(), h.analyst.String())
	if after := h.accessOf(); after != before {
		t.Errorf("the review changed access:\n%s\n%s", before, after)
	}
	if code, _ := h.do(h.asOwner(), http.MethodPost, "/current/decisions", keepBody(outsider), nil); code != http.StatusConflict {
		t.Errorf("deciding a finished review = %d, want 409", code)
	}
	var hash string
	if err := h.db.QueryRowContext(context.Background(), `SELECT result_hash FROM access_reviews WHERE id = $1`, done.Review.ID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	finished := h.audits("access_review.finished")
	if len(hash) != 64 || len(finished) != 1 || !strings.Contains(finished[0], hash) {
		t.Errorf("result hash %q, audit %v", hash, finished)
	}
	if len(h.audits("access_review.started")) != 1 || len(h.audits("access_review.decided")) != 2 {
		t.Errorf("audit: started %v, decided %v", h.audits("access_review.started"), h.audits("access_review.decided"))
	}

	// The next review marks what grew since this one.
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`,
		h.member.String(), h.tenant.String(), h.analyst.String())
	newcomer := h.user(h.tenant, "internal", roledom.ViewerRoleID.String())
	if code, _ := h.do(h.asOwner(), http.MethodPost, "/", "", nil); code != http.StatusCreated {
		t.Fatal("second review")
	}
	next := h.rows(h.asOwner())
	if !slices.Contains(next[h.member.String()].Flags, "more_access") {
		t.Errorf("member with a new role: %v", next[h.member.String()].Flags)
	}
	if !slices.Contains(next[newcomer.String()].Flags, "new") {
		t.Errorf("newcomer: %v", next[newcomer.String()].Flags)
	}
}

func TestAccessReview_Export(t *testing.T) {
	h := newARHarness(t, alwaysSteppedUp{})
	h.exec(`UPDATE users SET name = '=1+1' WHERE id = $1`, h.member.String())
	var started handler.AccessReviewInfo
	if code, body := h.do(h.asOwner(), http.MethodPost, "/", "", &started); code != http.StatusCreated {
		t.Fatalf("start: %d %s", code, body)
	}
	path := "/" + started.ID + "/export"
	if code, _ := h.do(h.asOwner(), http.MethodGet, path, "", nil); code != http.StatusConflict {
		t.Errorf("export of an open review = %d, want 409", code)
	}
	if code, body := h.do(h.asOwner(), http.MethodPost, "/current/finish", "", nil); code != http.StatusOK {
		t.Fatalf("finish: %d %s", code, body)
	}
	code, csv := h.do(h.asAdmin(), http.MethodGet, path, "", nil)
	if code != http.StatusOK {
		t.Fatalf("export: %d %s", code, csv)
	}
	if !strings.Contains(csv, "'=1+1") {
		t.Errorf("a formula in a name is not defused:\n%s", csv)
	}
	if got := h.audits("access_review.exported"); len(got) != 1 || !strings.Contains(got[0], `"rows": 5`) {
		t.Errorf("export audit = %v", got)
	}

	foreignAdmin := h.user(h.other, "internal", roledom.OwnerRoleID.String())
	if code, _ := h.do(arCaller{foreignAdmin, h.other, "owner"}, http.MethodGet, path, "", nil); code != http.StatusNotFound {
		t.Errorf("another organization exports = %d, want 404", code)
	}

	// Erasing a person blanks the stored name and address, not the result.
	var before, after string
	q := `SELECT result_hash FROM access_reviews WHERE id = $1`
	if err := h.db.QueryRowContext(context.Background(), q, started.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	h.exec(`UPDATE tenant_members SET status = 'offboarded' WHERE user_id = $1`, h.member.String())
	if err := postgres.NewMemberLifecycleRepository(&postgres.DB{DB: h.db}).
		ErasePersonalData(context.Background(), h.tenant, h.member, "Erased person"); err != nil {
		t.Fatal(err)
	}
	_, csv = h.do(h.asOwner(), http.MethodGet, path, "", nil)
	if strings.Contains(csv, "1+1") || !strings.Contains(csv, "Erased person") {
		t.Errorf("after erasure:\n%s", csv)
	}
	if err := h.db.QueryRowContext(context.Background(), q, started.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Error("erasure changed the result hash")
	}

	// A burst of downloads is limited.
	limited := false
	for range 200 {
		if code, _ := h.do(h.asOwner(), http.MethodGet, path, "", nil); code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Error("200 downloads in a row were all served")
	}
}

// The export follows the organization's sensitive rule, like the audit
// export: a stale sign-in is refused once the organization turns it on.
func TestAccessReview_ExportNeedsFreshSignIn(t *testing.T) {
	h := newARHarness(t, steppedUpAt(time.Now().Add(-24*time.Hour)), withSensitiveOn)
	code, body := h.do(h.asOwner(), http.MethodGet, "/"+shared.NewID().String()+"/export", "", nil)
	if code != http.StatusForbidden || !strings.Contains(body, "STEP_UP_REQUIRED") {
		t.Errorf("export without a fresh sign-in = %d %s", code, body)
	}
}

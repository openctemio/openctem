package routes

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The check that runs before a compensating control is changed, tested or
// deleted: it answers for controls of the caller's organization only, and it
// refuses when it cannot read what the control is linked to.

var controlPerms = []string{permission.CompensatingControlsWrite.String(), permission.CompensatingControlsRead.String()} //nolint:gochecknoglobals // test fixture

type controlRequest struct {
	name, method, path string
	body               any
	ok                 int
}

// controlRequests are the three requests the check guards.
func controlRequests(id shared.ID) []controlRequest {
	base := "/api/v1/compensating-controls/" + id.String()
	return []controlRequest{
		{"update", http.MethodPut, base, map[string]any{"name": "changed", "control_type": "segmentation", "reduction_factor": 0.1}, http.StatusOK},
		{"test", http.MethodPost, base + "/test", map[string]any{"test_result": "fail", "test_evidence": "changed"}, http.StatusOK},
		{"delete", http.MethodDelete, base, nil, http.StatusNoContent},
	}
}

func (h *dsHarness) seedControl(tenant, asset, finding shared.ID) shared.ID {
	h.t.Helper()
	id := shared.NewID()
	h.exec(`INSERT INTO compensating_controls (id, tenant_id, name, control_type, status, reduction_factor)
		VALUES ($1, $2, 'ctl', 'segmentation', 'active', 0.9)`, id.String(), tenant.String())
	if !asset.IsZero() {
		h.exec(`INSERT INTO compensating_control_assets (control_id, asset_id) VALUES ($1, $2)`, id.String(), asset.String())
	}
	if !finding.IsZero() {
		h.exec(`INSERT INTO compensating_control_findings (control_id, finding_id) VALUES ($1, $2)`, id.String(), finding.String())
	}
	return id
}

func (h *dsHarness) requireControlUnchanged(what string, id shared.ID) {
	h.t.Helper()
	var name, status string
	if err := h.db.QueryRowContext(context.Background(), `SELECT name, status FROM compensating_controls WHERE id = $1`, id.String()).
		Scan(&name, &status); err != nil {
		h.t.Fatalf("%s: the control is gone: %v", what, err)
	}
	if name != "ctl" || status != "active" {
		h.t.Errorf("%s: the control was changed: %s, %s", what, name, status)
	}
}

// A control of another organization answers like one that does not exist,
// with or without links, for a member with a data scope and an administrator.
func TestControlLinksCheck_OtherOrganizationIsNotFound_DB(t *testing.T) {
	h := newDSHarness(t)
	authz170Mount(t, h)
	other, asset, finding := shared.NewID(), shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "ds-"+other.String())
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'other.example.com', 'domain')`, asset.String(), other.String())
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, $3, 'sast', 'ds-tool', 'other', 'high', $1::text, 'confirmed')`, finding.String(), other.String(), asset.String())
	controls := map[string]shared.ID{
		"linked to an asset":   h.seedControl(other, asset, shared.ID{}),
		"linked to a finding":  h.seedControl(other, shared.ID{}, finding),
		"linked to nothing":    h.seedControl(other, shared.ID{}, shared.ID{}),
		"linked to both kinds": h.seedControl(other, asset, finding),
	}

	for _, c := range []struct {
		who   string
		user  shared.ID
		admin bool
	}{{"member", h.memberA, false}, {"administrator", h.owner, true}} {
		unknown := controlRequests(shared.NewID())
		for i, u := range unknown {
			wantStatus, wantBody := authz170Do(t, h, c.user, c.admin, controlPerms, u.method, u.path, u.body)
			if wantStatus != http.StatusNotFound {
				t.Fatalf("%s, %s, unknown control = %d, want 404 (%.200s)", c.who, u.name, wantStatus, wantBody)
			}
			for what, id := range controls {
				r := controlRequests(id)[i]
				status, body := authz170Do(t, h, c.user, c.admin, controlPerms, r.method, r.path, r.body)
				if status != wantStatus || body != wantBody {
					t.Errorf("%s, %s, other organization's control %s = %d %.200s, want the answer for an unknown one: %d %.200s",
						c.who, r.name, what, status, body, wantStatus, wantBody)
				}
				h.requireControlUnchanged(c.who+", "+r.name+", "+what, id)
			}
		}
	}
}

// When the control or one of its link sets cannot be read, the request is
// refused and nothing changes. When everything can be read, a control linked
// inside the member's data scope is still theirs to change.
func TestControlLinksCheck_ReadErrorRefuses_DB(t *testing.T) {
	h := newDSHarness(t)
	db, failing := openFailingDB(t)
	controls := handler.NewCompensatingControlHandler(db, logger.NewNop()).WithDataScope(h.enforcer)
	controls.SetFindings(postgres.NewRemediationTaskRepository(&postgres.DB{DB: h.db}))
	registerCompensatingControlRoutes(h.router, controls,
		Middleware(h.dsAuth), nil, passthrough)

	for _, c := range []struct {
		name, table    string
		asset, finding shared.ID
	}{
		{"control", "SELECT EXISTS(SELECT 1 FROM compensating_controls", h.assetB, shared.ID{}},
		{"assets", "compensating_control_assets", h.assetB, shared.ID{}},
		{"findings", "compensating_control_findings", shared.ID{}, h.findingB},
	} {
		for _, mode := range []string{failQuery, failRead, failRow} {
			id := h.seedControl(h.tenant, c.asset, c.finding)
			for _, r := range controlRequests(id) {
				what := c.name + ", " + r.name + ", " + mode
				failing.match, failing.mode = c.table, mode
				status, body := authz170Do(t, h, h.memberA, false, controlPerms, r.method, r.path, r.body)
				failing.match = ""
				if status != http.StatusInternalServerError {
					t.Errorf("%s = %d, want 500 (%.200s)", what, status, body)
				}
				if strings.Contains(body, "injected") {
					t.Errorf("%s: the answer shows the database error: %.200s", what, body)
				}
				h.requireControlUnchanged(what, id)
			}
		}
	}

	outside, inside := h.seedControl(h.tenant, h.assetB, shared.ID{}), h.seedControl(h.tenant, h.assetA, h.findingA)
	for i, r := range controlRequests(inside) {
		o := controlRequests(outside)[i]
		if status, body := authz170Do(t, h, h.memberA, false, controlPerms, o.method, o.path, o.body); status != http.StatusForbidden {
			t.Errorf("%s, linked outside the data scope = %d, want 403 (%.200s)", o.name, status, body)
		}
		h.requireControlUnchanged(o.name+", linked outside the data scope", outside)
		if status, body := authz170Do(t, h, h.memberA, false, controlPerms, r.method, r.path, r.body); status != r.ok {
			t.Errorf("%s, linked inside the data scope = %d, want %d (%.200s)", r.name, status, r.ok, body)
		}
	}
}

// Linking asks first whether the control exists: a failed read is a server
// error, not "not found", and nothing is linked.
func TestControlLinksCheck_LinkingReadError_DB(t *testing.T) {
	h := newDSHarness(t)
	db, failing := openFailingDB(t)
	controls := handler.NewCompensatingControlHandler(db, logger.NewNop()).WithDataScope(h.enforcer)
	controls.SetFindings(postgres.NewRemediationTaskRepository(&postgres.DB{DB: h.db}))
	registerCompensatingControlRoutes(h.router, controls,
		Middleware(h.dsAuth), nil, passthrough)
	id := h.seedControl(h.tenant, shared.ID{}, shared.ID{})
	base := "/api/v1/compensating-controls/" + id.String()
	for path, body := range map[string]any{
		"/assets":   map[string]any{"asset_ids": []string{h.assetA.String()}},
		"/findings": map[string]any{"finding_ids": []string{h.findingA.String()}},
	} {
		failing.match, failing.mode = "SELECT EXISTS(SELECT 1 FROM compensating_controls", failQuery
		status, answer := authz170Do(t, h, h.memberA, false, controlPerms, http.MethodPost, base+path, body)
		failing.match = ""
		if status != http.StatusInternalServerError || strings.Contains(answer, "injected") {
			t.Errorf("%s = %d %.200s, want 500 without the database error", path, status, answer)
		}
		if status, answer = authz170Do(t, h, h.memberA, false, controlPerms, http.MethodPost, "/api/v1/compensating-controls/"+shared.NewID().String()+path, body); status != http.StatusNotFound {
			t.Errorf("%s of an unknown control = %d, want 404 (%.200s)", path, status, answer)
		}
	}
	// A malformed id is an unknown id.
	const malformed = "/api/v1/compensating-controls/not-an-id"
	for _, r := range []controlRequest{
		{"link assets", http.MethodPost, malformed + "/assets", map[string]any{"asset_ids": []string{h.assetA.String()}}, http.StatusNotFound},
		{"link findings", http.MethodPost, malformed + "/findings", map[string]any{"finding_ids": []string{h.findingA.String()}}, http.StatusNotFound},
		{"update", http.MethodPut, malformed, map[string]any{"name": "changed", "control_type": "segmentation", "reduction_factor": 0.1}, http.StatusNotFound},
		{"test", http.MethodPost, malformed + "/test", map[string]any{"test_result": "fail"}, http.StatusNotFound},
		{"delete", http.MethodDelete, malformed, nil, http.StatusNotFound},
	} {
		if status, body := authz170Do(t, h, h.memberA, false, controlPerms, r.method, r.path, r.body); status != r.ok {
			t.Errorf("%s with a malformed id = %d, want %d (%.200s)", r.name, status, r.ok, body)
		}
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT (SELECT count(*) FROM compensating_control_assets WHERE control_id = $1) +
		(SELECT count(*) FROM compensating_control_findings WHERE control_id = $1)`, id.String()).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d links stored (%v), want none", n, err)
	}
}

// The same check for a business service: a link or a service that cannot be
// read refuses the change with a server error.
func TestControlLinksCheck_BusinessServiceReadErrorRefuses_DB(t *testing.T) {
	h := newDSHarness(t)
	db, failing := openFailingDB(t)
	registerBusinessServiceRoutes(h.router, handler.NewBusinessServiceHandler(postgres.NewBusinessServiceRepository(&postgres.DB{DB: db}), logger.NewNop()).WithDataScope(h.enforcer),
		Middleware(h.dsAuth), nil, passthrough)
	perms := []string{permission.BusinessServicesRead.String(), permission.BusinessServicesWrite.String(),
		permission.PriorityRulesWrite.String()}

	// Visible to the member through asset A, not theirs to change: asset B.
	svc := shared.NewID()
	h.exec(`INSERT INTO business_services (id, tenant_id, name, criticality) VALUES ($1, $2, 'payments', 'low')`, svc.String(), h.tenant.String())
	h.exec(`INSERT INTO business_service_assets (tenant_id, service_id, asset_id) VALUES ($1, $2, $3), ($1, $2, $4)`,
		h.tenant.String(), svc.String(), h.assetA.String(), h.assetB.String())
	base := "/api/v1/business-services/" + svc.String()
	change := map[string]any{"name": "changed", "criticality": "critical"}
	const links, service = "SELECT bsa.asset_id FROM business_service_assets", "SELECT EXISTS(SELECT 1 FROM business_services"

	for _, c := range []struct {
		what, match, method, path string
		body                      any
	}{
		{"update, links", links, http.MethodPut, base, change},
		{"delete, links", links, http.MethodDelete, base, nil},
		{"update, service", service, http.MethodPut, base, change},
		{"delete, service", service, http.MethodDelete, base, nil},
		{"list assets, service", service, http.MethodGet, base + "/assets", nil},
	} {
		for _, mode := range []string{failQuery, failRead, failRow} {
			failing.match, failing.mode = c.match, mode
			status, body := authz170Do(t, h, h.memberA, false, perms, c.method, c.path, c.body)
			failing.match = ""
			if status != http.StatusInternalServerError || strings.Contains(body, "injected") {
				t.Errorf("%s, %s = %d %.200s, want 500 without the database error", c.what, mode, status, body)
			}
			var name, criticality string
			if err := h.db.QueryRowContext(context.Background(), `SELECT name, criticality FROM business_services WHERE id = $1`, svc.String()).
				Scan(&name, &criticality); err != nil {
				t.Fatalf("%s, %s: the service is gone: %v", c.what, mode, err)
			}
			if name != "payments" || criticality != "low" {
				t.Errorf("%s, %s: the service was changed: %s, %s", c.what, mode, name, criticality)
			}
		}
	}
	if status, body := authz170Do(t, h, h.memberA, false, perms, http.MethodPut, base, change); status != http.StatusForbidden {
		t.Errorf("a service linked outside the data scope = %d, want 403 (%.200s)", status, body)
	}
}

// How a matching query fails.
const (
	failQuery = "the query fails"
	failRead  = "the read breaks off"
	failRow   = "a row cannot be read"
)

func openFailingDB(t *testing.T) (*sql.DB, *failingConnector) {
	t.Helper()
	c := &failingConnector{dsn: testdb.URL()}
	db := sql.OpenDB(c)
	t.Cleanup(func() { _ = db.Close() })
	return db, c
}

// failingConnector opens connections whose queries containing match fail in
// the way mode says. The test changes the fields between requests only.
type failingConnector struct {
	dsn, match, mode string
}

var errInjected = errors.New("injected read error")

func (c *failingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	inner, err := pq.NewConnector(c.dsn)
	if err != nil {
		return nil, err
	}
	conn, err := inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &failingConn{Conn: conn, c: c}, nil
}

func (c *failingConnector) Driver() driver.Driver { return &pq.Driver{} }

type failingConn struct {
	driver.Conn
	c *failingConnector
}

func (f *failingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if f.c.match != "" && strings.Contains(query, f.c.match) {
		if f.c.mode == failQuery {
			return nil, errInjected
		}
		return &failingRows{mode: f.c.mode}, nil
	}
	return f.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (f *failingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return f.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

// failingRows is one unreadable row (failRow), or an error instead of a row.
type failingRows struct {
	mode string
	done bool
}

func (*failingRows) Columns() []string { return []string{"id"} }
func (*failingRows) Close() error      { return nil }

func (r *failingRows) Next(dest []driver.Value) error {
	if r.mode != failRow {
		return errInjected
	}
	if r.done {
		return io.EOF
	}
	r.done, dest[0] = true, nil
	return nil
}

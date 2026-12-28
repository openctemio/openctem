package routes

// A leaked account is an exposure, so the exposure register is a second way
// to it. The register follows the rights of the leaked accounts themselves:
// without findings:credentials:read they are in no list, no count and no
// search and answer 404 by id; without findings:credentials:write they cannot
// be changed, added or deleted there.

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const dsMarkerLeak = "planted-leak@example.com"

func (h *dsHarness) seedLeak() string {
	h.t.Helper()
	id := shared.NewID().String()
	h.exec(`INSERT INTO exposure_events (id, tenant_id, asset_id, event_type, title, fingerprint, source, severity, state, details)
		VALUES ($1::uuid, $2, $3, $4, $5, $1::text, $6, $7, $8, $9)`,
		id, h.tenant.String(), h.assetA.String(), "credential_leaked", dsMarkerLeak, "ds", "medium", "active",
		`{"identifier":"`+dsMarkerLeak+`"}`)
	return id
}

func (h *dsHarness) leakRow(id string) string {
	h.t.Helper()
	var row string
	if err := h.db.QueryRowContext(h.t.Context(), `SELECT state || $2 || severity FROM exposure_events WHERE id = $1`, id, "/").Scan(&row); err != nil {
		h.t.Fatal(err)
	}
	return row
}

func leakPerms(extra ...permission.Permission) []string {
	perms := append(slices.Clone(dsMemberPerms), permission.FindingsApprove.String())
	for _, p := range extra {
		perms = append(perms, p.String())
	}
	return perms
}

type leakCall struct {
	method, path string
	body         any
}

func leakWrites(id string) []leakCall {
	p := "/api/v1/exposures/" + id
	why := map[string]any{"reason": "probe"}
	return []leakCall{
		{http.MethodPost, p + "/start-progress", why},
		{http.MethodPatch, p + "/severity", map[string]any{"severity": "low", "reason": "probe"}},
		{http.MethodPost, p + "/accept", why},
		{http.MethodPost, p + "/false-positive", why},
		{http.MethodPost, p + "/disposition/reject", why},
		{http.MethodPost, p + "/resolve", why},
		{http.MethodPost, p + "/reactivate", why},
		{http.MethodDelete, p, nil},
	}
}

func TestLeakedAccounts_ExposureRegisterFollowsTheirRights_DB(t *testing.T) {
	h := newDSHarness(t)
	total := func(perms []string, path string) int {
		t.Helper()
		st, body := h.doWithPerms(h.memberA, perms, http.MethodGet, path, nil)
		var r struct {
			Total int `json:"total"`
		}
		if err := json.Unmarshal([]byte(body), &r); err != nil || st != http.StatusOK {
			t.Fatalf("%s = %d %s", path, st, body)
		}
		return r.Total
	}
	const register, items = "/api/v1/exposures", "/api/v1/attack-surface/exposures"
	counted := []string{register, register + "/stats", items, items + "/stats"}
	before := map[string]int{}
	for _, p := range counted {
		before[p] = total(leakPerms(), p)
	}
	id := h.seedLeak()
	reads := []string{register, register + "/stats", register + "?search=planted-leak", register + "?event_type=credential_leaked",
		register + "?category=credentials_data", items, items + "/stats", items + "/assets", items + "?q=planted-leak",
		items + "?event_type=credential_leaked", items + "?category=credentials_data", items + "?id=" + id}

	t.Run("without the right", func(t *testing.T) {
		for _, p := range counted {
			if n := total(leakPerms(), p); n != before[p] {
				t.Errorf("%s counts the leaked account: %d, was %d", p, n, before[p])
			}
		}
		for _, p := range reads {
			st, body := h.doWithPerms(h.memberA, leakPerms(), http.MethodGet, p, nil)
			if st != http.StatusOK || strings.Contains(body, dsMarkerLeak) || strings.Contains(body, "credential_leaked") ||
				strings.Contains(body, "credentials_data") {
				t.Errorf("%s = %d %s", p, st, body)
			}
		}
		for _, p := range []string{register + "/" + id, register + "/" + id + "/history"} {
			if st, body := h.doWithPerms(h.memberA, leakPerms(), http.MethodGet, p, nil); st != http.StatusNotFound {
				t.Errorf("%s = %d %s, want 404", p, st, body)
			}
		}
		for _, c := range leakWrites(id) {
			if st, body := h.doWithPerms(h.memberA, leakPerms(), c.method, c.path, c.body); st != http.StatusNotFound || strings.Contains(body, dsMarkerLeak) {
				t.Errorf("%s %s = %d %s, want 404", c.method, c.path, st, body)
			}
		}
	})

	t.Run("read only", func(t *testing.T) {
		perms := leakPerms(permission.CredentialsRead)
		for _, p := range []string{register, items, register + "/" + id} {
			if st, body := h.doWithPerms(h.memberA, perms, http.MethodGet, p, nil); st != http.StatusOK || !strings.Contains(body, dsMarkerLeak) {
				t.Errorf("%s = %d %s, want the leaked account", p, st, body)
			}
		}
		for _, c := range leakWrites(id) {
			if st, body := h.doWithPerms(h.memberA, perms, c.method, c.path, c.body); st != http.StatusForbidden {
				t.Errorf("%s %s = %d %s, want 403", c.method, c.path, st, body)
			}
		}
		if row := h.leakRow(id); row != "active/medium" {
			t.Fatalf("the leaked account was changed: %s", row)
		}
	})

	add := map[string]any{"asset_id": h.assetA.String(), "event_type": "credential_leaked", "severity": "high",
		"title": "added-leak@example.com", "source": "ds"}
	added := func() (n int) {
		t.Helper()
		if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM exposure_events WHERE tenant_id = $1 AND title = $2`,
			h.tenant.String(), "added-leak@example.com").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("adding needs the write right", func(t *testing.T) {
		perms := leakPerms(permission.CredentialsRead)
		if st, body := h.doWithPerms(h.memberA, perms, http.MethodPost, register, add); st != http.StatusForbidden {
			t.Errorf("create = %d %s, want 403", st, body)
		}
		st, body := h.doWithPerms(h.memberA, perms, http.MethodPost, register+"/ingest", map[string]any{"exposures": []any{add}})
		if st != http.StatusCreated || !strings.Contains(body, `"failed":1`) || !strings.Contains(body, "leaked accounts") {
			t.Errorf("ingest = %d %s, want the item refused with its reason", st, body)
		}
		if n := added(); n != 0 {
			t.Fatalf("%d leaked accounts were added", n)
		}
	})

	t.Run("read and write", func(t *testing.T) {
		perms := leakPerms(permission.CredentialsRead, permission.CredentialsWrite)
		if st, body := h.doWithPerms(h.memberA, perms, http.MethodPost, register, add); st != http.StatusCreated || added() != 1 {
			t.Errorf("create = %d %s", st, body)
		}
		if st, body := h.doWithPerms(h.memberA, perms, http.MethodPost, register+"/"+id+"/start-progress",
			map[string]any{"reason": "probe"}); st != http.StatusOK || h.leakRow(id) != "in_progress/medium" {
			t.Errorf("start = %d %s", st, body)
		}
	})

	t.Run("administrator", func(t *testing.T) {
		if st, body := h.do(h.owner, true, http.MethodGet, register+"/"+id, nil); st != http.StatusOK || !strings.Contains(body, dsMarkerLeak) {
			t.Errorf("owner = %d %s", st, body)
		}
	})
}

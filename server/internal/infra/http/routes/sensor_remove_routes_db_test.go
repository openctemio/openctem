package routes

// Removing a sensor over the real route registration: it leaves the list, says
// who removed it and when, and only then can be deleted for good by a caller
// that asks for that rule, as the console does.

import (
	"net/http"
	"strings"
	"testing"
)

func TestSensorRemoveRoutes_DB(t *testing.T) {
	h := newAuthzPolicyHarness(t)
	tid, otherTid := h.tenant(), h.tenant()
	admin, member := h.member(tid, "admin"), h.member(tid, "member")
	otherAdmin := h.member(otherTid, "admin")
	sid := h.sensor(tid)
	one, forGood := "/api/v1/sensors/"+sid, "/api/v1/sensors/"+sid+"?require_removed=true"

	// Not removed yet: the console's delete is refused and changes nothing.
	h.expect(admin, http.MethodDelete, forGood, "", http.StatusConflict)
	if got := h.expect(admin, http.MethodGet, one, "", http.StatusOK); !strings.Contains(got, `"status":"active"`) {
		t.Fatalf("a refused delete changed the sensor: %s", got)
	}

	h.expect(member, http.MethodPost, one+"/revoke", "", http.StatusForbidden)
	h.expect(otherAdmin, http.MethodPost, one+"/revoke", "", http.StatusNotFound)
	body := h.expect(admin, http.MethodPost, one+"/revoke", "", http.StatusOK)
	for _, want := range []string{`"removed_at":"`, `"removed_by_name":"Authz policy IT"`} {
		if !strings.Contains(body, want) {
			t.Errorf("removed sensor lacks %s: %s", want, body)
		}
	}
	first := removedAt(t, body)
	// Removing it again keeps the first date.
	if again := h.expect(admin, http.MethodPost, one+"/revoke", "", http.StatusOK); removedAt(t, again) != first {
		t.Errorf("removed_at changed: %s, was %s", removedAt(t, again), first)
	}

	if got := h.expect(admin, http.MethodGet, "/api/v1/sensors", "", http.StatusOK); strings.Contains(got, sid) {
		t.Errorf("a removed sensor is still listed: %s", got)
	}
	if got := h.expect(admin, http.MethodGet, "/api/v1/sensors?status=revoked", "", http.StatusOK); !strings.Contains(got, sid) {
		t.Errorf("the removed list does not have it: %s", got)
	}
	if got := h.expect(otherAdmin, http.MethodGet, "/api/v1/sensors?status=revoked", "", http.StatusOK); strings.Contains(got, sid) {
		t.Errorf("another organization sees it: %s", got)
	}

	h.expect(member, http.MethodDelete, forGood, "", http.StatusForbidden)
	h.expect(otherAdmin, http.MethodDelete, forGood, "", http.StatusNotFound)
	h.expect(admin, http.MethodDelete, forGood, "", http.StatusNoContent)
	h.expect(admin, http.MethodGet, one, "", http.StatusNotFound)

	// A caller that does not ask for the rule deletes as before.
	old := h.sensor(tid)
	h.expect(admin, http.MethodDelete, "/api/v1/sensors/"+old, "", http.StatusNoContent)
}

func removedAt(t *testing.T, body string) string {
	t.Helper()
	_, rest, ok := strings.Cut(body, `"removed_at":"`)
	if !ok {
		t.Fatalf("no removed_at in %s", body)
	}
	at, _, _ := strings.Cut(rest, `"`)
	return at
}

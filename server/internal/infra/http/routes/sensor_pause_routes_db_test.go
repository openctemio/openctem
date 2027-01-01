package routes

// Pause and resume over the real route registration: sensors:write only,
// another organization's sensor is not found, and the response says who
// paused it, until when and why.

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSensorPauseRoutes_DB(t *testing.T) {
	h := newAuthzPolicyHarness(t)
	tid, otherTid := h.tenant(), h.tenant()
	admin, member, viewer := h.member(tid, "admin"), h.member(tid, "member"), h.member(tid, "viewer")
	otherAdmin := h.member(otherTid, "admin")
	sid := h.sensor(tid)
	pause, resume := "/api/v1/sensors/"+sid+"/pause", "/api/v1/sensors/"+sid+"/resume"

	for _, u := range []policyUser{member, viewer} {
		h.expect(u, http.MethodPost, pause, `{}`, http.StatusForbidden)
		h.expect(u, http.MethodPost, resume, "", http.StatusForbidden)
	}
	h.expect(otherAdmin, http.MethodPost, pause, `{}`, http.StatusNotFound)
	h.expect(otherAdmin, http.MethodPost, resume, "", http.StatusNotFound)

	h.expect(admin, http.MethodPost, pause, `{"until":"tomorrow"}`, http.StatusBadRequest)
	h.expect(admin, http.MethodPost, pause, `{"until":"2000-01-01T00:00:00Z"}`, http.StatusBadRequest)
	h.expect(admin, http.MethodPost, pause, `{"reason":`, http.StatusBadRequest)

	until := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	body := h.expect(admin, http.MethodPost, pause, `{"until":"`+until+`","reason":"rack work"}`, http.StatusOK)
	for _, want := range []string{`"paused_at":"`, `"paused_until":"` + until + `"`, `"pause_reason":"rack work"`, `"paused_by_name":"`, `"status":"active"`} {
		if !strings.Contains(body, want) {
			t.Errorf("pause response lacks %s: %s", want, body)
		}
	}
	// Anyone who reads sensors sees why it takes no work.
	if got := h.expect(viewer, http.MethodGet, "/api/v1/sensors/"+sid, "", http.StatusOK); !strings.Contains(got, `"pause_reason":"rack work"`) {
		t.Errorf("a reader does not see the reason: %s", got)
	}
	if got := h.expect(admin, http.MethodPost, resume, "", http.StatusOK); strings.Contains(got, `"paused_at"`) {
		t.Errorf("resumed sensor still says it is paused: %s", got)
	}
	// An empty body pauses until someone resumes it.
	if got := h.expect(admin, http.MethodPost, pause, "", http.StatusOK); !strings.Contains(got, `"paused_at"`) || strings.Contains(got, `"paused_until"`) {
		t.Errorf("a pause without an end: %s", got)
	}
}

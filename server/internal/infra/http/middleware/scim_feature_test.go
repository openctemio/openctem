package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type scimUsage struct {
	usable map[shared.ID]bool
	err    error
	asked  []shared.ID
}

func (s *scimUsage) Usable(_ context.Context, tenantID shared.ID, feature string) (bool, error) {
	s.asked = append(s.asked, tenantID)
	if feature != "scim" {
		return false, errors.New("unexpected feature " + feature)
	}
	return s.usable[tenantID], s.err
}

func runSCIMGate(t *testing.T, gate SCIMFeatureUsage, tenant *shared.ID) int {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil)
	if tenant != nil {
		r = r.WithContext(context.WithValue(r.Context(), scimTenantCtxKey, *tenant))
	}
	w := httptest.NewRecorder()
	SCIMFeatureGate(gate)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(w, r)
	return w.Code
}

// The SCIM API of an organization that is denied SCIM (grace over) is
// refused; the check is for the token's own organization; a read error
// refuses.
func TestSCIMFeatureGate(t *testing.T) {
	allowedOrg, deniedOrg := shared.NewID(), shared.NewID()
	u := &scimUsage{usable: map[shared.ID]bool{allowedOrg: true}}
	if code := runSCIMGate(t, u, &allowedOrg); code != http.StatusNoContent {
		t.Fatalf("usable: %d", code)
	}
	if code := runSCIMGate(t, u, &deniedOrg); code != http.StatusForbidden {
		t.Fatalf("not usable: %d", code)
	}
	if u.asked[len(u.asked)-1] != deniedOrg {
		t.Fatal("the gate must check the token's own organization")
	}
	if code := runSCIMGate(t, &scimUsage{err: errors.New("db down")}, &allowedOrg); code != http.StatusServiceUnavailable {
		t.Fatalf("read error must refuse: %d", code)
	}
	if code := runSCIMGate(t, u, nil); code != http.StatusUnauthorized {
		t.Fatalf("no authenticated tenant: %d", code)
	}
	if code := runSCIMGate(t, nil, &deniedOrg); code != http.StatusNoContent {
		t.Fatalf("unwired gate must pass: %d", code)
	}
}

// Deprovisioning is never gated: a user DELETE, PUT or PATCH passes (marked
// leave-only) when the feature is off or the limits cannot be read; reads,
// creates and group requests stay refused.
func TestSCIMFeatureGateLetsLeaversThrough(t *testing.T) {
	tenant := shared.NewID()
	run := func(gate SCIMFeatureUsage, method, target string) (int, bool) {
		r := httptest.NewRequestWithContext(context.WithValue(context.Background(), scimTenantCtxKey, tenant), method, target, nil)
		w := httptest.NewRecorder()
		leave := false
		SCIMFeatureGate(gate)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			leave = SCIMLeaveOnly(r.Context())
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(w, r)
		return w.Code, leave
	}
	off := &scimUsage{}
	broken := &scimUsage{err: errors.New("db down")}
	id := shared.NewID().String()
	for _, gate := range []SCIMFeatureUsage{off, broken} {
		for _, m := range []string{http.MethodDelete, http.MethodPut, http.MethodPatch} {
			if code, leave := run(gate, m, "/scim/v2/Users/"+id); code != http.StatusNoContent || !leave {
				t.Fatalf("%s user must pass leave-only: %d %v", m, code, leave)
			}
		}
		for _, c := range []struct{ m, p string }{
			{http.MethodPost, "/scim/v2/Users"},
			{http.MethodGet, "/scim/v2/Users/" + id},
			{http.MethodDelete, "/scim/v2/Groups/" + id},
			{http.MethodPatch, "/scim/v2/Groups/" + id},
		} {
			if code, _ := run(gate, c.m, c.p); code != http.StatusForbidden && code != http.StatusServiceUnavailable {
				t.Fatalf("%s %s must stay refused: %d", c.m, c.p, code)
			}
		}
	}
	// A usable organization is not marked leave-only.
	if _, leave := run(&scimUsage{usable: map[shared.ID]bool{tenant: true}}, http.MethodDelete, "/scim/v2/Users/"+id); leave {
		t.Fatal("usable organization must not be leave-only")
	}
}

type scimLocks struct {
	locked map[shared.ID]bool
	err    error
}

func (l scimLocks) Locked(_ context.Context, tenantID shared.ID) (bool, error) {
	return l.locked[tenantID], l.err
}

// While sign-in is locked the directory is told to try again later, a leaver's
// request too. So it is when the lock cannot be read.
func TestSCIMLockGate(t *testing.T) {
	locked, open := shared.NewID(), shared.NewID()
	locks := scimLocks{locked: map[shared.ID]bool{locked: true}}
	ask := func(locks SCIMLocks, tenant *shared.ID, method string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(context.Background(), method, "/scim/v2/Users/"+shared.NewID().String(), nil)
		if tenant != nil {
			r = r.WithContext(context.WithValue(r.Context(), scimTenantCtxKey, *tenant))
		}
		w := httptest.NewRecorder()
		SCIMLockGate(locks)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(w, r)
		return w
	}
	for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
		if w := ask(locks, &locked, method); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s locked: %d, Retry-After %q", method, w.Code, w.Header().Get("Retry-After"))
		}
		if w := ask(locks, &open, method); w.Code != http.StatusNoContent {
			t.Errorf("%s not locked: %d", method, w.Code)
		}
		if w := ask(scimLocks{err: errors.New("db down")}, &open, method); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s unreadable: %d", method, w.Code)
		}
	}
	if w := ask(locks, nil, http.MethodGet); w.Code != http.StatusUnauthorized {
		t.Errorf("no organization: %d", w.Code)
	}
	if w := ask(nil, &locked, http.MethodGet); w.Code != http.StatusNoContent {
		t.Errorf("without a lock store: %d", w.Code)
	}
}

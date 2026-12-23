package handler

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// The refusal says how many are open, the limit and where to close some.
func TestWriteOpenInvitationsError(t *testing.T) {
	rec := httptest.NewRecorder()
	if !writeOpenInvitationsError(rec, fmt.Errorf("create: %w", &tenant.OpenInvitationsError{Open: 700, Limit: 500})) {
		t.Fatal("not handled")
	}
	body := rec.Body.String()
	if rec.Code != http.StatusConflict {
		t.Fatalf("status %d", rec.Code)
	}
	for _, want := range []string{"INVITATIONS_TOO_MANY_OPEN", `"open":700`, `"limit":500`, "700 invitations are open", "Members page"} {
		if !strings.Contains(body, want) {
			t.Errorf("%q is missing in %s", want, body)
		}
	}
	one := httptest.NewRecorder()
	writeOpenInvitationsError(one, &tenant.OpenInvitationsError{Open: 1, Limit: 1})
	if !strings.Contains(one.Body.String(), "1 invitation is open") {
		t.Errorf("one open invitation reads %s", one.Body.String())
	}
	if writeOpenInvitationsError(httptest.NewRecorder(), errors.New("other")) {
		t.Fatal("another error was answered as this one")
	}
}

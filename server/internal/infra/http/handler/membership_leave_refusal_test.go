package handler

import (
	"errors"
	"net/http"
	"testing"

	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/pkg/apierror"
)

// A refusal to leave carries its own code, so the web words it in the
// person's language and says what to do; the English sentence is only the
// fallback for an API client.
func TestLeaveRefusalCodes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code apierror.Code
	}{
		{"the only owner", tenantapp.ErrSoleOwnerCannotLeave, apierror.CodeSoleOwnerCannotLeave},
		{"owns work", tenantapp.ErrLeaveNeedsReassignment, apierror.CodeLeaveNeedsReassignment},
	}
	for _, c := range cases {
		got := leaveRefusal(c.err)
		if got == nil {
			t.Fatalf("%s: no refusal", c.name)
		}
		if got.Code != c.code || got.Status != http.StatusConflict {
			t.Errorf("%s: got %s/%d, want %s/409", c.name, got.Code, got.Status, c.code)
		}
	}
	if leaveRefusal(errors.New("other")) != nil {
		t.Error("an unrelated error must not become a refusal")
	}
}

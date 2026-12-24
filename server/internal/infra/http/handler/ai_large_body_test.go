package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// A bundle of authorities is far longer than other settings: it reaches the check
// instead of being "an invalid body". Beyond that a body is refused.
func TestAISettings_LargeBundleIsRead(t *testing.T) {
	body := func(n int) string { return `{"ca_pem":"` + strings.Repeat("a", n) + `"}` }

	store := &stubAIStore{}
	org := NewAISettingsHandler(store, validator.New(), logger.NewNop())
	for n, want := range map[int]int{64 << 10: http.StatusOK, 200 << 10: http.StatusBadRequest} {
		rec := httptest.NewRecorder()
		org.Update(rec, aiReq(http.MethodPut, body(n)))
		if rec.Code != want {
			t.Errorf("organization, %d bytes: %d %s", n, rec.Code, rec.Body)
		}
	}
	console, _ := aiHandler(t, &fakeGate{})
	rec := aiPut(t, console, `{"provider":"openai_compatible","base_url":"https://93.184.216.34/v1","model":"m","reason":"x",`+body(60 << 10)[1:])
	if !strings.Contains(rec.Body.String(), "certificate authority") {
		t.Errorf("console: %d %s", rec.Code, rec.Body)
	}
}

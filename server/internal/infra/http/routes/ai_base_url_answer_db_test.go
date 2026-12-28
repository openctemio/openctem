package routes

import (
	"context"
	"net/http"
	"regexp"
	"testing"
)

// Saving and testing an organization's own AI provider answers the same for a
// server name that does not exist and for one that leads to an internal
// address, and stores neither.
func TestAIBaseURL_OneAnswerForRefusedHosts_DB(t *testing.T) {
	const path = "/api/v1/organization/settings/ai"
	h := newRealDataRouteHarness(t)
	org := h.tenant()
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, org)
	})
	admin := h.member(org, "admin")
	body := func(host string) string {
		return `{"source":"own","provider":"openai_compatible","base_url":"https://` + host + `/v1","model":"local"}`
	}
	requestID := regexp.MustCompile(`"request_id":"[^"]*"`)
	answer := func(method, path, host string, want int) string {
		t.Helper()
		return requestID.ReplaceAllString(h.expect(admin, method, path, body(host), want), "")
	}
	// .invalid never resolves; localhost and the literal are internal.
	const unknown = "no-such-host.invalid"
	save := answer(http.MethodPut, path, unknown, http.StatusBadRequest)
	test := answer(http.MethodPost, path+"/test", unknown, http.StatusOK)
	for _, internal := range []string{"localhost", "10.0.0.7"} {
		if got := answer(http.MethodPut, path, internal, http.StatusBadRequest); got != save {
			t.Errorf("save: %s answers %s, an unknown name %s", internal, got, save)
		}
	}
	if got := answer(http.MethodPost, path+"/test", "localhost", http.StatusOK); got != test {
		t.Errorf("test: localhost answers %s, an unknown name %s", got, test)
	}
	var stored int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM tenant_ai_settings WHERE tenant_id = $1 AND base_url <> ''`, org).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Errorf("a refused address was stored")
	}
}

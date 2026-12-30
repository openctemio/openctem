package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func postClientError(t *testing.T, body string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var logs strings.Builder
	h := NewClientErrorHandler(logger.New(logger.Config{Format: "json", Output: &logs}))
	rec := httptest.NewRecorder()
	h.Report(rec, httptest.NewRequest(http.MethodPost, "/api/v1/client-errors", strings.NewReader(body)))
	return rec, logs.String()
}

func TestClientErrorReportCountsTheKind(t *testing.T) {
	before := testutil.ToFloat64(metrics.WebClientErrorsTotal.WithLabelValues("chunk_load"))
	rec, _ := postClientError(t, `{"kind":"chunk_load"}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if got := testutil.ToFloat64(metrics.WebClientErrorsTotal.WithLabelValues("chunk_load")) - before; got != 1 {
		t.Fatalf("chunk_load counted %v, want 1", got)
	}
}

// A kind outside the fixed set is counted as "other": a caller cannot mint
// label values. Extra fields (a message, a URL, an email) are dropped and
// never reach the log or a label.
func TestClientErrorReportKeepsOnlyAKnownKind(t *testing.T) {
	const pii = "alice@example.com"
	before := testutil.ToFloat64(metrics.WebClientErrorsTotal.WithLabelValues("other"))
	rec, logs := postClientError(t, `{"kind":"`+pii+`","message":"`+pii+`","url":"https://x/assets/payroll"}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if got := testutil.ToFloat64(metrics.WebClientErrorsTotal.WithLabelValues("other")) - before; got != 1 {
		t.Fatalf("unknown kind counted as other %v times, want 1", got)
	}
	if strings.Contains(logs, pii) || strings.Contains(logs, "payroll") {
		t.Fatalf("the log carries reported content: %s", logs)
	}
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if strings.Contains(l.GetValue(), pii) {
					t.Fatalf("metric %s carries reported content", f.GetName())
				}
			}
		}
	}
}

func TestClientErrorReportRefusesAMalformedOrOversizedBody(t *testing.T) {
	for name, body := range map[string]string{
		"not json":  `kind=chunk_load`,
		"oversized": `{"kind":"render","pad":"` + strings.Repeat("x", 2*clientErrorMaxBody) + `"}`,
	} {
		rec, _ := postClientError(t, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
}

// The route template, error class and web version reach the log only in
// their fixed shapes: a concrete address, an id, a query, an e-mail or an
// unknown class never does.
func TestClientErrorReportLogsOnlyFixedShapes(t *testing.T) {
	rec, logs := postClientError(t, `{"kind":"unhandled","error_class":"TypeError","route":"/findings/[id]","web_version":"v0.33.0-dev+0a1b2c3d","origin":"app","place":"0a-b_c~1.f2.js:12:345"}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	for _, want := range []string{`"error_class":"TypeError"`, `"route":"/findings/[id]"`, `"web_version":"v0.33.0-dev+0a1b2c3d"`, `"origin":"app"`, `"place":"0a-b_c~1.f2.js:12:345"`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log lacks %s: %s", want, logs)
		}
	}

	for name, c := range map[string]struct{ body, leak, want string }{
		"concrete id":  {`{"kind":"unhandled","route":"/findings/0190a5b4-1c2d-7e3f-8a9b-0c1d2e3f4a5b"}`, "0190a5b4", `"route":"unknown"`},
		"cve id":       {`{"kind":"unhandled","route":"/threat-intel/cve/CVE-2026-12345"}`, "CVE-2026", `"route":"unknown"`},
		"query":        {`{"kind":"unhandled","route":"/assets?owner=alice@example.com"}`, "alice", `"route":"unknown"`},
		"full url":     {`{"kind":"unhandled","route":"https://app.example.com/findings"}`, "app.example.com", `"route":"unknown"`},
		"email path":   {`{"kind":"unhandled","route":"/users/alice@example.com"}`, "alice", `"route":"unknown"`},
		"too long":     {`{"kind":"unhandled","route":"/` + strings.Repeat("a/", 90) + `a"}`, strings.Repeat("a/", 20), `"route":"unknown"`},
		"no route":     {`{"kind":"unhandled"}`, "", `"route":"none"`},
		"class":        {`{"kind":"unhandled","error_class":"alice@example.com"}`, "alice", `"error_class":"other"`},
		"version":      {`{"kind":"unhandled","web_version":"alice@example.com"}`, "alice", `"web_version":"unknown"`},
		"origin":       {`{"kind":"unhandled","origin":"alice@example.com"}`, "alice", `"origin":"other"`},
		"no origin":    {`{"kind":"unhandled"}`, "", `"origin":"none"`},
		"no place":     {`{"kind":"unhandled"}`, "", `"place":"none"`},
		"outside":      {`{"kind":"unhandled","place":"outside"}`, "", `"place":"outside"`},
		"place words":  {`{"kind":"unhandled","place":"alice@example.com"}`, "alice", `"place":"unknown"`},
		"place url":    {`{"kind":"unhandled","place":"https://app.example.com/a.js:1:2"}`, "app.example.com", `"place":"unknown"`},
		"place path":   {`{"kind":"unhandled","place":"payroll/a.js:1:2"}`, "payroll", `"place":"unknown"`},
		"place query":  {`{"kind":"unhandled","place":"a.js?q=alice:1:2"}`, "alice", `"place":"unknown"`},
		"place long":   {`{"kind":"unhandled","place":"` + strings.Repeat("a", 81) + `.js:1:2"}`, strings.Repeat("a", 20), `"place":"unknown"`},
		"place digits": {`{"kind":"unhandled","place":"a.js:12345678:2"}`, "12345678", `"place":"unknown"`},
		"place line":   {`{"kind":"unhandled","place":"a.js:1:2\nforged"}`, "forged", `"place":"unknown"`},
		"control char": {`{"kind":"unhandled","route":"/findings\n/[id]"}`, "", `"route":"unknown"`},
	} {
		t.Run(name, func(t *testing.T) {
			rec, logs := postClientError(t, c.body)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", rec.Code)
			}
			if c.leak != "" && strings.Contains(logs, c.leak) {
				t.Fatalf("the log carries reported content %q: %s", c.leak, logs)
			}
			if !strings.Contains(logs, c.want) {
				t.Fatalf("log lacks %s: %s", c.want, logs)
			}
		})
	}
}

func TestClientRoutePatternAcceptsConsoleRoutes(t *testing.T) {
	for _, r := range []string{"/", "/findings", "/findings/[id]", "/settings/integrations/notifications", "/threat-intel/cve/[cve]", "/docs/[...slug]"} {
		if got := clientRoutePattern(r); got != r {
			t.Errorf("clientRoutePattern(%q) = %q", r, got)
		}
	}
}

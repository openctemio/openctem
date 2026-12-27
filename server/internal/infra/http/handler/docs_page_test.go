package handler

import (
	"net/http/httptest"
	"testing"
)

// The API reference page is HTML. With "X-Content-Type-Options: nosniff" a
// browser renders it only when the type says so; any other type is shown as
// text or offered as a download.
func TestServeDocsPage_IsServedAsHTML(t *testing.T) {
	rec := httptest.NewRecorder()
	serveDocsPage(rec, "/api/openapi.yaml", "no-store")

	if got, want := rec.Header().Get("Content-Type"), "text/html; charset=utf-8"; got != want {
		t.Fatalf("Content-Type = %q, want %q", got, want)
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("the page must carry its own CSP")
	}
	if rec.Body.Len() == 0 {
		t.Fatal("empty page")
	}
}

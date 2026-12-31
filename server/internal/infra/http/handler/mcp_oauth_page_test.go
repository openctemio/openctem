package handler

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// The person who tries to connect an application whose document cannot be
// read is told what to do about it. The page never says which address was
// refused or why, so it answers no question about the network.
func TestOAuthErrorPageSaysHowToConnect(t *testing.T) {
	page := func(e *mcpoauthapp.AuthorizeError) string {
		rec := httptest.NewRecorder()
		writeOAuthErrorPage(rec, e)
		return rec.Body.String()
	}
	const hint = "must be registered by an owner or administrator of your organization"
	e := &mcpoauthapp.AuthorizeError{OAuthError: mcpoauthapp.OAuthError{Code: "invalid_client", Description: "10.99.99.9 refused"}}
	if strings.Contains(page(e), hint) {
		t.Error("the hint is shown for another error")
	}
	e.DocumentUnread = true
	got := page(e)
	if !strings.Contains(got, hint) || !strings.Contains(got, "public addresses only") {
		t.Errorf("no word on registering the application: %s", got)
	}
	if strings.Contains(got, "10.99.99.9") {
		t.Error("the page shows the reason")
	}
}

// The consent page learns where the description came from and its day; for a
// registered application both are absent.
func TestConsentNamesTheDocument(t *testing.T) {
	out := func(v *mcpoauthapp.ConsentView) string {
		var c consentRequestResponse
		c.setDocument(v)
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	got := out(&mcpoauthapp.ConsentView{Document: mcpoauth.DocumentShipped, DocumentDate: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)})
	if !strings.Contains(got, `"document":"shipped","document_date":"2026-12-20"`) {
		t.Errorf("a shipped copy: %s", got)
	}
	if got := out(&mcpoauthapp.ConsentView{}); strings.Contains(got, `"document`) {
		t.Errorf("a registered application: %s", got)
	}
}

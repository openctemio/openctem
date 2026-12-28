package handler

import (
	"net/http/httptest"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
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

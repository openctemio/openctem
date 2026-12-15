package handler

import (
	"encoding/json"
	"strings"
	"testing"

	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// The user block of a completed sign-in carries the account's saved theme and
// language, so the console applies them on a new browser at sign-in instead of
// showing the defaults while Preferences says otherwise.
func TestSignedInUserInfoCarriesSavedPreferences(t *testing.T) {
	u, err := userdom.NewLocalUser("prefs@example.com", "Prefs", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(signedInUserInfo(u)); strings.Contains(string(b), "theme") || strings.Contains(string(b), "language") {
		t.Fatalf("nothing saved, nothing sent: %s", b)
	}
	u.UpdatePreferences(userdom.Preferences{Theme: "dark", Language: "vi"})
	info := signedInUserInfo(u)
	if info.Theme != "dark" || info.Language != "vi" || info.Email != "prefs@example.com" {
		t.Fatalf("got %+v", info)
	}
}

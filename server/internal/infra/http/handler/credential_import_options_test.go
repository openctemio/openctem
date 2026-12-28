package handler

import (
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func importRequest(t *testing.T, options string) CredentialImportRequest {
	t.Helper()
	var req CredentialImportRequest
	body := `{"credentials":[{"identifier":"a@example.com","credential_type":"password","source":{"type":"stealer_log"}}],"options":` + options + `}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	return req
}

// JSON and CSV follow the same rule: new evidence reopens unless turned off.
func TestCredentialImportOptions_ReopeningIsOnUnlessTurnedOff(t *testing.T) {
	h := &CredentialImportHandler{}
	for options, want := range map[string]bool{`{}`: true, `{"reactivate_resolved":true}`: true, `{"reactivate_resolved":false}`: false} {
		got, err := h.toImportRequest(importRequest(t, options))
		if err != nil {
			t.Fatal(err)
		}
		if got.Options.ReactivateResolved != want {
			t.Errorf("%s: reactivate = %v, want %v", options, got.Options.ReactivateResolved, want)
		}
	}
}

// Every strategy the documentation and GET /credentials/enums name is accepted.
func TestCredentialImportOptions_DocumentedStrategiesAreAccepted(t *testing.T) {
	v := validator.New()
	for _, s := range credential.AllDedupStrategies() {
		if err := v.Validate(importRequest(t, `{"dedup_strategy":"`+s.String()+`"}`)); err != nil {
			t.Errorf("%s refused: %v", s, err)
		}
	}
	if v.Validate(importRequest(t, `{"dedup_strategy":"bogus"}`)) == nil {
		t.Error("an unknown strategy passed")
	}
}

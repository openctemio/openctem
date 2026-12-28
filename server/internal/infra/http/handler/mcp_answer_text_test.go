package handler

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The text of a refusal passes the same guard as a result: it can quote a
// name people wrote.
func TestMCPErrorTextIsGuarded(t *testing.T) {
	quoted := "campaign \u202e\u200bAcme password=Winter-Harvest-77 " + strings.Repeat("x", 5000)
	for _, base := range []error{shared.ErrValidation, shared.ErrConflict, shared.ErrForbidden} {
		e := classifyMCPError(fmt.Errorf("%w: %s", base, quoted))
		raw, _ := json.Marshal(toolErrorResult(e))
		for name, text := range map[string]string{"tool": string(raw), "prompt": promptErrorText(e)} {
			if strings.Contains(text, "Winter-Harvest-77") || strings.ContainsAny(text, "\u202e\u200b") || strings.Contains(text, `\u200b`) {
				t.Errorf("%s: secret or hidden characters in %.300s", name, text)
			}
			if !strings.Contains(text, "Acme") {
				t.Errorf("%s: the reason is lost: %.300s", name, text)
			}
			if len(text) > 3000 {
				t.Errorf("%s: %d bytes", name, len(text))
			}
		}
	}
	// A platform refusal keeps its closing sentence.
	if e := classifyMCPError(fmt.Errorf("%w: %s", shared.ErrForbidden, quoted)); !strings.HasSuffix(promptErrorText(e), mcpPolicyDecision()) {
		t.Errorf("the policy sentence is cut: %.60s", promptErrorText(e))
	}
}

// The names of the allowed status changes can be the organization's own
// words: they are returned as data.
func TestMCPFindingTransitionsAreMarkedAsData(t *testing.T) {
	fr := &fakeFindingReader{finding: makeScannerFinding(t)}
	text, isErr := callTool(t, newTestMCP(fr), wtUser, allReadScopes, "list_finding_transitions", `{"finding_id":"`+wtFinding+`"}`)
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		Status    string `json:"status"`
		FindingID string `json:"finding_id"`
		Notice    string `json:"notice"`
		Data      struct {
			Transitions []map[string]any `json:"transitions"`
		} `json:"untrusted_data"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Notice != mcpUntrustedNotice || len(out.Data.Transitions) != 1 || out.Status == "" || out.FindingID != wtFinding {
		t.Errorf("answer %s", text)
	}
}

// The template search takes 200 characters, as the tool says.
func TestMCPTemplateSearchIsBounded(t *testing.T) {
	h := newTestMCPWithPentest(&fakeFindingReader{}, &fakePentestReader{})
	perms := []string{"pentest:templates:read"}
	if text, isErr := callTool(t, h, wtUser, perms, "list_finding_templates", `{"search":"`+strings.Repeat("\u1ea1", 200)+`"}`); isErr {
		t.Errorf("200 characters: %s", text)
	}
	if text, isErr := callTool(t, h, wtUser, perms, "list_finding_templates", `{"search":"`+strings.Repeat("a", 201)+`"}`); !isErr || !strings.Contains(text, mcpErrInvalidArgument) {
		t.Errorf("201 characters: %.200s", text)
	}
}

// A value under a name that says it is a secret is masked by the name, whatever
// it looks like; the values beside it stay.
func TestMCPGuardMasksByName(t *testing.T) {
	const value = "Winter-Harvest-77"
	masked := map[string]any{
		"password": value, "db_password": value, "dbPassword": value, "MYSQL_ROOT_PASSWORD": value, "X-Api-Key": value,
		"aws_secret_access_key": value, "smtp_pass": value, "passphrase": value, "token": value, "cookie": value,
		"pgpassword": value, "PGPASSWORD": value, "dbpassword": value, "userpasswd": value,
		"labels": map[string]any{"api_key": value}, "tokens": []any{value, value}, "secrets": map[string]any{"prod": value},
		"credentials": map[string]any{"username": "shop-user", "password": value}, "root_password": 77340012,
		"env": []any{map[string]any{"name": "DB_PASSWORD", "value": value}, map[string]any{"key": "password", "value": value}},
	}
	kept := map[string]any{
		"password_policy": "strong and long", "token_count": 1234, "tokens_used": "900", "author": "Nguyen An", "key": "server/app.go",
		"has_password": "true", "auth": "oauth2", "secret_type": "generic_api_key", "public_key": "ssh-ed25519 AAAA", "primary_key": "order_id",
		"compass": "north", "max_tokens": 4096, "db_password_set": "yes",
		"api_key": "${API_KEY}", "client_secret": "/run/secrets/client",
		"env": []any{map[string]any{"name": "DB_HOST", "value": "db.example.com"}},
	}
	b, err := json.Marshal(guardUntrusted(map[string]any{"properties": masked, "other": kept}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), value) || strings.Contains(string(b), "77340012") {
		t.Errorf("a value under a secret name is returned: %s", b)
	}
	if !strings.Contains(string(b), "shop-user") {
		t.Errorf("the user name beside a password is lost: %s", b)
	}
	var out struct {
		Other map[string]any `json:"other"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	for k, want := range kept {
		if fmt.Sprint(out.Other[k]) != fmt.Sprint(want) {
			t.Errorf("%s: %v became %v", k, want, out.Other[k])
		}
	}
}

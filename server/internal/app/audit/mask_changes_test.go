package audit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
)

// plain is what must never be read; every secret of the test ends with it.
const plain = "Xq7Rm2Lp9Vt4"

func asJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// One case per way a writer records values that are not settings: a snapshot,
// a typed object, a list of pairs, a text cut short, an address, a token.
func TestMaskChanges_NoWriterShowsASecret(t *testing.T) {
	type header struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	cut := `{"url":"https://a.example","headers":[{"name":"X-Api-Key","value":"` + plain
	for name, v := range map[string]struct {
		field string
		value any
	}{
		"integration: a config object":       {"config", map[string]any{"project": "SEC", "accessKey": plain}},
		"integration: a nested list":         {"config.targets", []any{map[string]any{"url": "https://a.example", "signing_secret": plain}}},
		"webhook: typed headers":             {"headers_sent", []header{{"X-Api-Key", plain}}},
		"webhook: pairs of name and value":   {"extra", []any{map[string]any{"name": "Authorization", "value": plain}}},
		"webhook: an incoming webhook":       {"webhook_url", "https://chat.example/services/T0/B0/" + plain},
		"webhook: one under a plain name":    {"url", "https://hooks.slack.com/services/T0/B0/" + plain},
		"asset: an address with user info":   {"base_url", "https://bot:" + plain + "@git.example/a.git"},
		"asset: a signed address":            {"download", "https://files.example/a?X-Amz-Signature=" + plain},
		"user: a token under a plain name":   {"note", "key oct_" + plain + plain},
		"user: a token of a code host":       {"note", "glpat-" + plain + plain},
		"user: a web token cut short":        {"note", "eyJ" + "hbGciOi" + plain},
		"user: an assignment in a text":      {"note", "password=" + plain},
		"sensor: a list under a secret name": {"api_keys", []string{plain}},
		"sensor: a number as password":       {"password", 7294},
		"tool: a long random key":            {"value", strings.Repeat(plain, 4)},
		"tool: an object kept as text":       {"options", `{"api_key":"` + plain + `"}`},
		"older row: an object text cut":      {"options", cut},
		"older row: cut at a named secret":   {"options", `{"mode":"a","private_key":"` + plain},
	} {
		t.Run(name, func(t *testing.T) {
			in := &auditdom.Changes{Before: map[string]any{v.field: v.value}, After: map[string]any{v.field: v.value, "other": v.value}}
			if v.field != "password" && v.field != "api_keys" && v.field != "webhook_url" {
				in.Before["before_only"] = v.value
			}
			before := asJSON(t, in)
			out := MaskChanges(in)
			got := asJSON(t, out)
			if v.field == "password" {
				delete(out.After, "other")
				got = asJSON(t, out)
				if strings.Contains(got, "7294") {
					t.Errorf("shows the number: %s", got)
				}
				return
			}
			if v.field == "api_keys" || v.field == "webhook_url" {
				delete(out.After, "other") // the field name is what gives it away
				got = asJSON(t, out)
			}
			if strings.Contains(got, plain) {
				t.Errorf("shows the secret: %s", got)
			}
			if asJSON(t, in) != before {
				t.Error("the recorded changes were modified")
			}
			if again := MaskChanges(out); asJSON(t, again) != asJSON(t, out) {
				t.Errorf("a second pass changes it: %s", asJSON(t, again))
			}
		})
	}
}

// What an auditor needs stays readable.
func TestMaskChanges_KeepsWhatIsNotSecret(t *testing.T) {
	c := &auditdom.Changes{Before: map[string]any{}, After: map[string]any{
		"role": "admin", "security.mfa_required": false, "session_hours": 0, "security.ip_allowlist": []any{"192.0.2.0/24"},
		"assigned_to": "0190a7a0-0000-7000-8000-000000000001", "owner_email": "owner@example.com", "deadline": nil,
		"ranges": []string{"10.0.0.0/8"}, "website": "https://www.example.com/about", "pattern": "*.example.com",
		"sha256": strings.Repeat("0a1b2c3d", 8), "key_prefix": "oct_ab12", "auth_type": "token", "api_key_enabled": true,
		"config":      map[string]any{"modes": map[string]any{"secrets": "block"}, "project_key": "SEC"},
		"description": "Rotate the password of the payment service every quarter", "text": `{"b": 1, "a": "<x>"}`,
	}}
	if got := MaskChanges(c); !reflect.DeepEqual(got.After, c.After) {
		t.Errorf("changed\n%s\nto\n%s", asJSON(t, c.After), asJSON(t, got.After))
	}
	if MaskChanges(nil) != nil {
		t.Error("no changes became some")
	}
}

// A secret that changed is reported as changed, one that did not is not.
func TestMaskChanges_SaysWhenAHiddenValueChanged(t *testing.T) {
	c := MaskChanges(&auditdom.Changes{
		Before: map[string]any{"smtp_password": "one" + plain, "bot_token": plain, "config": map[string]any{"secret": "one"}},
		After:  map[string]any{"smtp_password": "two" + plain, "bot_token": plain, "config": map[string]any{"secret": "two"}},
	})
	for _, k := range []string{"smtp_password", "config"} {
		if c.Before[k] != RedactedChange || c.After[k] != RedactedChange {
			t.Errorf("%s: %v, %v, want %s", k, c.Before[k], c.After[k], RedactedChange)
		}
	}
	if c = MaskChanges(&auditdom.Changes{After: map[string]any{"api_key": plain}}); c.After["api_key"] != RedactedChange {
		t.Errorf("a new secret: %v, want %s", c.After["api_key"], RedactedChange)
	}
	c = MaskChanges(&auditdom.Changes{Before: map[string]any{"bot_token": plain}, After: map[string]any{"bot_token": plain}})
	if c.Before["bot_token"] != HiddenValue || c.After["bot_token"] != HiddenValue {
		t.Errorf("an unchanged secret: %v, %v", c.Before["bot_token"], c.After["bot_token"])
	}
}

// A secret inside a list is masked before the value is cut to its length.
func TestDiffChanges_MasksInsideLists(t *testing.T) {
	item := map[string]any{"a": strings.Repeat("x", 300), "client_secret": plain, "token": plain}
	if got := asJSON(t, DiffChanges(nil, map[string]any{"targets": []any{item, map[string]any{"token": plain}}})); strings.Contains(got, plain) {
		t.Errorf("shows the secret: %s", got)
	}
}

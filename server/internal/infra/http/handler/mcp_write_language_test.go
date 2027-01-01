package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const vietnameseSentence = "Texts you store here, such as comments, reasons, notes and drafts, are written in Vietnamese with all accents, " +
	"also when the person speaks another language with you. Code, names, ids and quotes stay as they are."

func chooseLanguage(t *testing.T, org *tenant.Tenant, code string) {
	t.Helper()
	g := org.TypedSettings().General
	g.Language, g.LanguageChosen = code, true
	if err := org.UpdateGeneralSettings(g); err != nil {
		t.Fatal(err)
	}
}

// answeredWriteLanguage is the write_language of a tool answer's last block, and
// whether the field is there. It must stand outside untrusted_data.
func answeredWriteLanguage(t *testing.T, body string) (string, bool) {
	t.Helper()
	var a toolAnswer
	if err := json.Unmarshal([]byte(body), &a); err != nil || len(a.Result.Content) < 2 {
		return "", false
	}
	var block map[string]any
	if err := json.Unmarshal([]byte(a.Result.Content[len(a.Result.Content)-1].Text), &block); err != nil {
		t.Fatal(err)
	}
	if inner, _ := block["untrusted_data"].(map[string]any); inner["write_language"] != nil {
		t.Errorf("inside untrusted_data: %s", body)
	}
	v, ok := block["write_language"].(string)
	return v, ok
}

// Each connection is told its own organization's language, on success and on
// refusal, and an organization that chose none is told nothing.
func TestWriteLanguage_EachAnswerNamesItsOwn(t *testing.T) {
	h, f := newTwoOrgMCP(t)
	chooseLanguage(t, f.tenants[orgTenantA], "vi")
	calls := map[string]string{
		"a read":             callBody("list_findings", `{}`),
		"a refused argument": callBody("list_findings", `{"nothing":1}`),
		"an unknown tool":    callBody("read_with", `{"name":"no_such_tool","arguments":{}}`),
	}
	for name, body := range calls {
		if got, _ := answeredWriteLanguage(t, orgRequest(t, h, orgTenantA, body)); got != "vi" {
			t.Errorf("%s in %s: write_language %q", name, orgNameA, got)
		}
		if got := orgRequest(t, h, orgTenantB, body); strings.Contains(got, "write_language") {
			t.Errorf("%s in %s, which chose nothing: %s", name, orgNameB, got)
		}
	}
}

// The tool's own block does not change because the organization chose.
func TestWriteLanguage_DataBlockUnchanged(t *testing.T) {
	h, f := newTwoOrgMCP(t)
	first := func() string {
		var a toolAnswer
		if err := json.Unmarshal([]byte(orgRequest(t, h, orgTenantA, callBody("list_findings", `{}`))), &a); err != nil || len(a.Result.Content) != 2 {
			t.Fatal("want the answer and the organization")
		}
		return a.Result.Content[0].Text
	}
	before := first()
	chooseLanguage(t, f.tenants[orgTenantA], "vi")
	if after := first(); after != before {
		t.Errorf("the data block moved:\n%s\n%s", before, after)
	}
}

func TestWriteLanguage_ChangeSeenAtTheNextCall(t *testing.T) {
	h, f := newTwoOrgMCP(t)
	for _, code := range []string{"vi", "en"} {
		chooseLanguage(t, f.tenants[orgTenantA], code)
		if got, _ := answeredWriteLanguage(t, orgRequest(t, h, orgTenantA, callBody("list_findings", `{}`))); got != code {
			t.Errorf("write_language %q, want %q", got, code)
		}
	}
}

// An organization whose name cleans to nothing is still told its language.
func TestWriteLanguage_WithoutAName(t *testing.T) {
	h, f := newTwoOrgMCP(t)
	old := f.tenants[orgTenantA]
	f.tenants[orgTenantA] = tenant.Reconstitute(old.ID(), "", old.Slug(), "", "", nil, wtUser, old.CreatedAt(), old.UpdatedAt())
	chooseLanguage(t, f.tenants[orgTenantA], "vi")
	got := orgRequest(t, h, orgTenantA, callBody("list_findings", `{}`))
	if v, _ := answeredWriteLanguage(t, got); v != "vi" {
		t.Errorf("write_language %q: %s", v, got)
	}
	if strings.Contains(got, `"organization":""`) {
		t.Errorf("an empty name: %s", got)
	}
}

// vietnamesePolicy reads policy, name and language in one read.
type vietnamesePolicy struct{ namedPolicy }

func (p vietnamesePolicy) MCPPolicyAndName(ctx context.Context, id shared.ID) (tenant.MCPSettings, string, string, error) {
	s, name, _, err := p.namedPolicy.MCPPolicyAndName(ctx, id)
	return s, name, "vi", err
}

func TestWriteLanguage_ComesWithThePolicyRead(t *testing.T) {
	h, f := newTwoOrgMCP(t)
	h.SetAIPolicy(vietnamesePolicy{})
	f.asked = nil
	if got, _ := answeredWriteLanguage(t, orgRequest(t, h, orgTenantA, callBody("list_findings", `{}`))); got != "vi" {
		t.Errorf("write_language %q", got)
	}
	if len(f.asked) != 0 {
		t.Errorf("read the organization again: %v", f.asked)
	}
}

func TestWriteLanguage_AboutConnection(t *testing.T) {
	h, f := newIdentityMCP(t)
	about := func() string {
		text, isErr := guideCall(t, h, true, []string{"findings:read"}, "about_connection", `{}`)
		if isErr {
			t.Fatal(text)
		}
		return text
	}
	if got := about(); strings.Contains(got, "write_language") {
		t.Errorf("nothing was chosen: %s", got)
	}
	chooseLanguage(t, f.tenants[wtTenant], "vi")
	if got := about(); !strings.Contains(got, `"write_language":"vi"`) {
		t.Errorf("no write_language: %s", got)
	}
}

// The sentence comes only with a choice, leaves the first 512 characters as
// they are, and ends before the 2048 characters a client may keep.
func TestWriteLanguage_Instructions(t *testing.T) {
	h, f := newTwoOrgMCP(t)
	plain := initializeAs(t, h, orgTenantA, "2025-06-18").Result.Instructions
	if strings.Contains(plain, "Texts you store here") {
		t.Fatalf("nothing was chosen: %s", plain)
	}
	chooseLanguage(t, f.tenants[orgTenantA], "vi")
	text := initializeAs(t, h, orgTenantA, "2025-06-18").Result.Instructions
	if !strings.Contains(text, " "+vietnameseSentence+" ") {
		t.Fatalf("no sentence: %s", text)
	}
	if text[:512] != plain[:512] {
		t.Errorf("the first 512 characters changed: %s", text[:512])
	}
	if without := strings.Replace(text, vietnameseSentence+" ", "", 1); without != plain {
		t.Errorf("something else changed: %s", without)
	}

	long := strings.Repeat("N", 200)
	old := f.tenants[orgTenantA]
	f.tenants[orgTenantA] = tenant.Reconstitute(old.ID(), long, old.Slug(), "", "", nil, wtUser, old.CreatedAt(), old.UpdatedAt())
	chooseLanguage(t, f.tenants[orgTenantA], "vi")
	text = initializeAs(t, h, orgTenantA, "2025-06-18").Result.Instructions
	if end := strings.Index(text, vietnameseSentence) + len(vietnameseSentence); end > 2048 {
		t.Errorf("the sentence ends at %d", end)
	}

	for code, want := range map[string]string{
		"en": "written in English, also when", "ja": "written in Japanese, also when",
		"ko": "written in Korean, also when", "zh": "written in Chinese, also when",
	} {
		chooseLanguage(t, f.tenants[orgTenantA], code)
		if got := initializeAs(t, h, orgTenantA, "2025-06-18").Result.Instructions; !strings.Contains(got, want) {
			t.Errorf("%s: %s", code, got)
		}
	}
}

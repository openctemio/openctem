package handler

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/skillpack"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/version"
)

func guideCall(t *testing.T, h *MCPHandler, principal bool, perms []string, name, args string) (string, bool) {
	t.Helper()
	return resultText(wtRequest(t, h, principal, perms,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`))
}

// The whole text arrives, although an ordinary field is cut at 1,024
// characters, and it is the text of the installed skill.
func TestGetGuide_ReturnsTheWholeSkill(t *testing.T) {
	h := newFullMCP()
	for _, s := range skillpack.Default.Skills {
		text, isErr := guideCall(t, h, true, nil, "get_guide", `{"name":"`+s.Name+`"}`)
		if isErr {
			t.Fatalf("%s: %s", s.Name, text)
		}
		var got struct{ Name, Version, Guide string }
		if err := json.Unmarshal([]byte(text), &got); err != nil {
			t.Fatal(err)
		}
		if got.Name != s.Name || got.Version != s.Version || got.Guide != s.Guide.String() || len(got.Guide) < 2000 {
			t.Errorf("%s: got %q %q with %d of %d characters", s.Name, got.Name, got.Version, len(got.Guide), len(s.Guide.String()))
		}
	}
}

// Every file a guide sends the reader to arrives whole.
func TestGetGuide_ReturnsEveryFile(t *testing.T) {
	h := newFullMCP()
	for _, s := range skillpack.Default.Skills {
		for _, f := range s.Files {
			text, isErr := guideCall(t, h, true, nil, "get_guide", `{"name":"`+s.Name+`","file":"`+f+`"}`)
			var got struct{ File, Guide string }
			if err := json.Unmarshal([]byte(text), &got); err != nil || isErr {
				t.Fatalf("%s %s: %v %s", s.Name, f, err, text)
			}
			want, _ := skillpack.Default.File(s.Name, f)
			if got.File != f || got.Guide == "" || got.Guide != want.String() {
				t.Errorf("%s: got %q with %d of %d characters", s.Name, got.File, len(got.Guide), len(want.String()))
			}
		}
	}
}

func TestGetGuide_Schema(t *testing.T) {
	names, seen := []any{}, map[string]bool{}
	for _, s := range skillpack.Default.Skills {
		names = append(names, s.Name)
		for _, f := range s.Files {
			seen[f] = true
		}
	}
	files := []any{}
	for _, f := range slices.Sorted(maps.Keys(seen)) {
		files = append(files, f)
	}
	want := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"name": map[string]any{
				"type": "string", "enum": names, "description": "the guide to read; leave it out for the list",
			},
			"file": map[string]any{
				"type": "string", "enum": files, "description": "a file that this guide sends you to; only with name",
			},
		},
	}
	var got map[string]any
	if err := json.Unmarshal(guideSchema(), &got); err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 || len(files) == 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestGetGuide_NamesAreFixed(t *testing.T) {
	h := newFullMCP()
	text, isErr := guideCall(t, h, true, nil, "get_guide", `{}`)
	if isErr {
		t.Fatal(text)
	}
	for _, s := range skillpack.Default.Skills {
		if !strings.Contains(text, s.Name) {
			t.Errorf("the list misses %s: %s", s.Name, text)
		}
		if !strings.Contains(string(mcpToolByName(h, "get_guide").InputSchema), `"`+s.Name+`"`) {
			t.Errorf("the schema does not name %s", s.Name)
		}
	}
	for _, args := range []string{`{"name":"../LICENSE"}`, `{"name":"README.md"}`, `{"name":"openctem"}`, `{"file":"x"}`,
		`{"file":"references/working-rules.md"}`, `{"name":"openctem-check-cve","file":"SKILL.md"}`,
		`{"name":"openctem-check-cve","file":"../openctem-setup/SKILL.md"}`, `{"name":"openctem-check-cve","file":"references/jira-setup.md"}`} {
		if text, isErr := guideCall(t, h, true, nil, "get_guide", args); !isErr || !strings.Contains(text, mcpErrInvalidArgument) {
			t.Errorf("%s: %s", args, text)
		}
	}
}

func mcpToolByName(h *MCPHandler, name string) *mcpTool {
	for i := range h.tools {
		if h.tools[i].Name == name {
			return &h.tools[i]
		}
	}
	return &mcpTool{}
}

// The way around the guard is a type only the embedded package can fill: the
// same field name in any other result is cut and cleaned as before.
func TestGetGuide_TheGuardStaysForEverythingElse(t *testing.T) {
	h := newFullMCP()
	long := strings.Repeat("a", mcpMaxShortRunes+500) + " password=hunter2hunter2"
	for label, result := range map[string]any{
		"a map":                   map[string]any{"name": "x", "guide": long},
		"a struct":                struct{ Guide string }{long},
		"a map beside true text":  map[string]any{"guide": skillpack.Default.Skills[0].Guide, "note": long},
		"a guide in untrusted":    untrustedResult(map[string]any{"guide": long}, nil),
		"a pointer to the result": &mcpGuideResult{Name: long},
		"a guide we do not have":  mcpGuideResult{Name: long},
		"a file we do not have":   mcpGuideResult{Name: skillpack.Default.Skills[0].Name, Version: skillpack.Default.Skills[0].Version, File: long},
		"a guide with more in it": mcpGuideResult{Name: skillpack.Default.Skills[0].Name, Version: long, Guide: skillpack.Default.Skills[0].Guide},
	} {
		tool := &mcpTool{Name: "x", InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			call: func(context.Context, string, json.RawMessage) (any, error) { return result, nil }}
		text, terr := h.execTool(context.Background(), wtTenant, tool, nil)
		if terr != nil {
			t.Fatalf("%s: %v", label, terr)
		}
		if strings.Contains(string(text), strings.Repeat("a", mcpMaxShortRunes+1)) || strings.Contains(string(text), "hunter2") {
			t.Errorf("%s: not guarded: %d bytes", label, len(text))
		}
	}
}

func TestGuidePrompts_AreTheSkills(t *testing.T) {
	h := newFullMCP()
	for _, s := range skillpack.Default.Skills {
		out := wtRequest(t, h, true, nil, `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"`+s.Name+`"}}`)
		b, _ := json.Marshal(out["result"])
		var got mcpPromptResult
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Messages) != 1 || got.Messages[0].Content.Text != s.Guide.String() || got.Description != s.Summary {
			t.Errorf("%s: %d messages, description %q", s.Name, len(got.Messages), got.Description)
		}
	}
}

// Many applications show the model only the first characters. The security
// rules are there whatever the organization is called.
func TestInstructions_NameTheGuideFirst(t *testing.T) {
	h, f := newTwoOrgMCP(t)
	longest := strings.Repeat("N", 200)
	for name, wantGuide := range map[string]bool{"Example Shop": true, longest: false} {
		if err := f.tenants[orgTenantA].UpdateName(name); err != nil {
			t.Fatal(err)
		}
		text := initializeAs(t, h, orgTenantA, "2025-06-18").Result.Instructions
		first := []rune(text)[:min(512, len([]rune(text)))]
		wants := slices.Clone(instructionsFirst)
		if wantGuide {
			wants = append(wants, "get_guide")
		}
		for _, want := range wants {
			if !strings.Contains(string(first), want) {
				t.Errorf("name of %d characters: the first 512 do not say %s: %s", len(name), want, string(first))
			}
		}
		if !strings.Contains(text, "get_guide") {
			t.Errorf("nothing about the guides: %s", text)
		}
	}
	info, _ := newFullMCP().initializeResult()["serverInfo"].(map[string]any)
	if info["version"] != version.Get().Version {
		t.Errorf("serverInfo %v, want the version of the server", info)
	}
}

// identityFake answers for the organizations and people it knows.
type identityFake struct {
	tenants map[string]*tenant.Tenant
	users   map[string]*user.User
	asked   []string
}

func (f *identityFake) GetTenant(_ context.Context, id string) (*tenant.Tenant, error) {
	f.asked = append(f.asked, id)
	if t := f.tenants[id]; t != nil {
		return t, nil
	}
	return nil, shared.ErrNotFound
}

func (f *identityFake) GetProfile(_ context.Context, id string) (*user.User, error) {
	f.asked = append(f.asked, id)
	if u := f.users[id]; u != nil {
		return u, nil
	}
	return nil, errors.New("database: connection refused to 192.0.2.10")
}

func newIdentityMCP(t *testing.T) (*MCPHandler, *identityFake) {
	t.Helper()
	one, err := tenant.NewTenant("Example One", "example-one", wtUser)
	if err != nil {
		t.Fatal(err)
	}
	other, err := tenant.NewTenant("Other Company", "other-company", wtUser)
	if err != nil {
		t.Fatal(err)
	}
	person, err := user.New("an@example.com", "An Example")
	if err != nil {
		t.Fatal(err)
	}
	f := &identityFake{tenants: map[string]*tenant.Tenant{wtTenant: one, "other": other}, users: map[string]*user.User{wtUser: person}}
	h := newFullMCP()
	h.SetIdentity(f, f)
	return h, f
}

func TestAboutConnection_SaysWhoAndWhere(t *testing.T) {
	h, f := newIdentityMCP(t)
	text, isErr := guideCall(t, h, true, []string{"findings:read"}, "about_connection", `{}`)
	if isErr {
		t.Fatal(text)
	}
	for _, want := range []string{"Example One", "An Example", version.Get().Version, `"sign_in":"application"`, skillpack.Default.Version} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in %s", want, text)
		}
	}
	// Nothing of another organization, no address, no internal id.
	for _, never := range []string{"Other Company", "an@example.com", wtTenant, wtUser} {
		if strings.Contains(text, never) {
			t.Errorf("holds %q: %s", never, text)
		}
	}
	for _, id := range f.asked {
		if id != wtTenant && id != wtUser {
			t.Errorf("read %s, which is not of this connection", id)
		}
	}
	key := context.WithValue(context.Background(), middleware.AuthProviderKey, middleware.AuthProviderAPIKey)
	res, err := h.toolAboutConnection(key, wtTenant, nil)
	if m, _ := res.(map[string]any); err != nil || m["sign_in"] != "api_key" {
		t.Errorf("api key: %v %v", res, err)
	}
	if text, isErr := guideCall(t, h, true, nil, "about_connection", `{"tenant_id":"other"}`); !isErr || strings.Contains(text, "Other Company") {
		t.Errorf("took an organization as argument: %s", text)
	}
}

// Names are typed by people: they stay marked as data, and a failed read says
// nothing about why.
func TestAboutConnection_NamesAreDataAndErrorsAreQuiet(t *testing.T) {
	h, f := newIdentityMCP(t)
	text, _ := guideCall(t, h, true, nil, "about_connection", `{}`)
	var got struct {
		Untrusted map[string]string `json:"untrusted_data"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil || got.Untrusted["organization"] != "Example One" || got.Untrusted["person"] != "An Example" {
		t.Errorf("names are not under untrusted_data: %s", text)
	}
	delete(f.users, wtUser)
	text, isErr := guideCall(t, h, true, nil, "about_connection", `{}`)
	if !isErr || strings.Contains(text, "192.0.2.10") {
		t.Errorf("a failed read: %v %s", isErr, text)
	}
}

func TestSkillsDownload(t *testing.T) {
	h := NewMCPSkillsHandler(logger.NewNop())
	get := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.Download(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/mcp-access/skills"+query, nil))
		return rec
	}
	for query, root := range map[string]string{"": skillpack.ZipRoot, "?skill=openctem-check-cve": "openctem-check-cve"} {
		rec := get(query)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" ||
			!strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("%q: %d %v", query, rec.Code, rec.Header())
		}
		r, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range r.File {
			if !strings.HasPrefix(f.Name, root+"/") {
				t.Errorf("%q: holds %s", query, f.Name)
			}
		}
	}
	if rec := get("?skill=../LICENSE"); rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "LICENSE") {
		t.Errorf("unknown skill: %d %s", rec.Code, rec.Body)
	}
}

// about_connection says whether this connection can change anything, so that
// nobody has to guess it from the list of tools.
func TestAboutConnection_SaysWhetherItMayChangeData(t *testing.T) {
	h, _ := newIdentityMCP(t)
	for want, perms := range map[string][]string{
		`"may_change_data":false`: {"findings:read"},
		`"may_change_data":true`:  {"findings:read", "findings:write", "findings:triage", "findings:comment"},
	} {
		text, isErr := guideCall(t, h, true, perms, "about_connection", `{}`)
		if isErr || !strings.Contains(text, want) {
			t.Errorf("%v: no %s in %s", perms, want, text)
		}
	}
}

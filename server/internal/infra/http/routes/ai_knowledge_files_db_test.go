package routes

// The knowledge workspace over the real routes
// (docs/specs/ai-knowledge-workspace.md): who may call what, what a conflict
// tells, and which bodies are refused.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aiknowledge"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type knowledgeCall func(method, path, body, as string, want int, text string) map[string]any

func knowledgeRoutes(t *testing.T) (*sensitiveHarness, knowledgeCall, func(map[string]any, string) string) {
	t.Helper()
	h := newSensitiveHarness(t, func(hs *Handlers, db *postgres.DB) {
		svc := aiknowledge.New(postgres.NewAIKnowledgeRepository(db), nil, nil, logger.NewNop())
		c, err := crypto.NewCipherFromHex(strings.Repeat("2e", 32))
		if err != nil {
			t.Fatal(err)
		}
		svc.SetEncryptor(c)
		hs.AIKnowledge = handler.NewAIKnowledgeHandler(svc, logger.NewNop())
	})
	do := func(method, path, body, as string, want int, text string) map[string]any {
		t.Helper()
		got, resp := h.call(method, "/api/v1/ai/knowledge"+path, body, as)
		if got != want || !strings.Contains(resp, text) {
			t.Fatalf("%s %s: %d %.300s, want %d %s", method, path, got, resp, want, text)
		}
		out := map[string]any{}
		_ = json.Unmarshal([]byte(resp), &out)
		return out
	}
	str := func(m map[string]any, key string) string {
		t.Helper()
		s, ok := m[key].(string)
		if !ok {
			t.Fatalf("no %s in %v", key, m)
		}
		return s
	}
	return h, do, str
}

// Scenario 28: approving a folder approves no text, and a folder that is on
// again serves only what was approved before.
func TestKnowledgeFolderApprovalApprovesNoText_DB(t *testing.T) {
	h, do, str := knowledgeRoutes(t)
	o := h.org()
	admin, owner := h.session(o.tid, o.admin, "admin"), h.session(o.tid, o.owner, "owner")
	src := "/sources/" + str(do("POST", "/sources", `{"name":"Runbooks","visibility":"organization","data_class":"internal"}`, admin, 201, ""), "id")
	do("POST", src+"/documents", `{"title":"Hosts","text":"alpha hosts"}`, admin, 201, "")
	d := do("POST", src+"/approve", "", owner, 200, `"status":"approved"`)
	versions, _ := d["document_versions"].([]any)
	first, _ := versions[0].(map[string]any)
	if len(versions) != 1 || first["status"] != "pending" {
		t.Fatalf("approving the folder decided on a text nobody named: %v", versions)
	}
	do("POST", "/preview", `{"query":"alpha hosts"}`, owner, 200, `"data":[]`)

	read := "/files/" + str(first, "lineage_id")
	digest := str(do("GET", read+"/versions/"+str(first, "id"), "", owner, 200, "alpha"), "digest")
	do("POST", read+"/approve", `{"version_id":"`+str(first, "id")+`","digest":"`+digest+`"}`, owner, 200, "")
	do("POST", src+"/documents", `{"title":"Zones","text":"alpha zones"}`, admin, 201, "")
	do("POST", src+"/disable", "", admin, 200, "")
	do("POST", src+"/approve", "", owner, 200, `"pending_documents":1`)
	if got := do("POST", "/preview", `{"query":"alpha"}`, owner, 200, "alpha hosts"); len(got["data"].([]any)) != 1 {
		t.Fatalf("the folder is on again: %v", got)
	}
	do("POST", src+"/approve", "", owner, 409, "")
}

func TestKnowledgeFileRoutes_DB(t *testing.T) {
	h, do, str := knowledgeRoutes(t)
	o := h.org()
	admin, admin2 := h.session(o.tid, o.admin, "admin"), h.session(o.tid, h.member(o.tid, "admin"), "admin")
	other, member := h.session(o.other, o.otherAdmin, "admin"), h.session(o.tid, o.member, "member")
	folder := str(do("POST", "/sources", `{"name":"Runbooks","visibility":"organization","data_class":"internal"}`, admin, 201, ""), "id")
	foreign := str(do("POST", "/sources", `{"name":"Theirs","visibility":"organization","data_class":"internal"}`, other, 201, ""), "id")
	file := str(do("POST", "/files", `{"source_id":"`+folder+`","title":"Hosts","text":"one"}`, admin, 201, ""), "file_id")
	f := "/files/" + file

	// Scenario 3: the conflict names who saved and when.
	do("PUT", f+"/draft", `{"revision":1,"title":"Hosts","text":"two"}`, admin2, 200, `"revision":2`)
	c := do("PUT", f+"/draft", `{"revision":1,"title":"Hosts","text":"mine"}`, admin, 409, "AI_KNOWLEDGE_DRAFT_CHANGED")
	if d, _ := c["details"].(map[string]any); d == nil || d["revision"] != 2.0 || d["saved_by"] == nil || d["saved_at"] == nil {
		t.Fatalf("conflict details: %v", c)
	}

	// A taken name is all the answer tells: not which file has it, nor whose.
	c = do("POST", "/files", `{"source_id":"`+folder+`","title":"hosts","text":""}`, admin2, 409, "AI_KNOWLEDGE_NAME_TAKEN")
	delete(c, "request_id")
	if len(c) != 3 || c["error"] == nil || c["code"] == nil || c["message"] != "A file with this name exists in the folder." {
		t.Fatalf("a taken name: %v", c)
	}

	// Scenarios 15 and 18: bytes that are not text, and one byte too many.
	do("POST", "/files", `{"source_id":"`+folder+`","title":"Latin","text":"caf`+"\xe9"+`"}`, admin, 400, "AI_KNOWLEDGE_NOT_TEXT")
	do("POST", "/sources/"+folder+"/documents", `{"title":"Latin","text":"caf`+"\xe9"+`"}`, admin, 400, "AI_KNOWLEDGE_NOT_TEXT")
	do("PUT", f+"/draft", `{"revision":2,"title":"Hosts","text":"`+strings.Repeat("a", 256*1024+1)+`"}`, admin, 400, "AI_KNOWLEDGE_TOO_LARGE")
	do("PUT", f+"/draft", `{"revision":2,"title":"Hosts","text":"`+strings.Repeat("a", 800*1024)+`"}`, admin, 400, "AI_KNOWLEDGE_TOO_LARGE")

	sent := do("POST", f+"/versions", `{"revision":2}`, admin, 201, `"status":"pending"`)
	waiting, _ := sent["waiting"].(map[string]any)
	version := str(waiting, "id")
	digest := str(do("GET", f+"/versions/"+version, "", admin, 200, `"text":"two"`), "digest")
	do("PUT", f+"/draft", `{"revision":0,"title":"Hosts","text":"three"}`, admin, 200, `"revision":1`)

	// Scenarios 12 and 13: every route refuses a member without the
	// permission, and does not know another organization's file.
	for _, r := range []struct{ method, path, body string }{
		{"GET", f, ""},
		{"GET", f + "/versions/" + version, ""},
		{"PUT", f + "/draft", `{"revision":1,"title":"x","text":"x"}`},
		{"DELETE", f + "/draft?revision=1", ""},
		{"POST", f + "/versions", `{"revision":1}`},
		{"PATCH", f, `{"title":"x","revision":1}`},
		{"PATCH", f, `{"source_id":"` + foreign + `"}`},
		{"POST", f + "/draft", `{"version_id":"` + version + `"}`},
		{"POST", f + "/approve", `{"version_id":"` + version + `","digest":"` + digest + `"}`},
		{"POST", f + "/reject", `{"version_id":"` + version + `"}`},
		{"DELETE", f, ""},
		{"GET", "/sources/" + folder + "/readers", ""},
	} {
		do(r.method, r.path, r.body, member, 403, "")
		do(r.method, r.path, r.body, other, 404, "")
		if r.method != http.MethodGet {
			do(r.method, r.path, r.body, o.ownerKey, 403, "")
		}
	}
	do("POST", "/files", `{"source_id":"`+folder+`","title":"x","text":""}`, other, 404, "")
	do("POST", "/preview", `{"query":"one","draft_file_ids":["`+file+`"]}`, other, 404, "")
	do("PATCH", f, `{"source_id":"`+foreign+`"}`, admin, 404, "")
	do("PATCH", f, `{"source_id":"`+folder+`","title":"x","revision":1}`, admin, 400, "")
	do("PATCH", f, `{"revision":1}`, admin, 400, "")
	do("PATCH", f, `{"title":"Hosts two","revision":1}`, admin, 200, `"title":"Hosts two"`)

	// Approving needs a recent sign-in where the organization asks for it.
	owner := h.session(o.tid, o.owner, "owner")
	*h.fresh = false
	do("POST", f+"/approve", `{"version_id":"`+version+`","digest":"`+digest+`"}`, owner, 403, "STEP_UP_REQUIRED")
	*h.fresh = true
	// Scenario 23: the answer names the version to read, and nothing is approved.
	do("POST", f+"/approve", `{"version_id":"`+version+`"}`, owner, 400, "")
	c = do("POST", f+"/approve", `{"version_id":"`+version+`","digest":"sha256:other"}`, owner, 409, "AI_KNOWLEDGE_TEXT_CHANGED")
	if d, _ := c["details"].(map[string]any); d == nil || d["version_id"] != version {
		t.Fatalf("changed text: %v", c)
	}
	do("POST", f+"/approve", `{"version_id":"`+version+`","digest":"`+digest+`"}`, admin2, 403, "AI_KNOWLEDGE_SELF_APPROVAL")
	do("POST", f+"/approve", `{"version_id":"`+version+`","digest":"`+digest+`"}`, owner, 200, `"status":"approved"`)
	do("GET", f+"/versions/"+version, "", admin, 200, `"text":"two"`)
	do("GET", "/files", "", other, 200, `"data":[]`)
	do("DELETE", f, "", admin, http.StatusNoContent, "")
	do("GET", f, "", admin, 404, "")
}

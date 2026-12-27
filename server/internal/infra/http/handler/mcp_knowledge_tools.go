package handler

import (
	"context"
	"encoding/json"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	kdom "github.com/openctemio/openctem/server/pkg/domain/aiknowledge"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// mcpKnowledgeReader searches the knowledge a person may read.
type mcpKnowledgeReader interface {
	SearchForPerson(ctx context.Context, tenantID, person shared.ID, query string) ([]kdom.Hit, error)
}

// mcpKnowledgeNote is what a search does not cover. It is the same for every
// answer, so it does not tell whether such a folder exists.
const mcpKnowledgeNote = "Only approved files are searched, in folders of the whole organization and of the person's teams. " +
	"Folders marked restricted are never sent to AI applications."

func (h *MCPHandler) buildKnowledgeTool() mcpTool {
	return mcpTool{
		Name: "search_knowledge",
		Description: "Search the organization's own knowledge (how it patches, who does what, its rules) and get the best passages with folder, file and " +
			"date. Ask with a few words, not a sentence." + mcpUntrustedHint,
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"query":{"type":"string","minLength":1,"maxLength":200}},"required":["query"]}`),
		Class:        aipolicy.ClassInternal,
		RequiredPerm: string(permission.AIKnowledgeRead),
		Module:       moduledom.ModuleAITriage,
		Found:        true,
		Find: []string{"knowledge", "policy", "procedure", "runbook", "how do we patch", "how is it done here", findStandard,
			"tri thức", "kiến thức", "quy định", "quy trình", "hướng dẫn nội bộ"},
		call: h.toolSearchKnowledge,
	}
}

type knowledgeArgs struct {
	Query string `json:"query"`
}

func (h *MCPHandler) toolSearchKnowledge(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a knowledgeArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	tid, err := mcpTenant(tenantID)
	if err != nil {
		return nil, err
	}
	hits, err := h.reads.Knowledge.SearchForPerson(ctx, tid, actingPerson(ctx), a.Query)
	if err != nil {
		return nil, err
	}
	type passage struct {
		Folder    string    `json:"folder"`
		File      string    `json:"file"`
		Title     string    `json:"title,omitempty"`
		Body      string    `json:"body"`
		UpdatedAt time.Time `json:"updated_at"`
	}
	rows := make([]passage, 0, len(hits))
	for _, x := range hits {
		rows = append(rows, passage{Folder: x.SourceName, File: x.DocumentTitle, Title: x.ChunkTitle, Body: x.Body, UpdatedAt: x.UpdatedAt})
	}
	meta := map[string]any{"knowledge_note": mcpKnowledgeNote}
	calculatedAt(meta)
	return untrustedResult(map[string]any{"passages": rows}, meta), nil
}

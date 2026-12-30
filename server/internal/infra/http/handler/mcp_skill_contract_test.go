package handler

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"testing"
)

// skillContract is what the repository of the skills knows about this server:
// its checks and its test server run against it, without the server.
type skillContract struct {
	// Instructions are what the server says to every application that connects.
	Instructions string              `json:"instructions"`
	Tools        []skillContractTool `json:"tools"`
	// Words are the result fields and error codes a skill may name.
	Words []string `json:"words"`
}

type skillContractTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Listed      bool            `json:"listed"`
	Changes     bool            `json:"changes"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

func newSkillContract(t *testing.T) skillContract {
	t.Helper()
	h := newFullMCP()
	c := skillContract{Instructions: h.initializeResult()["instructions"].(string)}
	for i := range h.tools {
		tool := &h.tools[i]
		c.Tools = append(c.Tools, skillContractTool{
			Name: tool.Name, Description: tool.Description, Listed: tool.inList(),
			Changes: tool.changesData(), InputSchema: tool.InputSchema,
		})
	}
	slices.SortFunc(c.Tools, func(a, b skillContractTool) int {
		if a.Name < b.Name {
			return -1
		}
		return 1
	})
	c.Words = slices.Sorted(maps.Keys(skillResultWords(t)))
	return c
}

// TestSkillContract writes the contract to SKILL_CONTRACT_OUT when that is
// set (docs/specs/agent-skills.md).
func TestSkillContract(t *testing.T) {
	c := newSkillContract(t)
	if len(c.Tools) < 40 || len(c.Words) < 200 {
		t.Fatalf("%d tools and %d words; the registry moved?", len(c.Tools), len(c.Words))
	}
	out := os.Getenv("SKILL_CONTRACT_OUT")
	if out == "" {
		return
	}
	b, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

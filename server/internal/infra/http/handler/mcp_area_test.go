package handler

import (
	"maps"
	"testing"
)

// mcpArea is what one area of tools adds to the tests that watch every tool.
// Its own test file registers it, so areas built side by side never edit the
// same table:
//
//	var _ = registerMCPArea(mcpArea{twins: ..., setup: ...})
type mcpArea struct {
	// twins are the REST routes each tool stands for.
	twins map[string]mcpTwin
	// writes and proposals are the security notes of the tools that change
	// something (mcpWriteToolAllowlist, mcpProposalToolAllowlist).
	writes, proposals map[string]string
	// args is the struct each tool reads its arguments into.
	args map[string]any
	// questions are what people ask for each tool that is found, in English
	// and in Vietnamese.
	questions []findQuestion
	// setup switches the area's tools on with services nobody calls.
	setup func(*MCPHandler)
}

var mcpAreaSetups []func(*MCPHandler)

func registerMCPArea(a mcpArea) bool {
	add := func(into, from map[string]string) {
		for k, v := range from {
			if _, dup := into[k]; dup {
				panic("two areas have the tool " + k)
			}
			into[k] = v
		}
	}
	for k := range a.twins {
		if _, dup := mcpToolTwins[k]; dup {
			panic("two areas have the tool " + k)
		}
	}
	maps.Copy(mcpToolTwins, a.twins)
	maps.Copy(mcpToolArgs, a.args)
	add(mcpWriteToolAllowlist, a.writes)
	add(mcpProposalToolAllowlist, a.proposals)
	findQuestions = append(findQuestions, a.questions...)
	if a.setup != nil {
		mcpAreaSetups = append(mcpAreaSetups, a.setup)
	}
	return true
}

// A tool name stands for one tool.
func TestToolNamesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, tool := range newFullMCP().tools {
		if seen[tool.Name] {
			t.Errorf("two tools are called %s", tool.Name)
		}
		seen[tool.Name] = true
	}
}

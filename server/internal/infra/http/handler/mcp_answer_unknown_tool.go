package handler

import (
	"context"
	"slices"

	"github.com/openctemio/openctem/server/pkg/brand"
)

// A client that holds an old tool list, or a model that guessed, calls a name
// that is no tool. The answer names the nearest tool this person can use; a
// tool they cannot use is never named, and the name asked for is not repeated.

const (
	mcpErrUnknownTool = "unknown_tool"
	// maxNameTypos is how far a name with no word in common may be and still
	// be taken for a slip of the pen.
	maxNameTypos = 3
)

func (h *MCPHandler) unknownTool(ctx context.Context, tenantID, asked string) mcpError {
	e := mcpError{Code: mcpErrUnknownTool, Message: "there is no tool of that name."}
	e.say = sayNotDone + "There is no tool with this name. Reload the tool list of " + brand.Name() + "."
	e.next = "Reload the tool list."
	if name := h.nearestTool(ctx, tenantID, auditName(asked)); name != "" {
		e.say = sayNotDone + "There is no tool with this name. The nearest one you can use is " + name + "."
		e.next = "Reload the tool list of " + brand.Name() + ", then call " + name + " if it does what the user wants."
	}
	return e
}

// nearestTool is the offered tool that shares the most words with name, the
// closer spelling first among equals; empty when none is near.
func (h *MCPHandler) nearestTool(ctx context.Context, tenantID, name string) string {
	want := words(name)
	best, bestShared, bestDistance := "", 0, maxNameTypos+1
	for i := range h.tools {
		t := &h.tools[i]
		if isFinderTool(t.Name) || !h.offered(ctx, tenantID, t) {
			continue
		}
		shared := 0
		for _, w := range words(t.Name) {
			if slices.Contains(want, w) {
				shared++
			}
		}
		d := typos(name, t.Name)
		if shared > bestShared || (shared == bestShared && d < bestDistance) {
			best, bestShared, bestDistance = t.Name, shared, d
		}
	}
	return best
}

// typos is the edit distance of two names.
func typos(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

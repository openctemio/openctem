package handler

import (
	"strings"
	"testing"
)

// The finder and its runners do no act of their own.
var _ = registerMCPArea(mcpArea{twins: map[string]mcpTwin{
	toolFind:       {everyone: "names and texts of tools compiled into the server; it names only those the connection may run"},
	toolReadWith:   {everyone: "runs nothing itself: the call becomes the named tool's before any check"},
	toolChangeWith: {everyone: "runs nothing itself: the call becomes the named tool's before any check"},
}})

// An act only the person does ends in a link and never sounds done.
func TestHandOver(t *testing.T) {
	h := newFullMCP()
	h.webBase = "https://console.example.com"
	got := h.handOver("t1", "/scans/new?from=draft", "Check the targets and press Start")
	url, _ := got[fieldURL].(string)
	next, _ := got[answerNext].(string)
	if got[argStatus] != "person_needed" || got["todo"] != "Check the targets and press Start" ||
		!strings.HasPrefix(url, "https://console.example.com/scans/new?") || !strings.Contains(url, "from=draft") || !strings.Contains(url, "org=t1") ||
		!strings.Contains(next, "Do not say that it is done") {
		t.Errorf("%v", got)
	}
}

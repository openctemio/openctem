package mcpoauth

import (
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A summary message is stored only with a dotted lower-case code and values
// within the size limit; anything else is refused.
func TestSummaryMessageValid(t *testing.T) {
	ok := &SummaryMessage{Code: "mcp.add_finding_comment", Params: map[string]any{"content": "x", "client_visible": true}}
	if err := ok.check(); err != nil {
		t.Fatalf("a well-formed message was refused: %v", err)
	}
	for _, m := range []*SummaryMessage{
		{Code: "", Params: ok.Params},
		{Code: "MCP.Add", Params: ok.Params},
		{Code: "mcp..add", Params: ok.Params},
		{Code: strings.Repeat("a", 97), Params: ok.Params},
		{Code: "mcp.add", Params: map[string]any{"content": strings.Repeat("x", maxSummaryParamsBytes)}},
		{Code: "mcp.add"},
		{Code: "mcp.add", Params: map[string]any{"bad": make(chan int)}},
	} {
		if err := m.check(); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%+v: %v", m, err)
		}
	}
}

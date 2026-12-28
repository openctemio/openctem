package server

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"slices"
	"testing"
)

// The command and scan run handlers open a task about a finding to everybody
// with findings:read when no finding scope is set (unit tests rely on it), and
// they and the sensor's timeline then list no pentest task for anybody, so the
// server must set the data-scope enforcer on all three.
func TestFindingScope_IsWiredOnCommandsAndRuns(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "handlers.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var commands, runs, builder, timeline bool
	for _, d := range file.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			text := make([]string, 0, len(call.Args)+1)
			for _, e := range append([]ast.Expr{call.Fun}, call.Args...) {
				var b bytes.Buffer
				_ = printer.Fprint(&b, fset, e)
				text = append(text, b.String())
			}
			switch {
			case text[0] == "commandHandler.SetFindingScope" && text[1] == "svc.DataScope":
				commands = true
			case text[0] == "sensorHandler.SetCampaignLimits" && text[1] == "svc.DataScope":
				timeline = true
			case text[0] == "newScanWorkflowHandler" && slices.Contains(text[1:], "svc.DataScope"):
				runs = true
			case fn.Name.Name == "newScanWorkflowHandler" && text[0] == "h.SetFindingScope" && text[1] == "scope":
				builder = true
			}
			return true
		})
	}
	if !commands {
		t.Error("the command handler gets no finding scope (commandHandler.SetFindingScope(svc.DataScope))")
	}
	if !timeline {
		t.Error("the sensor timeline gets no campaign limits (sensorHandler.SetCampaignLimits(svc.DataScope))")
	}
	if !runs || !builder {
		t.Errorf("the scan run handler gets no finding scope: passed %v, set %v", runs, builder)
	}
}

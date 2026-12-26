package scope

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Every command passes the guard before it is stored: none is stored with a
// target that is not one value, whoever built it.
func TestWebJobGuard_TargetIsOneValue(t *testing.T) {
	g := NewWebJobGuard(&fakeWebScope{}, fakeConfined{has: true})
	bad := []string{"https://app.example.com/a,b", "app.example.com:443,198.51.100.7", "app.example.com 198.51.100.7"}
	for _, b := range bad {
		for name, cmd := range map[string]*commanddom.Command{
			"scan":     newCmd(t, commanddom.CommandTypeScan, map[string]any{"scanner": "naabu", "targets": []string{"app.example.com", b}}),
			"one":      newCmd(t, commanddom.CommandTypeScan, map[string]any{"scanner": "nuclei", "target": b}),
			"retest":   newCmd(t, commanddom.CommandTypeRetest, map[string]any{"scanner": "nuclei", "targets": []string{b}}),
			"validate": newCmd(t, commanddom.CommandTypeValidate, map[string]any{"executor_kind": "safe-check", "target": map[string]any{"address": b}}),
		} {
			if err := g.GuardCreate(context.Background(), cmd); !errors.Is(err, shared.ErrValidation) {
				t.Errorf("%s of %q: %v, want it refused", name, b, err)
			}
		}
	}
	// The platform does not know what this tool scans: its gates decide by
	// the types it declares, and a URL is always one value.
	ours := newCmd(t, commanddom.CommandTypeScan, map[string]any{"scanner": "a-tool-of-ours", "targets": []string{bad[0]}})
	if err := g.GuardCreate(context.Background(), ours); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("a URL for a tool of ours: %v, want it refused", err)
	}
	for name, cmd := range map[string]*commanddom.Command{
		"network": newCmd(t, commanddom.CommandTypeScan, map[string]any{"scanner": "naabu", "targets": []string{"app.example.com", "https://app.example.com/a%2Cb"}}),
		"code":    newCmd(t, commanddom.CommandTypeScan, map[string]any{"scanner": "semgrep", "targets": []string{"payments, core"}}),
	} {
		if err := g.GuardCreate(context.Background(), cmd); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Targets the guard cannot read are not checked by anyone: the command is
// refused, in every field that names targets.
func TestWebJobGuard_UnreadableTargetsAreRefused(t *testing.T) {
	g := NewWebJobGuard(&fakeWebScope{}, fakeConfined{has: true})
	guard := func(typ commanddom.CommandType, payload string) error {
		cmd, err := commanddom.NewCommand(shared.NewID(), typ, commanddom.CommandPriorityNormal, json.RawMessage(payload))
		if err != nil {
			t.Fatal(err)
		}
		return g.GuardCreate(context.Background(), cmd)
	}
	for _, typ := range []commanddom.CommandType{commanddom.CommandTypeScan, commanddom.CommandTypeRetest, commanddom.CommandTypeConnectorScan, commanddom.CommandTypeValidate} {
		for _, fields := range []string{
			`"targets":"app.example.com,198.51.100.7"`, `"targets":{"a":"app.example.com"}`, `"targets":["app.example.com",7]`,
			`"targets":[["app.example.com"]]`, `"targets":[{"name":"app.example.com"}]`, `"target":7`, `"target":["app.example.com"]`,
			`"target":{"address":["app.example.com"]}`, `"context":"app.example.com"`, `"context":["app.example.com"]`,
			`"targets":["app.example.com"],"context":{"targets":"app.example.com,198.51.100.7"}`, `"context":{"target":7}`,
		} {
			var de *shared.DomainError
			if err := guard(typ, `{"scanner":"naabu",`+fields+`}`); !errors.As(err, &de) || de.Code != "TARGET_NOT_ONE_VALUE" || !strings.Contains(de.Message, "cannot be read") {
				t.Errorf("%s with %s: %v, want it refused", typ, fields, err)
			}
		}
	}
	for _, payload := range []string{
		`{"scanner":"naabu"}`, `{"scanner":"naabu","targets":null,"target":null,"context":null}`, `{"scanner":"naabu","targets":[],"context":{}}`,
		`{"scanner":"naabu","target":"","targets":["app.example.com"],"context":{"targets":["app.example.com"],"note":7}}`,
	} {
		if err := guard(commanddom.CommandTypeScan, payload); err != nil {
			t.Errorf("%s: %v", payload, err)
		}
	}
	// A command that names no targets keeps its own fields.
	if err := guard(commanddom.CommandTypeConnectorSync, `{"targets":"all"}`); err != nil {
		t.Errorf("another command type: %v", err)
	}
}

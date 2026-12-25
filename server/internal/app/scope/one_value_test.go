package scope

import (
	"context"
	"errors"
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

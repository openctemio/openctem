package handler

import (
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
)

// Changes run at once, so what may widen the scan scope must stay out of every
// tool: a person decides about scope, an application at most asks.
func TestNoToolWidensTheScanScope(t *testing.T) {
	widens := []string{"attack_surface:scope:write", "attack_surface:scope:approve", "attack_surface:scope:delete",
		"attack_surface:scope:exclusions:approve", "attack_surface:programs:write", "scans:sources:approve", "scans:windows:override"}
	for _, tool := range newFullMCP().tools {
		for _, p := range append(tool.perms(), tool.actPerm()) {
			if slices.Contains(widens, p) {
				t.Errorf("tool %s needs %s", tool.Name, p)
			}
		}
		if tool.changes() && slices.ContainsFunc(tool.Acts, func(g aiact.Group) bool { return g == aiact.GroupAssets }) {
			t.Errorf("tool %s changes assets or scope targets", tool.Name)
		}
	}
	for _, p := range widens {
		if way := aiact.Decide(aiact.Settings{}, p); way == aiact.WayRun {
			t.Errorf("%s runs at once", p)
		}
	}
}

// No text an application reads still says a confirmation page is the normal
// way.
func TestNoToolPromisesAConfirmationPage(t *testing.T) {
	for _, tool := range newFullMCP().tools {
		if !tool.changes() {
			continue
		}
		for _, old := range []string{"confirms it", "confirms first", "confirms on a page", "confirm it first", "then confirms"} {
			if strings.Contains(strings.ToLower(tool.Description), old) {
				t.Errorf("%s still says %q: %s", tool.Name, old, tool.Description)
			}
		}
	}
}

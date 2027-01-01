package extensionhost

import (
	"context"
	"net/http"
	"testing"

	ext "github.com/openctemio/openctem/server/pkg/extension"
)

// docs/specs/ai-permission-names.md: an extension built before the rename
// starts, and its route asks for the current name.
func TestRenamedAI_ExtensionRoutes(t *testing.T) {
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	handle := func(permission string) ([]Route, error) {
		return routesOf(t, func(_ context.Context, r ext.Router, _ ext.Deps) error {
			return r.Handle(ext.Route{Method: http.MethodGet, Path: "/custom-things", Permission: permission, Grant: "custom_things", Handler: h})
		})
	}
	for _, p := range [][2]string{
		{"ai_triage:trigger", "ai:work:assign"},
		{"ai_work:take", "ai:work:assign_own"},
		{"ai_triage:read", "ai:runs:read"},
		{"ai_knowledge:read", "ai:knowledge:read"},
		{"ai_knowledge:manage", "ai:knowledge:manage"},
		{"ai_settings:read", "ai:settings:read"},
		{"ai_settings:limit", "ai:settings:limit"},
		{"ai_access:manage", "ai:access:manage"},
		{"ai_connections:manage", "ai:connections:manage"},
	} {
		for _, name := range p {
			rs, err := handle(name)
			if err != nil || len(rs) != 1 || rs[0].Permission.String() != p[1] {
				t.Errorf("route with %s: %+v, %v", name, rs, err)
			}
		}
	}
	if _, err := handle("ai:nope:read"); err == nil {
		t.Error("an unknown permission was accepted")
	}
}

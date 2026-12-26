package middleware

import (
	"context"
	"testing"
)

func TestAIAgentLimitNarrowsEveryone(t *testing.T) {
	only := func(name string) func(string) bool { return func(p string) bool { return p == name } }
	for name, ctx := range map[string]context.Context{
		"member":        context.WithValue(context.Background(), FetchedPermissionsKey, []string{"findings:read", "findings:comment"}),
		"administrator": context.WithValue(context.Background(), IsAdminKey, true),
	} {
		if !HasPermission(ctx, "findings:comment") {
			t.Fatalf("%s: no permission to begin with", name)
		}
		limited := WithAIAgentLimit(ctx, only("findings:comment"))
		if HasPermission(limited, "findings:comment") || !HasPermission(limited, "findings:read") {
			t.Errorf("%s: comment %v, read %v", name, HasPermission(limited, "findings:comment"), HasPermission(limited, "findings:read"))
		}
		// A second limit adds to the first and lifts nothing.
		if twice := WithAIAgentLimit(limited, only("findings:read")); HasPermission(twice, "findings:comment") || HasPermission(twice, "findings:read") {
			t.Errorf("%s: a second limit lifted the first", name)
		}
	}
	// It gives nothing.
	if HasPermission(WithAIAgentLimit(context.Background(), only("x")), "findings:read") {
		t.Error("a limit gave a permission")
	}
}

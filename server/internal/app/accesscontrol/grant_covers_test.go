package accesscontrol

import (
	"errors"
	"testing"
)

// An administrator holds scans:ci:read, not scans:ci:runs:read, and may still
// give the narrow one; whoever holds only the narrow one may not give the
// wide one.
func TestMayCarry_WiderCoversNarrow(t *testing.T) {
	wide := grantActor{id: "a", perms: map[string]bool{"scans:ci:read": true}}
	if err := wide.mayCarry([]string{"scans:ci:runs:read"}, false); err != nil {
		t.Errorf("wide holder: %v", err)
	}
	narrow := grantActor{id: "b", perms: map[string]bool{"scans:ci:runs:read": true}}
	if err := narrow.mayCarry([]string{"scans:ci:read"}, false); !errors.Is(err, ErrGrantForbidden) {
		t.Errorf("narrow holder giving the wide permission: %v", err)
	}
	none := grantActor{id: "c", perms: map[string]bool{"scans:read": true}}
	if err := none.mayCarry([]string{"scans:ci:runs:read"}, false); !errors.Is(err, ErrGrantForbidden) {
		t.Errorf("holder of neither: %v", err)
	}
}

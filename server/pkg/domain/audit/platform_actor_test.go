package audit

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestForOrganization_HidesThePersonEverywhere(t *testing.T) {
	const email = "Ann.Lee+ops@example.com"
	for _, actor := range []string{"platform-admin:" + email, "console:" + email, "support:" + email} {
		l, err := NewAuditLog(ActionSSOSAMLConfigUpdated, ResourceTypeSAMLConfig, "r", ResultSuccess)
		if err != nil {
			t.Fatal(err)
		}
		l.WithActor(shared.ID{}, actor).WithActorIP("198.51.100.7").WithActorUserAgent("Firefox").WithSessionID("s1").
			WithMessage("Changed by "+strings.ToLower(email)).WithResourceName(email).
			WithMetadata("step_up", "code").WithMetadata("actor_id", "id-of-the-account").WithMetadata("list", []any{email, map[string]any{"deep": email}}).
			WithChanges(&Changes{Before: map[string]any{"by": email}, After: map[string]any{"n": 3}})
		got := l.ForOrganization()
		all := strings.ToLower(fmt.Sprintf("%v %v %v", got.message, got.resourceName, got.metadata)) + fmt.Sprintf("%v", *got.changes)
		if strings.Contains(strings.ToLower(all), "ann.lee") || strings.Contains(all, "step_up") || strings.Contains(all, "id-of-the-account") || got.ActorEmail() != PlatformActor ||
			got.ActorID() != nil || got.ActorIP() != "" || got.ActorUserAgent() != "" || got.SessionID() != "" {
			t.Errorf("%s: %+v changes %+v", actor, got, got.changes)
		}
		if got.changes.After["n"] != 3 || got.Message() != "Changed by platform administrator" {
			t.Errorf("%s: the rest changed: %+v", actor, got)
		}
		if l.ActorEmail() != actor || l.ActorIP() != "198.51.100.7" || l.changes.Before["by"] != email {
			t.Errorf("%s: the entry itself changed: %+v", actor, l)
		}
	}
}

// An entry of a member is the same entry, also when it says requested_by for
// something other than an SSO change.
func TestForOrganization_LeavesMembersAlone(t *testing.T) {
	l, _ := NewAuditLog(ActionTenantSettingsUpdated, ResourceTypeSettings, "r", ResultSuccess)
	l.WithActor(shared.NewID(), "member@example.com").WithActorIP("192.0.2.1").WithMetadata("requested_by", "member@example.com")
	if got := l.ForOrganization(); got != l {
		t.Errorf("changed: %+v", got)
	}
	if (*AuditLog)(nil).ForOrganization() != nil {
		t.Error("nil")
	}
}

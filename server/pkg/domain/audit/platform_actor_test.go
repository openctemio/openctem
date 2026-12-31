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

// The idle policy was stored with the plain address and an internal reason. The
// control plane is no person, and a reason given after the upgrade is meant for
// the organization.
func TestForOrganization_IdlePolicy(t *testing.T) {
	for _, c := range []struct {
		stored, actor string
		reason        bool
	}{
		{"ann@example.com", PlatformActor, false},
		{PlatformActor, PlatformActor, true},
		{ControlPlaneActor, ControlPlaneActor, true},
	} {
		l, err := NewAuditLog(ActionTenantIdlePolicyChanged, ResourceTypeTenant, "r", ResultSuccess)
		if err != nil {
			t.Fatal(err)
		}
		l.WithActor(shared.ID{}, c.stored).WithMetadata("reason", "note").WithMetadata("enabled", true)
		got := l.ForOrganization()
		if _, ok := got.metadata["reason"]; got.ActorEmail() != c.actor || ok != c.reason || got.metadata["enabled"] != true {
			t.Errorf("%s: actor %q, metadata %v", c.stored, got.ActorEmail(), got.metadata)
		}
		if l.ActorEmail() != c.stored || l.metadata["reason"] != "note" {
			t.Errorf("%s: the entry itself changed", c.stored)
		}
	}
}

// An owner gives support access to a person, so the entries of that access keep
// the name and nothing else of them. The same person elsewhere is not named.
func TestForOrganization_SupportSessionKeepsTheName(t *testing.T) {
	const email, name = "ann.lee@example.com", "Ann Lee"
	read := func(action Action, rt ResourceType, actor, supportName string) *AuditLog {
		t.Helper()
		l, err := NewAuditLog(action, rt, "r", ResultSuccess)
		if err != nil {
			t.Fatal(err)
		}
		l.WithActor(shared.ID{}, actor).WithActorIP("198.51.100.7").WithActorUserAgent("Firefox").WithSessionID("s1").
			WithMessage("Support session started by "+email).WithResourceName(email).
			WithMetadata("support_admin", email).WithMetadata(SupportNameKey, supportName)
		return l.WithSupportName(supportName).ForOrganization()
	}
	texts := func(l *AuditLog) string { return fmt.Sprintf("%v %v %v", l.message, l.resourceName, l.metadata) }

	got := read(ActionSupportSessionStarted, ResourceTypeSupportGrant, "support:"+email, name)
	if got.ActorName() != name || got.ActorEmail() != PlatformActor || got.Message() != "Support session started by "+name ||
		got.ResourceName() != name || got.metadata["support_admin"] != name {
		t.Errorf("support session: %+v", got)
	}
	if strings.Contains(texts(got), email) || got.ActorID() != nil || got.ActorIP() != "" || got.ActorUserAgent() != "" || got.SessionID() != "" {
		t.Errorf("support session holds more than the name: %+v", got)
	}
	// The owner's entry about the access: the owner acted, for a named person.
	if got := read(ActionSupportGrantCreated, ResourceTypeSupportGrant, "owner@example.com", name); got.ActorName() != "" ||
		got.ActorEmail() != "owner@example.com" || got.metadata["support_admin"] != name || strings.Contains(texts(got), email) {
		t.Errorf("grant: %+v", got)
	}
	// Not a support entry, no name known, or a name that is an address.
	for what, l := range map[string]*AuditLog{
		"sign-in":    read(ActionSSOSAMLConfigUpdated, ResourceTypeSAMLConfig, "platform-admin:"+email, name),
		"no name":    read(ActionSupportSessionStarted, ResourceTypeSupportGrant, "support:"+email, " "),
		"an address": read(ActionSupportSessionStarted, ResourceTypeSupportGrant, "support:"+email, email),
	} {
		if l.ActorName() != "" || l.ActorEmail() != PlatformActor || l.Message() != "Support session started by platform administrator" ||
			strings.Contains(texts(l), name) || strings.Contains(texts(l), email) {
			t.Errorf("%s: %+v", what, l)
		}
	}
}

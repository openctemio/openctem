package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestApprovalTargets(t *testing.T) {
	id := shared.NewID().String()
	cases := []struct {
		action ApprovalAction
		target string
		ok     bool
	}{
		{ApprovalGrantSuperAdmin, "email:a@example.com", true},
		{ApprovalGrantSuperAdmin, "admin:" + id, true},
		{ApprovalGrantSuperAdmin, "tenant:" + id, false},
		{ApprovalGrantSuperAdmin, "email:not an email", false},
		{ApprovalRevokeSuperAdmin, "admin:" + id, true},
		{ApprovalRevokeSuperAdmin, "email:a@example.com", false},
		{ApprovalConsoleMFAOff, "off", true},
		{ApprovalConsoleMFAOff, "on", false},
		{ApprovalPlatformIdPRemove, "remove", true},
		{ApprovalPlatformIdPRemove, "require_idp_off", true},
		{ApprovalPlatformIdPRemove, "rename", false},
		{ApprovalSignupOpen, "mode=self_service;accounts=open", true},
		{ApprovalSignupOpen, "mode=admin_only;accounts=domain", true},
		{ApprovalSignupOpen, "mode=self_service;accounts=all", false},
		{ApprovalAuditChainRebaseline, "tenant:" + id, true},
		{ApprovalAuditChainRebaseline, "tenant:" + id + "x", false},
		{ApprovalOrgPurge, "tenant:" + id, true},
		{ApprovalOrgPurge, "admin:" + id, false},
		{ApprovalOrgPurge, "tenant:" + id + "x", false},
		{"admin.other", "off", false},
	}
	for _, c := range cases {
		if got := c.action.IsValid() && c.action.ValidTarget(c.target); got != c.ok {
			t.Errorf("%s %q valid = %v, want %v", c.action, c.target, got, c.ok)
		}
	}
	if got, ok := TargetID("tenant:" + id); !ok || got.String() != id {
		t.Errorf("TargetID = %v, %v", got, ok)
	}
}

func TestApprovalStatus(t *testing.T) {
	now := time.Now()
	used := now
	cases := map[string]Approval{
		ApprovalPending:  {ExpiresAt: now.Add(time.Hour)},
		ApprovalApproved: {ExpiresAt: now.Add(time.Hour), Decision: DecisionApproved},
		ApprovalRejected: {ExpiresAt: now.Add(-time.Hour), Decision: DecisionRejected},
		ApprovalCanceled: {ExpiresAt: now.Add(time.Hour), Decision: DecisionCanceled},
		ApprovalExpired:  {ExpiresAt: now, Decision: DecisionApproved},
		ApprovalUsed:     {ExpiresAt: now.Add(-time.Hour), Decision: DecisionApproved, ConsumedAt: &used},
	}
	for want, a := range cases {
		if got := a.Status(now); got != want {
			t.Errorf("status = %q, want %q", got, want)
		}
	}
}

func TestOwnerRecoveryTarget(t *testing.T) {
	org := shared.NewID()
	at := time.Date(2026, 12, 29, 7, 30, 0, 123456000, time.UTC)
	target := OwnerRecoveryTarget(org, " New.Owner@Example.com ", at)
	if !ApprovalOwnerRecovery.IsValid() || !ApprovalOwnerRecovery.ValidTarget(target) {
		t.Fatalf("%s is refused", target)
	}
	id, email, blockedAt, ok := ParseOwnerRecoveryTarget(target)
	if !ok || id != org || email != "new.owner@example.com" || !blockedAt.Equal(at) {
		t.Fatalf("parsed %v %q %v %v", id, email, blockedAt, ok)
	}
	// The same moment in another zone is the same target; another block is not.
	if OwnerRecoveryTarget(org, email, at.In(time.FixedZone("x", 7*3600))) != target {
		t.Error("the zone changes the target")
	}
	if OwnerRecoveryTarget(org, email, at.Add(time.Microsecond)) == target {
		t.Error("another block gives the same target")
	}
	for _, bad := range []string{"", "off", "sha256:" + strings.Repeat("0", 64),
		OwnerRecoveryTarget(org, strings.Repeat("a", 64)+"@"+strings.Repeat("b", 240)+".example", at), "tenant:" + org.String(), `{"recover_organization":"x","email":"a@example.com","blocked_at":"2026-12-29T07:30:00Z"}`,
		strings.Replace(target, `"email"`, `"extra":1,"email"`, 1), strings.Replace(target, "new.owner", "New.Owner", 1)} {
		if ApprovalOwnerRecovery.ValidTarget(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

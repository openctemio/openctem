package admin

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestPrivateNetworksTarget(t *testing.T) {
	target := PrivateNetworksTarget([]string{"192.168.7.0/24", "10.1.0.0/16"})
	if target != `{"open":["10.1.0.0/16","192.168.7.0/24"]}` || !ApprovalPrivateNetworksOpen.IsValid() || !ApprovalPrivateNetworksOpen.ValidTarget(target) {
		t.Fatalf("target = %s", target)
	}
	if got := PrivateNetworksLabel(target); got != "10.1.0.0/16, 192.168.7.0/24" {
		t.Fatalf("label = %q", got)
	}
	for _, bad := range []string{"", "{}", `{"open":[]}`, `{"open":["10.1.0.1/16"]}`, `{"open":["b","a"]}`,
		`{"open":["192.168.7.0/24","10.1.0.0/16"]}`, `{"open":["10.1.0.0/16"],"x":1}`} {
		if ApprovalPrivateNetworksOpen.ValidTarget(bad) {
			t.Errorf("%q must not validate", bad)
		}
	}
	var many []string
	for i := range 60 {
		many = append(many, fmt.Sprintf("10.%d.0.0/16", i))
	}
	if long := PrivateNetworksTarget(many); !strings.HasPrefix(long, "sha256:") || !ApprovalPrivateNetworksOpen.ValidTarget(long) {
		t.Fatalf("long target must be the hash form: %s", long)
	}
}

func TestPlatformRoleTarget(t *testing.T) {
	id := shared.NewID()
	target := PlatformRoleTarget(id, "support")
	if !ApprovalPlatformRoleAssign.IsValid() || !ApprovalPlatformRoleAssign.ValidTarget(target) {
		t.Fatalf("own target must validate: %s", target)
	}
	if target == PlatformRoleTarget(id, "auditor") || target == PlatformRoleTarget(shared.NewID(), "support") {
		t.Fatal("the target does not bind the person and the role")
	}
	for _, bad := range []string{"", "admin:" + id.String(), `{"admin":"x","role":"support"}`,
		`{"admin":"` + id.String() + `","role":"Support Role"}`, `{"admin":"` + id.String() + `","role":"support","x":1}`} {
		if ApprovalPlatformRoleAssign.ValidTarget(bad) {
			t.Errorf("%q must not validate", bad)
		}
	}
}

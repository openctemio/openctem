package bountyprogram

import (
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A program entry must be a public internet target: every private,
// loopback, link-local, unique-local, carrier-grade NAT or reserved range is
// refused, as is any range that overlaps one, and names that exist only
// inside a network.
func TestPublicTarget(t *testing.T) {
	refused := []struct {
		t       scope.TargetType
		pattern string
	}{
		{scope.TargetTypeCIDR, "10.0.0.0/8"},
		{scope.TargetTypeIPAddress, "10.0.0.5"},
		{scope.TargetTypeCIDR, "172.16.0.0/12"},
		{scope.TargetTypeCIDR, "172.20.1.0/24"},
		{scope.TargetTypeCIDR, "192.168.1.0/24"},
		{scope.TargetTypeIPAddress, "127.0.0.1"},
		{scope.TargetTypeIPAddress, "169.254.169.254"},
		{scope.TargetTypeCIDR, "100.64.0.0/10"},
		{scope.TargetTypeIPAddress, "100.100.1.1"},
		{scope.TargetTypeIPAddress, "0.0.0.0"},
		{scope.TargetTypeCIDR, "198.18.0.0/15"},
		{scope.TargetTypeIPAddress, "224.0.0.1"},
		{scope.TargetTypeIPAddress, "255.255.255.255"},
		{scope.TargetTypeIPAddress, "::1"},
		{scope.TargetTypeCIDR, "fc00::/7"},
		{scope.TargetTypeCIDR, "fd12:3456::/32"},
		{scope.TargetTypeIPAddress, "fe80::1"},
		{scope.TargetTypeIPAddress, "ff02::1"},
		{scope.TargetTypeIPAddress, "::ffff:10.0.0.5"},
		{scope.TargetTypeCIDR, "::ffff:10.0.0.0/104"},
		// A range that overlaps a private block, not only one inside it.
		{scope.TargetTypeCIDR, "0.0.0.0/0"},
		{scope.TargetTypeCIDR, "8.0.0.0/6"},
		{scope.TargetTypeCIDR, "::/0"},
		{scope.TargetTypeIPRange, "9.255.255.250-10.0.0.4"},
		{scope.TargetTypeIPRange, "192.168.0.1-192.168.0.9"},
		// Internal names and addresses inside URLs.
		{scope.TargetTypeDomain, "localhost"},
		{scope.TargetTypeDomain, "db.corp"},
		{scope.TargetTypeDomain, "*.internal"},
		{scope.TargetTypeDomain, "printer.local"},
		{scope.TargetTypeDomain, "nas.home.arpa"},
		{scope.TargetTypeDomain, "intranet"},
		{scope.TargetTypeURL, "https://10.0.0.5/admin/*"},
		{scope.TargetTypeURL, "https://[fd00::1]:8443/api*"},
		{scope.TargetTypeURL, "https://wiki.internal/app*"},
		{scope.TargetTypeIPAddress, "not-an-address"},
	}
	for _, c := range refused {
		if PublicTarget(c.t, c.pattern) {
			t.Errorf("%s %s accepted as public", c.t, c.pattern)
		}
	}
	accepted := []struct {
		t       scope.TargetType
		pattern string
	}{
		{scope.TargetTypeIPAddress, "8.8.8.8"},
		{scope.TargetTypeCIDR, "203.0.113.0/24"},
		{scope.TargetTypeCIDR, "11.0.0.0/8"},
		{scope.TargetTypeIPRange, "1.1.1.1-1.1.1.9"},
		{scope.TargetTypeCIDR, "100.128.0.0/16"}, // just past the carrier-grade NAT block
		{scope.TargetTypeCIDR, "172.32.0.0/16"},  // just past 172.16.0.0/12
		{scope.TargetTypeIPAddress, "2001:4860:4860::8888"},
		{scope.TargetTypeCIDR, "2001:db8::/32"},
		{scope.TargetTypeDomain, "shop.example.com"},
		{scope.TargetTypeDomain, "*.acme.example"},
		{scope.TargetTypeDomain, "local.example.com"},
		{scope.TargetTypeURL, "https://app.example.com/api/*"},
		{scope.TargetTypeURL, "https://8.8.4.4/dns*"},
	}
	for _, c := range accepted {
		if !PublicTarget(c.t, c.pattern) {
			t.Errorf("%s %s refused as not public", c.t, c.pattern)
		}
	}
}

// The refusal is a validation error (400) with its code, naming the
// refused targets in plain words.
func TestCheckPublicTargets(t *testing.T) {
	if err := CheckPublicTargets([]Planned{{TargetType: scope.TargetTypeDomain, Pattern: "shop.example.com"}}); err != nil {
		t.Fatalf("public: %v", err)
	}
	err := CheckPublicTargets([]Planned{
		{TargetType: scope.TargetTypeDomain, Pattern: "shop.example.com"},
		{TargetType: scope.TargetTypeCIDR, Pattern: "10.0.0.0/8"},
		{TargetType: scope.TargetTypeCIDR, Pattern: "100.64.0.0/10"},
	})
	var de *shared.DomainError
	if !errors.Is(err, shared.ErrValidation) || !errors.As(err, &de) || de.Code != CodeTargetNotPublic {
		t.Fatalf("refusal: %v", err)
	}
	if !strings.Contains(de.Message, "10.0.0.0/8") || !strings.Contains(de.Message, "100.64.0.0/10") ||
		strings.Contains(de.Message, "shop.example.com") || !strings.Contains(de.Message, "public internet") {
		t.Fatalf("message: %s", de.Message)
	}
	many := make([]string, 8)
	for i := range many {
		many[i] = "10.0.0." + string(rune('1'+i))
	}
	var me *shared.DomainError
	if !errors.As(NotPublicError(many), &me) || strings.Contains(me.Message, "10.0.0.6") || !strings.Contains(me.Message, "and others") {
		t.Fatalf("bounded message: %s", me.Message)
	}
}

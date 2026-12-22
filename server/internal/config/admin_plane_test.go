package config

import (
	"net/netip"
	"testing"

	"github.com/openctemio/openctem/server/internal/testneed"
)

func TestParseAdminAllowedCIDRs(t *testing.T) {
	p, err := ParseAdminAllowedCIDRs([]string{"10.0.0.0/8", " 203.0.113.7 ", "2001:db8::1", "192.168.1.9/16"})
	if err != nil || len(p) != 4 || p[1].String() != "203.0.113.7/32" || p[2].String() != "2001:db8::1/128" || p[3].String() != "192.168.0.0/16" {
		t.Fatalf("parsed %v, %v", p, err)
	}
	if p, err := ParseAdminAllowedCIDRs([]string{"10.0.0.0/8 192.168.0.0/16", " fc00::/7 "}); err != nil || len(p) != 3 {
		t.Fatalf("space-separated: %v, %v", p, err)
	}
	for _, bad := range [][]string{{}, {""}, {"10.0.0.0/33"}, {"intranet"}} {
		if _, err := ParseAdminAllowedCIDRs(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	c := AdminPlaneConfig{AllowedCIDRs: DefaultAdminAllowedCIDRs}
	cfg := &Config{AdminPlane: c}
	if err := cfg.validateAdminPlane(); err != nil || cfg.AdminPlane.AllowsEveryNetwork() || len(cfg.AdminPlane.AllowedPrefixes()) != 6 {
		t.Fatalf("defaults: %v %v", err, cfg.AdminPlane.AllowedPrefixes())
	}
	cfg.AdminPlane.AllowedCIDRs = []string{"0.0.0.0/0", "::/0"}
	if err := cfg.validateAdminPlane(); err != nil || !cfg.AdminPlane.AllowsEveryNetwork() {
		t.Fatalf("open: %v", err)
	}
}

func TestAdminListenAddr(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:8081": true, "10.0.0.5:8081": true, "172.20.0.12:8081": true, "192.168.1.2:8081": true, "[fd00::1]:8081": true, "[::1]:8081": true,
		":8081": false, "0.0.0.0:8081": false, "[::]:8081": false, "203.0.113.5:8081": false, "169.254.1.1:8081": false, "api:8081": false, "8081": false,
	} {
		err := checkAdminListenAddr(addr, false)
		if (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", addr, err, ok)
		}
	}
	if err := checkAdminListenAddr(":8081", true); err != nil {
		t.Errorf("allow-all: %v", err)
	}
	if err := checkAdminListenAddr("8081", true); err == nil {
		t.Error("not host:port must fail even with allow-all")
	}
}

func TestAdminPlaneProductionNeedsSharedCSRFSecret(t *testing.T) {
	for _, tc := range []struct {
		name, env, secret string
		refuse            bool
	}{
		{"production, no secret", EnvProduction, "", true},
		{"production, secret", EnvProduction, "0123456789abcdef0123456789abcdef", false},
		{"development, no secret", "development", "", false},
	} {
		c := &Config{}
		c.App.Env = tc.env
		c.Auth.JWTSecret = tc.secret
		if got := c.validateAdminPlane() != nil; got != tc.refuse {
			t.Errorf("%s: refused=%v, want %v", tc.name, got, tc.refuse)
		}
	}
}

// OPENCTEM_PLANE: a tenant process holds no console credentials and opens no
// console listener; an admin process needs the console role and a private
// main listener (or the explicit all-interfaces opt-in).
func TestPlaneValidation(t *testing.T) {
	base := func(plane string) *Config {
		return &Config{
			Server:     ServerConfig{Host: "10.0.0.7", Port: 8080},
			Database:   DatabaseConfig{User: "app"},
			AdminPlane: AdminPlaneConfig{Plane: plane, AllowedCIDRs: DefaultAdminAllowedCIDRs},
		}
	}
	cases := []struct {
		name   string
		cfg    func() *Config
		wantOK bool
	}{
		{"default is all", func() *Config { return base("") }, true},
		{"all", func() *Config { return base(PlaneAll) }, true},
		{"unknown", func() *Config { return base("console") }, false},
		{"tenant", func() *Config { return base(PlaneTenant) }, true},
		{"tenant with a console listener", func() *Config {
			c := base(PlaneTenant)
			c.AdminPlane.ListenAddr = "10.0.0.7:8081"
			return c
		}, false},
		{"tenant with console credentials", func() *Config {
			c := base(PlaneTenant)
			c.Database.AdminUser, c.Database.AdminPassword = "console", "pw"
			return c
		}, false},
		{"admin without the console role", func() *Config { return base(PlaneAdmin) }, false},
		{"admin", func() *Config {
			c := base(PlaneAdmin)
			c.Database.AdminUser, c.Database.AdminPassword = "console", "pw"
			return c
		}, true},
		{"admin with a second console listener", func() *Config {
			c := base(PlaneAdmin)
			c.Database.AdminUser, c.Database.AdminPassword = "console", "pw"
			c.AdminPlane.ListenAddr = "10.0.0.7:8081"
			return c
		}, false},
		{"admin on every interface", func() *Config {
			c := base(PlaneAdmin)
			c.Database.AdminUser, c.Database.AdminPassword = "console", "pw"
			c.Server.Host = "0.0.0.0"
			return c
		}, false},
		{"admin on every interface, opted in", func() *Config {
			c := base(PlaneAdmin)
			c.Database.AdminUser, c.Database.AdminPassword = "console", "pw"
			c.Server.Host = "0.0.0.0"
			c.AdminPlane.ListenAllowAllInterfaces = true
			return c
		}, true},
	}
	for _, tc := range cases {
		c := tc.cfg()
		err := c.validateAdminPlane()
		if (err == nil) != tc.wantOK {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.wantOK)
		}
	}
	c := base("")
	if err := c.validateAdminPlane(); err != nil || c.AdminPlane.Plane != PlaneAll || !c.AdminPlane.ServesConsole() || !c.AdminPlane.ServesTenant() {
		t.Fatalf("default plane: %v %+v", err, c.AdminPlane)
	}
	if (AdminPlaneConfig{Plane: PlaneTenant}).ServesConsole() || (AdminPlaneConfig{Plane: PlaneAdmin}).ServesTenant() {
		t.Fatal("tenant must not serve the console, admin must not serve tenants")
	}
}

func TestParseAdminDenyPeerCIDRs(t *testing.T) {
	if p, err := ParseAdminDenyPeerCIDRs(nil); err != nil || len(p) != 0 {
		t.Fatalf("unset: %v, %v", p, err)
	}
	p, err := ParseAdminDenyPeerCIDRs([]string{"172.30.80.0/24", " 10.9.9.9 ", "fd00:30::/64,172.30.81.7/24"})
	if err != nil || len(p) != 4 || p[1].String() != "10.9.9.9/32" || p[3].String() != "172.30.81.0/24" {
		t.Fatalf("parsed %v, %v", p, err)
	}
	for _, bad := range [][]string{{"intranet"}, {"10.0.0.0/33"}, {"0.0.0.0/0"}, {"::/0"}} {
		if _, err := ParseAdminDenyPeerCIDRs(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	prev := interfaceNetworks
	t.Cleanup(func() { interfaceNetworks = prev })
	interfaceNetworks = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("172.30.80.0/24")}, nil
	}
	p, err = ParseAdminDenyPeerCIDRs([]string{"auto", "10.8.0.0/16"})
	if err != nil || len(p) != 2 || p[0].String() != "172.30.80.0/24" {
		t.Fatalf("auto: %v, %v", p, err)
	}
	cfg := &Config{AdminPlane: AdminPlaneConfig{DenyPeerCIDRs: []string{"auto"}}}
	if err := cfg.validateAdminPlane(); err != nil || len(cfg.AdminPlane.DeniedPeerPrefixes()) != 1 {
		t.Fatalf("validate auto: %v %v", err, cfg.AdminPlane.DeniedPeerPrefixes())
	}
	cfg.AdminPlane.DenyPeerCIDRs = []string{"nope"}
	if err := cfg.validateAdminPlane(); err == nil {
		t.Fatal("bad ADMIN_DENY_PEER_CIDRS accepted at startup")
	}
}

// The real interface listing never returns loopback and always masks.
func TestInterfaceNetworksReal(t *testing.T) {
	nets, err := interfaceNetworks()
	if err != nil {
		testneed.Skipf(t, "no interfaces: %v", err)
	}
	for _, n := range nets {
		if n.Addr().IsLoopback() || n != n.Masked() {
			t.Fatalf("unexpected network %v", n)
		}
	}
}

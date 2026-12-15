package server

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestHostsFileNames(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts")
	body := "127.0.0.1\tlocalhost\n# comment line\n172.30.90.7\ta1b2c3d4e5f6 api.svc.example.com # trailing\n\n::1 ip6-localhost ip6-loopback\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got := hostsFileNames(p)
	for _, want := range []string{"localhost", "a1b2c3d4e5f6", "api.svc.example.com", "ip6-loopback"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	if slices.Contains(got, "comment") || slices.Contains(got, "trailing") {
		t.Errorf("comment words read as names: %v", got)
	}
	if hostsFileNames(filepath.Join(t.TempDir(), "missing")) != nil {
		t.Error("a missing file must give no names")
	}
}

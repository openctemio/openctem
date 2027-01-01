package sensor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The gateway lists, next to the CA file, the fingerprint of its own root
// when it does not serve with it (TLS mode files, acme or http).
func TestPlatformCASource_ExclusionList(t *testing.T) {
	later := time.Now().Add(24 * time.Hour)
	builtin := issue(t, "built-in root", true, later, nil)
	own := issue(t, "own root", true, later, nil)
	other := issue(t, "another root", true, later, nil)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "openctem-root-ca.crt")
	list := filepath.Join(dir, "platform-ca-exclude.sha256")
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// named is the common names the source serves, pins and signs, together.
	named := func(s *PlatformCASource) string {
		t.Helper()
		ca, err := s.Get()
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if ca == nil {
			return ""
		}
		var out []string
		for _, c := range ca.Certs {
			out = append(out, c.CommonName)
		}
		n := len(out)
		if got := len(strings.Split(ca.Pins(time.Now()), ",")); got != n {
			t.Fatalf("pins: %d, certificates: %d", got, n)
		}
		if got := len(ca.TLSAnchors(time.Now())); got != n {
			t.Fatalf("anchors: %d, certificates: %d", got, n)
		}
		if got := strings.Count(ca.PEM, "BEGIN CERTIFICATE"); got != n {
			t.Fatalf("PEM certificates: %d, certificates: %d", got, n)
		}
		return strings.Join(out, ",")
	}
	expect := func(s *PlatformCASource, want, what string) {
		t.Helper()
		if got := named(s); got != want {
			t.Errorf("%s: named %q, want %q", what, got, want)
		}
	}

	write(caFile, string(builtin.pem))
	src := NewPlatformCASource(caFile)
	expect(src, "built-in root", "no list")

	// Appears while the API runs; nothing is left to name.
	write(list, sumHex(builtin)+"\n")
	if ca, err := src.Get(); ca != nil || err != nil {
		t.Errorf("the only certificate is listed: got %v, %v, want the feature off", ca, err)
	}
	// The customer's own root in the same file is still named.
	write(caFile, string(join(builtin.pem, own.pem)))
	expect(src, "own root", "listed root next to the operator's own")
	// And the operator's own root alone.
	write(caFile, string(own.pem))
	expect(src, "own root", "the operator's own root")

	// The list only removes: a fingerprint that is not in the file adds nothing.
	write(list, sumHex(other)+"\n")
	expect(src, "own root", "a listed certificate that is not in the file")

	write(caFile, string(builtin.pem))
	// A malformed list changes nothing.
	for name, content := range map[string]string{
		"empty":         "",
		"not hex":       strings.Repeat("z", 64) + "\n",
		"short":         sumHex(builtin)[:32] + "\n",
		"one bad line":  sumHex(builtin) + "\nnonsense\n",
		"oversized":     strings.Repeat(sumHex(builtin)+"\n", 200),
		"a certificate": string(builtin.pem),
	} {
		write(list, content)
		expect(src, "built-in root", "malformed list: "+name)
	}

	// An unreadable list (a directory stands for it) changes nothing.
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(list, 0o700); err != nil {
		t.Fatal(err)
	}
	expect(src, "built-in root", "unreadable list")
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}

	// Removed (the gateway is back in TLS mode internal): named again.
	write(list, sumHex(builtin)+"\n")
	if got := named(src); got != "" {
		t.Errorf("listed again: named %q", got)
	}
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	expect(src, "built-in root", "list removed")
}

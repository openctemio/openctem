package bootstrapadmin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub)
}

func validParams(t *testing.T) relayRunParams {
	t.Helper()
	return relayRunParams{
		APIURL: "https://ctem.example.com", Token: "octe_" + strings.Repeat("a1", 24) + "b",
		SigningKey: testKey(t), Image: "ghcr.io/openctemio/sensor:v0.42.1-relay@sha256:" + strings.Repeat("ab", 32),
		Name: "relay-1", ExpiresAt: time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC),
	}
}

// The printed block carries the platform URL, the token and the job
// signer's key given on the platform host, pins that key, writes the token
// under umask 077, runs the relay hardened, and is valid shell.
func TestRelayRunCommand(t *testing.T) {
	p := validParams(t)
	out, err := relayRunCommand(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"SENSOR_API_URL=https://ctem.example.com\n",
		"SENSOR_INSTANCE_ENROLLMENT_TOKEN=" + p.Token + "\n",
		"SENSOR_JOB_SIGNING_KEYS=" + p.SigningKey + "\n",
		"SENSOR_NAME=relay-1\n",
		"umask 077\n", "set -eu\n",
		"image: " + p.Image + "\n",
		"read_only: true", "cap_drop: [ALL]", "no-new-privileges:true", "seccomp=./seccomp.json", "memory: 256m",
		"SENSOR_SHARED_MODE: \"1\"", "SENSOR_FEED_RELAY: \"1\"", "SENSOR_SANDBOX: required",
		"docker run --rm --network none " + p.Image + " seccomp-profile > seccomp.json",
		"2026-12-01T10:30:00Z",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// Nothing but the single-use token is secret: no other credential, and
	// the signing key is never fetched from the platform.
	for _, bad := range []string{"APP_ENCRYPTION_KEY", "DB_PASSWORD", "PEPPER", "curl", "wget", "/api/v", "docker.sock"} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected %q in the block", bad)
		}
	}
	if strings.Contains(out, "SENSOR_CA_SHA256") {
		t.Error("CA pin without a CA file")
	}
	p.CASHA256 = strings.Repeat("0f", 32)
	if out, _ = relayRunCommand(p); !strings.Contains(out, "SENSOR_CA_SHA256="+p.CASHA256+"\n") {
		t.Error("CA pin missing")
	}
	if sh, err := exec.LookPath("bash"); err == nil {
		f := filepath.Join(t.TempDir(), "relay.sh")
		if err := os.WriteFile(f, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, err := exec.CommandContext(t.Context(), sh, "-n", f).CombinedOutput(); err != nil { // #nosec G204 -- test
			t.Fatalf("not valid shell: %v %s", err, b)
		}
	}
}

// The output is a shell script: a value that could break out of it is
// refused, never quoted around.
func TestRelayRunCommandRefusesUnsafeValues(t *testing.T) {
	for name, mut := range map[string]func(*relayRunParams){
		"http url":          func(p *relayRunParams) { p.APIURL = "http://ctem.example.com" },
		"url with path":     func(p *relayRunParams) { p.APIURL = "https://ctem.example.com/x" },
		"url with userinfo": func(p *relayRunParams) { p.APIURL = "https://u:p@ctem.example.com" },
		"url injection":     func(p *relayRunParams) { p.APIURL = "https://ctem.example.com$(id)" },
		"token injection":   func(p *relayRunParams) { p.Token = "octe_abc\nEOF\nrm -rf ~" },
		"token shape":       func(p *relayRunParams) { p.Token = "octs_" + strings.Repeat("a", 49) },
		"image injection":   func(p *relayRunParams) { p.Image = "ghcr.io/openctemio/sensor:v1-relay;id" },
		"image quote":       func(p *relayRunParams) { p.Image = "ghcr.io/openctemio/sensor:v1-relay'" },
		"not a relay image": func(p *relayRunParams) { p.Image = "ghcr.io/openctemio/sensor:v0.42.1" },
		"name injection":    func(p *relayRunParams) { p.Name = "relay`id`" },
		"name newline":      func(p *relayRunParams) { p.Name = "relay\nSENSOR_SHARED_MODE=0" },
		"short key":         func(p *relayRunParams) { p.SigningKey = base64.StdEncoding.EncodeToString(make([]byte, 31)) },
		"ca not sha256":     func(p *relayRunParams) { p.CASHA256 = "abc" },
	} {
		p := validParams(t)
		mut(&p)
		if out, err := relayRunCommand(p); err == nil {
			t.Errorf("%s: accepted\n%s", name, out)
		}
	}
}

// The key is read on the platform host: the value `openctem-signer pubkey`
// prints (with or without its label) or the signer's published file.
func TestReadSigningKey(t *testing.T) {
	k := testKey(t)
	for _, v := range []string{k, "public_key: " + k, "  " + k + "\n"} {
		if got, err := readSigningKey(v, ""); err != nil || got != k {
			t.Errorf("%q: %q %v", v, got, err)
		}
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "signer.pub")
	if err := os.WriteFile(f, []byte("keyid: SHA256:x\nalgorithm: ed25519\npublic_key: "+k+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readSigningKey("", f); err != nil || got != k {
		t.Errorf("file: %q %v", got, err)
	}
	for _, bad := range []string{"", "SHA256:abcd", "not base64"} {
		if _, err := readSigningKey(bad, ""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// -print-run-command needs -feed-relay, mints its own token, and is
// checked before anything is written.
func TestRelayRunInput(t *testing.T) {
	k := testKey(t)
	img := "ghcr.io/openctemio/sensor:v0.42.1-relay"
	if _, err := relayRunInput(false, "", "https://ctem.example.com", k, "", img, "", ""); err == nil {
		t.Error("accepted without -feed-relay")
	}
	if _, err := relayRunInput(true, "SENSOR_RELAY_ENROLLMENT_TOKEN", "https://ctem.example.com", k, "", img, "", ""); err == nil {
		t.Error("accepted -from-env")
	}
	if _, err := relayRunInput(true, "", "", k, "", img, "", ""); err == nil {
		t.Error("accepted without a platform URL")
	}
	if _, err := relayRunInput(true, "", "https://ctem.example.com", "", "", img, "", ""); err == nil {
		t.Error("accepted without the signer key")
	}
	p, err := relayRunInput(true, "", "https://ctem.example.com/", k, "", img, "", "relay-2")
	if err != nil || p.APIURL != "https://ctem.example.com" || p.Token != "" || p.Name != "relay-2" {
		t.Fatalf("%+v %v", p, err)
	}
}

// A printed token lives 30 minutes unless -ttl says otherwise.
func TestApplyRelayDefaults(t *testing.T) {
	for args, want := range map[string]time.Duration{"": 30 * time.Minute, "-ttl=10m": 10 * time.Minute} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		ttl := fs.Duration("ttl", time.Hour, "")
		reason := fs.String("reason", "x", "")
		var a []string
		if args != "" {
			a = []string{args}
		}
		if err := fs.Parse(a); err != nil {
			t.Fatal(err)
		}
		applyRelayDefaults(fs, ttl, reason)
		if *ttl != want || *reason == "x" {
			t.Errorf("%q: ttl %v reason %q", args, *ttl, *reason)
		}
	}
}

package recoverykit

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// asCommand makes this test binary behave as the recovery-kit command, so the
// backup script's tests run against the real encryption.
const asCommand = "OPENCTEM_TEST_AS_RECOVERY_KIT"

func TestMain(m *testing.M) {
	if os.Getenv(asCommand) != "" {
		scryptWorkFactor = 10
		os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func newBackupKey(t *testing.T, pass string) (keyFile, recipient string) {
	t.Helper()
	scryptWorkFactor = 10
	t.Cleanup(func() { scryptWorkFactor = 0 })
	var out, e bytes.Buffer
	if rc := run([]string{"backup-key"}, strings.NewReader(pass+"\n"), &out, &e); rc != 0 {
		t.Fatalf("backup-key rc %d: %s", rc, e.String())
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if r, ok := strings.CutPrefix(l, "# recipient: "); ok {
			recipient = r
		}
	}
	if !strings.HasPrefix(recipient, "age1") {
		t.Fatalf("no recipient in %q", out.String())
	}
	return out.String(), recipient
}

func seal(t *testing.T, recipient string, data []byte) []byte {
	t.Helper()
	var out, e bytes.Buffer
	if rc := run([]string{"seal", "-recipient", recipient}, bytes.NewReader(data), &out, &e); rc != 0 {
		t.Fatalf("seal rc %d: %s", rc, e.String())
	}
	return out.Bytes()
}

func unseal(pass, keyFile string, sealed []byte) (int, []byte, string) {
	var out, e bytes.Buffer
	in := append([]byte(pass+"\n"+keyFile), sealed...)
	rc := run([]string{"unseal"}, bytes.NewReader(in), &out, &e)
	return rc, out.Bytes(), e.String()
}

func TestBackupKey_SealAndUnseal(t *testing.T) {
	keyFile, recipient := newBackupKey(t, testPass)
	if strings.Contains(keyFile, "AGE-SECRET-KEY") || strings.Contains(keyFile, testPass) {
		t.Fatal("the key file holds a readable secret")
	}
	for _, size := range []int{0, 1, 64 << 10, 300<<10 + 7} {
		data := make([]byte, size)
		_, _ = rand.Read(data)
		sealed := seal(t, recipient, data)
		if size > 1 && bytes.Contains(sealed, data[:min(size, 64)]) {
			t.Fatalf("%d bytes: the output holds the input", size)
		}
		if rc, got, e := unseal(testPass, keyFile, sealed); rc != 0 || !bytes.Equal(got, data) {
			t.Fatalf("%d bytes: unseal rc %d, equal %v: %s", size, rc, bytes.Equal(got, data), e)
		}
	}
}

func TestUnseal_Refusals(t *testing.T) {
	keyFile, recipient := newBackupKey(t, testPass)
	otherKey, _ := newBackupKey(t, testPass)
	data := bytes.Repeat([]byte("row "), 50_000)
	sealed := seal(t, recipient, data)
	changed := bytes.Clone(sealed)
	changed[len(changed)/2] ^= 1
	for name, c := range map[string]struct {
		pass, key string
		sealed    []byte
		rc        int
	}{
		"wrong passphrase":  {"a wrong passphrase!", keyFile, sealed, 2},
		"no passphrase":     {"", keyFile, sealed, 2},
		"another key":       {testPass, otherKey, sealed, 2},
		"no key":            {testPass, "", sealed, 2},
		"key cut off":       {testPass, keyFile[:len(keyFile)/2], nil, 2},
		"shortened":         {testPass, keyFile, sealed[:len(sealed)-1], 1},
		"last chunk absent": {testPass, keyFile, sealed[:len(sealed)-(len(data)%(64<<10))-16], 1},
		"changed":           {testPass, keyFile, changed, 1},
		"longer":            {testPass, keyFile, append(bytes.Clone(sealed), 'x'), 1},
	} {
		rc, _, e := unseal(c.pass, c.key, c.sealed)
		if rc != c.rc {
			t.Errorf("%s: rc %d, want %d (%s)", name, rc, c.rc, e)
		}
		if strings.Contains(e, testPass) || strings.Contains(e, "AGE-SECRET-KEY") {
			t.Errorf("%s: printed a secret", name)
		}
	}
}

func TestSealAndBackupKey_RefuseBadInput(t *testing.T) {
	for name, c := range map[string]struct {
		args  []string
		stdin string
	}{
		"seal without a recipient": {[]string{"seal"}, "data"},
		"seal to a passphrase":     {[]string{"seal", "-recipient", "not a key"}, "data"},
		"a short passphrase":       {[]string{"backup-key"}, "short\n"},
		"no passphrase":            {[]string{"backup-key"}, ""},
	} {
		var out, e bytes.Buffer
		if rc := run(c.args, strings.NewReader(c.stdin), &out, &e); rc != 2 || out.Len() != 0 {
			t.Errorf("%s: rc %d, %d bytes written", name, rc, out.Len())
		}
	}
}

// The backup script's own tests, with this program as the image's command:
// real keys, real encryption, damaged files as they would be.
func TestBackupScript_WithTheRealCommand(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../../deploy/backup.test.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bash, script) //nolint:gosec // the repository's own test script
	cmd.Env = append(os.Environ(), asCommand+"=1", "RECOVERY_KIT_CMD="+self)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var failed []string
		for _, l := range strings.Split(string(out), "\n") {
			if !strings.HasPrefix(l, "ok:") {
				failed = append(failed, l)
			}
		}
		t.Fatalf("%v\n%s", err, strings.Join(failed, "\n"))
	}
}

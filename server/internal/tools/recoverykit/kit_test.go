package recoverykit

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// The fixtures are generated per test: random keys, never a real secret.

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func writeFile(t *testing.T, p string, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	root   string
	src    Sources
	encKey string
	fpKey  string
}

// newInstall lays out an installation like the recovery-kit service sees it.
func newInstall(t *testing.T) fixture {
	t.Helper()
	root := t.TempDir()
	f := fixture{root: root, encKey: randHex(t, 32), fpKey: randHex(t, 32)}
	writeFile(t, filepath.Join(root, "env/.env"), strings.Join([]string{
		"# generated",
		"OPENCTEM_HOSTNAME=ctem.example.com",
		"APP_ENCRYPTION_KEY=" + f.encKey,
		"FINGERPRINT_KEY=" + f.fpKey,
		"DB_PASSWORD=" + randHex(t, 24),
		"REDIS_PASSWORD=\"" + randHex(t, 24) + "\"",
		"",
	}, "\n"))
	writeFile(t, filepath.Join(root, "signer-keys/signer.pem"), "-----BEGIN PRIVATE KEY-----\n"+randHex(t, 32)+"\n-----END PRIVATE KEY-----\n")
	pki := filepath.Join(root, "gateway-data/caddy/pki/authorities/local")
	writeFile(t, filepath.Join(pki, "root.crt"), "cert "+randHex(t, 16))
	writeFile(t, filepath.Join(pki, "root.key"), "key "+randHex(t, 16))
	writeFile(t, filepath.Join(pki, "intermediate.crt"), "renewed weekly "+randHex(t, 8))
	writeFile(t, filepath.Join(root, "api-data/sensor-ca/sensor-ca.pem"), "ca "+randHex(t, 16))
	writeFile(t, filepath.Join(root, "api-data/attachments/big.bin"), "not part of the kit")
	writeFile(t, filepath.Join(root, "backup-secrets/cipher_pass"), randHex(t, 24))
	writeFile(t, filepath.Join(root, "backup-secrets/s3_secret_key"), "not part of the kit")
	f.src = Sources{
		EnvFile:          filepath.Join(root, "env/.env"),
		SignerKeysDir:    filepath.Join(root, "signer-keys"),
		GatewayPKIDir:    pki,
		SensorCADir:      filepath.Join(root, "api-data/sensor-ca"),
		BackupSecretsDir: filepath.Join(root, "backup-secrets"),
	}
	return f
}

const testPass = "correct horse battery staple"

func scrypt(t *testing.T, pass string) (*age.ScryptRecipient, *age.ScryptIdentity) {
	t.Helper()
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(10)
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		t.Fatal(err)
	}
	return r, id
}

func makeKit(t *testing.T, f fixture) ([]byte, Manifest) {
	t.Helper()
	m, files, err := Collect(f.src, "ctem.example.com", "v9.9.9", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r, _ := scrypt(t, testPass)
	var buf bytes.Buffer
	m, err = Write(&buf, m, files, r)
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), m
}

func statusOf(checks []Check, item string) Check {
	for _, c := range checks {
		if c.Item == item {
			return c
		}
	}
	return Check{}
}

func TestRoundTrip_CreateThenVerifyPasses(t *testing.T) {
	f := newInstall(t)
	kit, m := makeKit(t, f)
	if len(m.CheckCode) != 6 {
		t.Fatalf("check code %q", m.CheckCode)
	}
	// Never readable without the passphrase.
	for _, secret := range []string{f.encKey, f.fpKey, "BEGIN PRIVATE KEY", "OPENCTEM_HOSTNAME"} {
		if bytes.Contains(kit, []byte(secret)) {
			t.Fatalf("the kit file contains %q in clear", secret)
		}
	}
	_, id := scrypt(t, testPass)
	k, err := Open(bytes.NewReader(kit), id)
	if err != nil {
		t.Fatal(err)
	}
	if k.Manifest.CheckCode != m.CheckCode {
		t.Fatal("check code changed on open")
	}
	want := []string{"backup-secrets/cipher_pass", "env/.env", "gateway-ca/root.crt", "gateway-ca/root.key",
		"sensor-ca/sensor-ca.pem", "signer-keys/signer.pem"}
	if len(k.Files) != len(want) {
		t.Fatalf("files %v, want %v", keys(k.Files), want)
	}
	for _, p := range want {
		if _, ok := k.Files[p]; !ok {
			t.Fatalf("missing %s (have %v)", p, keys(k.Files))
		}
	}
	if strings.Contains(string(mustJSON(t, k.Manifest)), f.encKey) {
		t.Fatal("the manifest holds a key value")
	}
	running := map[string]string{"APP_ENCRYPTION_KEY": KeyCheck("APP_ENCRYPTION_KEY", f.encKey),
		"FINGERPRINT_KEY": KeyCheck("FINGERPRINT_KEY", f.fpKey)}
	checks := Verify(k, f.src, running)
	if !Passed(checks) {
		t.Fatalf("verify failed: %+v", checks)
	}
	for _, item := range []string{"APP_ENCRYPTION_KEY", "FINGERPRINT_KEY", "job signer key", "platform CA (gateway)", "sensor CA", "backup cipher_pass", "other .env secrets"} {
		if c := statusOf(checks, item); c.Status != Pass {
			t.Errorf("%s: %+v", item, c)
		}
	}
	if c := statusOf(checks, "APP_ENCRYPTION_KEY"); !strings.Contains(c.Detail, "running API") {
		t.Errorf("encryption key not compared with the running API: %+v", c)
	}
	// The gateway's intermediate is renewed by the gateway: a renewal never
	// makes the kit stale.
	writeFile(t, filepath.Join(f.src.GatewayPKIDir, "intermediate.crt"), "renewed again")
	if !Passed(Verify(k, f.src, running)) {
		t.Fatal("an intermediate renewal failed the drill")
	}
}

func TestOpen_WrongPassphraseFailsCleanly(t *testing.T) {
	f := newInstall(t)
	kit, _ := makeKit(t, f)
	_, id := scrypt(t, "not the passphrase at all")
	_, err := Open(bytes.NewReader(kit), id)
	if !errors.Is(err, ErrWrongKey) {
		t.Fatalf("got %v, want ErrWrongKey", err)
	}
}

func TestOpen_TamperedOrTruncatedKitFails(t *testing.T) {
	f := newInstall(t)
	kit, _ := makeKit(t, f)
	_, id := scrypt(t, testPass)
	for name, mutate := range map[string]func([]byte) []byte{
		"payload byte flipped": func(b []byte) []byte { b[len(b)-20] ^= 1; return b },
		"truncated":            func(b []byte) []byte { return b[:len(b)-40] },
		"header byte flipped":  func(b []byte) []byte { b[40] ^= 1; return b },
	} {
		t.Run(name, func(t *testing.T) {
			bad := mutate(append([]byte(nil), kit...))
			if _, err := Open(bytes.NewReader(bad), id); err == nil {
				t.Fatal("a changed kit opened")
			}
		})
	}
}

// A kit that decrypts but whose content does not match its manifest (made
// with the passphrase, by someone who changed a file) is refused.
func TestOpen_ManifestMismatchIsDamaged(t *testing.T) {
	f := newInstall(t)
	m, files, err := Collect(f.src, "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r, id := scrypt(t, testPass)
	m.CheckCode = ""
	code, err := checkCode(m)
	if err != nil {
		t.Fatal(err)
	}
	m.CheckCode = code
	// Swap one file's bytes after the manifest was made.
	for i := range files {
		if files[i].Path == "signer-keys/signer.pem" {
			files[i].data = []byte("another key")
		}
	}
	var buf bytes.Buffer
	if _, err := Write(&buf, m, files, r); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(bytes.NewReader(buf.Bytes()), id); !errors.Is(err, ErrDamaged) {
		t.Fatalf("got %v, want ErrDamaged", err)
	}
}

func TestVerify_KeyChangeSinceTheKitFails(t *testing.T) {
	f := newInstall(t)
	kit, _ := makeKit(t, f)
	_, id := scrypt(t, testPass)
	k, err := Open(bytes.NewReader(kit), id)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("running API uses another key", func(t *testing.T) {
		checks := Verify(k, f.src, map[string]string{"APP_ENCRYPTION_KEY": KeyCheck("APP_ENCRYPTION_KEY", randHex(t, 32))})
		if c := statusOf(checks, "APP_ENCRYPTION_KEY"); c.Status != Fail || !strings.Contains(c.Detail, "running API") {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("signer key replaced", func(t *testing.T) {
		writeFile(t, filepath.Join(f.src.SignerKeysDir, "signer.pem"), "new key "+randHex(t, 8))
		checks := Verify(k, f.src, nil)
		if c := statusOf(checks, "job signer key"); c.Status != Fail {
			t.Fatalf("%+v", c)
		}
		if Passed(checks) {
			t.Fatal("passed")
		}
	})
	t.Run(".env key changed", func(t *testing.T) {
		env, _ := os.ReadFile(f.src.EnvFile)
		newKey := randHex(t, 32)
		writeFile(t, f.src.EnvFile, strings.Replace(string(env), f.encKey, newKey, 1)+"SENSOR_KEY_PEPPER="+randHex(t, 16)+"\n")
		checks := Verify(k, f.src, nil)
		if c := statusOf(checks, "APP_ENCRYPTION_KEY"); c.Status != Fail {
			t.Fatalf("%+v", c)
		}
		c := statusOf(checks, "other .env secrets")
		if c.Status != Fail || !strings.Contains(c.Detail, "SENSOR_KEY_PEPPER") {
			t.Fatalf("%+v", c)
		}
		for _, line := range checks {
			if strings.Contains(line.Detail, newKey) || strings.Contains(line.Detail, f.encKey) {
				t.Fatal("a verify line shows a key")
			}
		}
	})
}

// A drill on a host with nothing installed (a restore rehearsal elsewhere):
// the kit opens and every piece is reported as present in the kit.
func TestVerify_EmptyHostIsInformational(t *testing.T) {
	f := newInstall(t)
	kit, _ := makeKit(t, f)
	_, id := scrypt(t, testPass)
	k, err := Open(bytes.NewReader(kit), id)
	if err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()
	checks := Verify(k, Sources{EnvFile: filepath.Join(empty, ".env"), SignerKeysDir: filepath.Join(empty, "x")}, nil)
	if !Passed(checks) {
		t.Fatalf("%+v", checks)
	}
}

// The Ansible kit keeps one file per secret instead of a .env: the kit takes
// the secret files (not the env files rendered from them) and checks the
// keys from them.
func TestSecretsDir_RoundTrip(t *testing.T) {
	f := newInstall(t)
	sec := filepath.Join(f.root, "secrets")
	enc := randHex(t, 32)
	writeFile(t, filepath.Join(sec, "app_encryption_key"), enc+"\n")
	fp := randHex(t, 32)
	writeFile(t, filepath.Join(sec, "fingerprint_key"), fp)
	writeFile(t, filepath.Join(sec, "db_app_password"), randHex(t, 24))
	writeFile(t, filepath.Join(sec, "api.env"), "APP_ENCRYPTION_KEY="+enc+"\nLOG_LEVEL=info\n")
	writeFile(t, filepath.Join(sec, "redis.conf"), "requirepass x")
	src := f.src
	src.EnvFile = filepath.Join(f.root, "no-such.env")
	src.SecretsDir = sec
	m, files, err := Collect(src, "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, fl := range files {
		if strings.HasSuffix(fl.Path, ".env") || strings.HasSuffix(fl.Path, ".conf") {
			t.Fatalf("rendered file %s taken", fl.Path)
		}
	}
	if m.KeyChecks["APP_ENCRYPTION_KEY"] != KeyCheck("APP_ENCRYPTION_KEY", enc) {
		t.Fatal("encryption key check not taken from the secret file")
	}
	r, id := scrypt(t, testPass)
	var buf bytes.Buffer
	if _, err := Write(&buf, m, files, r); err != nil {
		t.Fatal(err)
	}
	k, err := Open(bytes.NewReader(buf.Bytes()), id)
	if err != nil {
		t.Fatal(err)
	}
	// A rendered env file changing (a setting) does not make the kit stale.
	writeFile(t, filepath.Join(sec, "api.env"), "LOG_LEVEL=debug\n")
	checks := Verify(k, src, map[string]string{"APP_ENCRYPTION_KEY": KeyCheck("APP_ENCRYPTION_KEY", enc),
		"FINGERPRINT_KEY": KeyCheck("FINGERPRINT_KEY", fp)})
	if !Passed(checks) {
		t.Fatalf("%+v", checks)
	}
	if c := statusOf(checks, "APP_ENCRYPTION_KEY"); !strings.Contains(c.Detail, "secret files") {
		t.Fatalf("%+v", c)
	}
	writeFile(t, filepath.Join(sec, "db_app_password"), randHex(t, 24))
	if c := statusOf(Verify(k, src, nil), "secret files"); c.Status != Fail {
		t.Fatalf("a changed secret file passed: %+v", c)
	}
}

func TestCollect_RequiresTheEncryptionKey(t *testing.T) {
	f := newInstall(t)
	writeFile(t, f.src.EnvFile, "OPENCTEM_HOSTNAME=ctem.example.com\n")
	if _, _, err := Collect(f.src, "", "", time.Now()); err == nil {
		t.Fatal("a kit without APP_ENCRYPTION_KEY was made")
	}
}

func TestWrite_RefusesNoRecipient(t *testing.T) {
	f := newInstall(t)
	m, files, err := Collect(f.src, "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := Write(&buf, m, files); err == nil || buf.Len() != 0 {
		t.Fatal("wrote a kit without a recipient")
	}
}

func TestNormalizeCode(t *testing.T) {
	for in, want := range map[string]string{"k7q-2xm": "K7Q2XM", " o1 l2 i3 ": "011213"} {
		if got := NormalizeCode(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// The command: passphrase on stdin, kit on stdout, nothing secret printed.
func TestCommand_CreateVerifyExtract(t *testing.T) {
	scryptWorkFactor = 10
	t.Cleanup(func() { scryptWorkFactor = 0 })
	f := newInstall(t)
	args := []string{"-root", f.root}

	var kit, errOut bytes.Buffer
	if rc := run(append([]string{"create", "-host", "ctem.example.com"}, args...), strings.NewReader(testPass+"\n"), &kit, &errOut); rc != 0 {
		t.Fatalf("create rc %d: %s", rc, errOut.String())
	}
	code := ""
	sc := bufio.NewScanner(strings.NewReader(errOut.String()))
	for sc.Scan() {
		if c, ok := strings.CutPrefix(sc.Text(), "check_code: "); ok {
			code = c
		}
	}
	if len(code) != 6 {
		t.Fatalf("no check code in %q", errOut.String())
	}
	if strings.Contains(errOut.String(), testPass) || strings.Contains(errOut.String(), f.encKey) {
		t.Fatal("create printed a secret")
	}

	in := func(pass string) *strings.Reader { return strings.NewReader(pass + "\n" + kit.String()) }
	var out, e bytes.Buffer
	if rc := run(append([]string{"verify"}, args...), in(testPass), &out, &e); rc != 0 {
		t.Fatalf("verify rc %d: %s %s", rc, out.String(), e.String())
	}
	if !strings.Contains(out.String(), "result: PASS") || !strings.Contains(out.String(), "check code: "+code) {
		t.Fatalf("verify output: %s", out.String())
	}
	if strings.Contains(out.String(), f.encKey) || strings.Contains(out.String(), f.fpKey) {
		t.Fatal("verify printed a key")
	}

	out.Reset()
	e.Reset()
	if rc := run(append([]string{"verify"}, args...), in("a wrong passphrase!"), &out, &e); rc != 2 || !strings.Contains(e.String(), "does not open") {
		t.Fatalf("wrong passphrase: rc %d %s", rc, e.String())
	}

	out.Reset()
	if rc := run([]string{"extract"}, in(testPass), &out, &e); rc != 0 || !bytes.Contains(out.Bytes(), []byte(f.encKey)) {
		t.Fatalf("extract rc %d", rc)
	}

	out.Reset()
	e.Reset()
	if rc := run(append([]string{"create"}, args...), strings.NewReader("short\n"), &out, &e); rc == 0 || out.Len() != 0 {
		t.Fatal("a short passphrase was accepted")
	}
	if rc := run(append([]string{"create"}, args...), strings.NewReader(""), &out, &e); rc == 0 || out.Len() != 0 {
		t.Fatal("an empty stdin was accepted")
	}
}

func TestCommand_KeyCheckPrintsNoKey(t *testing.T) {
	key := randHex(t, 32)
	t.Setenv("APP_ENCRYPTION_KEY", key)
	t.Setenv("FINGERPRINT_KEY", "")
	var out, e bytes.Buffer
	if rc := run([]string{"key-check"}, strings.NewReader(""), &out, &e); rc != 0 {
		t.Fatal(rc)
	}
	if strings.Contains(out.String(), key) || strings.TrimSpace(out.String()) != "APP_ENCRYPTION_KEY="+KeyCheck("APP_ENCRYPTION_KEY", key) {
		t.Fatalf("key-check output %q", out.String())
	}
}

func keys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func mustJSON(t *testing.T, m Manifest) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

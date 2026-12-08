// Package recoverykit writes and checks the installation's recovery kit: one
// file, encrypted with age to a recovery passphrase (scrypt) or to an age
// public key, holding what a restore needs that a database dump does not
// (design: server/docs/deployment/recovery-kit.md):
//
//   - the deployment's .env (APP_ENCRYPTION_KEY, FINGERPRINT_KEY and every
//     other generated secret the stack reads);
//   - the job signer's key volume (its online key, and a root when one is
//     kept there);
//   - the gateway's private CA (the platform CA sensors pin);
//   - the sensor mTLS CA the API created;
//   - the off-host backup's cipher_pass, when present.
//
// The kit is a tar archive inside the age file. Its MANIFEST.json lists every
// file with its SHA-256, the names (never the values) of the .env settings,
// a keyed check value per encryption and fingerprint key, and a 6-character
// check code derived from the manifest. The plaintext never touches the disk:
// the archive is built in memory and streamed through age.
package recoverykit

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
)

// Format names this kit layout; a reader refuses any other.
const Format = "openctem-recovery-kit/v1"

// MinPassphraseLen is the shortest recovery passphrase accepted. The kit is
// as strong as its passphrase; scrypt slows guessing, it does not replace
// length.
const MinPassphraseLen = 12

// Limits on what a kit reads: the pieces are small key files, so anything
// larger is a wrong path, not a key.
const (
	maxFileSize  = 1 << 20
	maxTotalSize = 16 << 20
	maxFiles     = 256
)

// Kit parts. Each is a directory inside the archive.
const (
	PartEnv           = "env"
	PartSignerKeys    = "signer-keys"
	PartGatewayCA     = "gateway-ca"
	PartSensorCA      = "sensor-ca"
	PartBackupSecrets = "backup-secrets"
	PartSecrets       = "secrets"
)

// The .env settings whose keyed check value goes into the manifest: the two
// keys stored data depends on (and the previous encryption key during a
// rotation). Other secrets are carried in the .env and listed by name only.
var checkedKeys = []string{keyEncryption, keyEncryptionPrevious, keyFingerprint}

const (
	keyEncryption         = "APP_ENCRYPTION_KEY"
	keyEncryptionPrevious = "APP_ENCRYPTION_KEY_PREVIOUS"
	keyFingerprint        = "FINGERPRINT_KEY"
)

// Sources are the paths a kit is made from. Empty paths are skipped.
type Sources struct {
	EnvFile          string // the deployment's .env
	SecretsDir       string // a directory of one file per secret (the Ansible kit)
	SignerKeysDir    string // the signer-keys volume
	GatewayPKIDir    string // the gateway's local CA (caddy/pki/authorities/local)
	SensorCADir      string // the API's sensor mTLS CA directory
	BackupSecretsDir string // backup-secrets/ (only cipher_pass is taken)
}

// File is one file of the kit.
type File struct {
	Path   string      `json:"path"`
	Mode   fs.FileMode `json:"mode"`
	Size   int64       `json:"size"`
	SHA256 string      `json:"sha256"`
	data   []byte
}

// Manifest describes a kit. It is the first entry of the archive.
type Manifest struct {
	Format    string            `json:"format"`
	CreatedAt time.Time         `json:"created_at"`
	Host      string            `json:"host,omitempty"`
	Version   string            `json:"version,omitempty"`
	Parts     map[string]bool   `json:"parts"`
	EnvNames  []string          `json:"env_names"`
	KeyChecks map[string]string `json:"key_checks"`
	Files     []File            `json:"files"`
	CheckCode string            `json:"check_code"`
}

// Kit is an opened kit: its manifest and its files by path.
type Kit struct {
	Manifest Manifest
	Files    map[string][]byte
}

// KeyCheck is the keyed check value of a secret setting: a SHA-256 over a
// fixed label, the setting's name and its value, first 16 bytes in hex. It
// tells whether two installations hold the same key without showing the key;
// the key is 256 random bits, so the value reveals nothing usable about it.
func KeyCheck(name, value string) string {
	h := sha256.New()
	h.Write([]byte(Format + "/key-check\x00" + name + "\x00"))
	h.Write([]byte(value))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// crockford is the base32 alphabet without I, L, O and U: easy to read
// aloud and to type back.
var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// checkCode is 6 characters derived from the manifest's content (its check
// code field empty): the same kit always shows the same code.
func checkCode(m Manifest) (string, error) {
	m.CheckCode = ""
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return crockford.EncodeToString(sum[:])[:6], nil
}

// NormalizeCode reads a typed check code the forgiving way: case, spaces and
// dashes ignored, O read as 0 and I or L as 1.
func NormalizeCode(s string) string {
	s = strings.ToUpper(s)
	s = strings.NewReplacer(" ", "", "-", "", "\t", "", "O", "0", "I", "1", "L", "1").Replace(s)
	return s
}

// Collect reads the sources into a manifest (without its check code) and
// files. APP_ENCRYPTION_KEY is required, from the .env or the secrets
// directory; a missing optional part is recorded as absent.
func Collect(src Sources, host, version string, now time.Time) (Manifest, []File, error) {
	m := Manifest{Format: Format, CreatedAt: now.UTC().Truncate(time.Second), Host: host, Version: version,
		Parts: map[string]bool{}, KeyChecks: map[string]string{}}
	var files []File
	total := int64(0)
	add := func(part, name string, mode fs.FileMode, data []byte) error {
		if len(files) >= maxFiles {
			return fmt.Errorf("more than %d files: check the source paths", maxFiles)
		}
		total += int64(len(data))
		if total > maxTotalSize {
			return fmt.Errorf("the kit would exceed %d MiB: check the source paths", maxTotalSize>>20)
		}
		sum := sha256.Sum256(data)
		files = append(files, File{Path: path.Join(part, name), Mode: mode.Perm(), Size: int64(len(data)),
			SHA256: hex.EncodeToString(sum[:]), data: data})
		m.Parts[part] = true
		return nil
	}

	m.Parts[PartEnv] = false
	vals := map[string]string{}
	if src.EnvFile != "" {
		env, err := readSmall(src.EnvFile)
		switch {
		case err == nil:
			vals = ParseEnv(env)
			for name := range vals {
				m.EnvNames = append(m.EnvNames, name)
			}
			sort.Strings(m.EnvNames)
			if err := add(PartEnv, ".env", 0o600, env); err != nil {
				return m, nil, err
			}
		case src.SecretsDir == "" || !errors.Is(err, fs.ErrNotExist):
			return m, nil, fmt.Errorf(".env: %w", err)
		}
	}
	secretVals, err := secretFileValues(src.SecretsDir)
	if err != nil {
		return m, nil, fmt.Errorf("secrets: %w", err)
	}
	for _, name := range checkedKeys {
		v := vals[name]
		if v == "" {
			v = secretVals[name]
		}
		if v != "" {
			m.KeyChecks[name] = KeyCheck(name, v)
		}
	}
	if m.KeyChecks[keyEncryption] == "" {
		return m, nil, errors.New("no APP_ENCRYPTION_KEY (in .env or the secrets directory): there is nothing to recover the stored credentials with")
	}

	dirs := []struct{ part, dir string }{
		{PartSecrets, src.SecretsDir},
		{PartSignerKeys, src.SignerKeysDir},
		{PartGatewayCA, src.GatewayPKIDir},
		{PartSensorCA, src.SensorCADir},
		{PartBackupSecrets, src.BackupSecretsDir},
	}
	for _, d := range dirs {
		m.Parts[d.part] = false
		if d.dir == "" {
			continue
		}
		got, err := readDir(d.dir, d.part)
		if err != nil {
			return m, nil, fmt.Errorf("%s: %w", d.part, err)
		}
		for _, f := range got {
			if err := add(d.part, f.Path, f.Mode, f.data); err != nil {
				return m, nil, err
			}
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	m.Files = files
	return m, files, nil
}

// keepFile reports whether a file of a part belongs in the kit: the
// gateway's root (its intermediate is renewed by the gateway on its own every
// few days), the sensor CA file, the backup cipher_pass, and the secret files
// of a secrets directory (not the env files and configs rendered from them).
func keepFile(part, rel string) bool {
	switch part {
	case PartGatewayCA:
		return rel == "root.crt" || rel == "root.key"
	case PartSensorCA:
		return rel == "sensor-ca.pem"
	case PartBackupSecrets:
		return rel == "cipher_pass"
	case PartSecrets:
		return !strings.Contains(rel, "/") && !strings.HasPrefix(rel, ".") &&
			!strings.HasSuffix(rel, ".env") && !strings.HasSuffix(rel, ".conf") && !strings.HasSuffix(rel, ".tmp")
	}
	return true
}

// secretFileValues reads the checked keys from a secrets directory: the file
// named after the setting in lower case (app_encryption_key).
func secretFileValues(dir string) (map[string]string, error) {
	out := map[string]string{}
	if dir == "" {
		return out, nil
	}
	for _, name := range checkedKeys {
		b, err := readSmall(filepath.Join(dir, strings.ToLower(name)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[name] = strings.TrimSpace(string(b))
	}
	return out, nil
}

// readDir reads the regular files of a part under dir (recursively, symbolic
// links skipped); a directory that does not exist yields nothing.
func readDir(dir, part string) ([]File, error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []File
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !keepFile(part, rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := readSmall(p)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		out = append(out, File{Path: rel, Mode: info.Mode().Perm(), data: data})
		return nil
	})
	return out, err
}

func readSmall(p string) ([]byte, error) {
	f, err := os.Open(p) //nolint:gosec // operator-chosen path inside the tool's own container
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileSize {
		return nil, fmt.Errorf("larger than %d KiB: not a key file", maxFileSize>>10)
	}
	return b, nil
}

// ParseEnv reads KEY=VALUE lines the way the deployment scripts do: no
// expansion, comments and blank lines skipped, one pair of quotes removed.
func ParseEnv(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		} else if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// Write encrypts the kit to the recipients and writes it to w. It returns
// the manifest with its check code.
func Write(w io.Writer, m Manifest, files []File, recipients ...age.Recipient) (Manifest, error) {
	if len(recipients) == 0 {
		return m, errors.New("no recipient: a kit is never written unencrypted")
	}
	code, err := checkCode(m)
	if err != nil {
		return m, err
	}
	m.CheckCode = code
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	enc, err := age.Encrypt(w, recipients...)
	if err != nil {
		return m, err
	}
	tw := tar.NewWriter(enc)
	put := func(name string, mode int64, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)),
			ModTime: m.CreatedAt, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := put("MANIFEST.json", 0o600, append(mb, '\n')); err != nil {
		return m, err
	}
	if err := put("README.txt", 0o600, []byte(readme(m))); err != nil {
		return m, err
	}
	for _, f := range files {
		if err := put(f.Path, int64(f.Mode), f.data); err != nil {
			return m, err
		}
	}
	if err := tw.Close(); err != nil {
		return m, err
	}
	return m, enc.Close()
}

func readme(m Manifest) string {
	return fmt.Sprintf(`OpenCTEM recovery kit (%s)
Made %s for %s, release %s. Check code: %s

What it holds: the deployment's .env (env/.env: APP_ENCRYPTION_KEY,
FINGERPRINT_KEY and the other secrets), the job signer's keys (signer-keys/),
the gateway's private CA (gateway-ca/), the sensor CA (sensor-ca/) and the
off-host backup's cipher_pass (backup-secrets/), when the installation has them.

A database backup cannot be read without this kit. Keep it off the server,
with the passphrase stored apart from it.

Restore: docs.openctem.io/operations/backup-restore/ (Recovery kit).
`, m.Format, m.CreatedAt.Format(time.RFC3339), orNone(m.Host), orNone(m.Version), m.CheckCode)
}

func orNone(s string) string {
	if s == "" {
		return "(not recorded)"
	}
	return s
}

// ErrWrongKey means the passphrase or identity does not open the kit.
var ErrWrongKey = errors.New("the passphrase (or identity) does not open this kit")

// ErrDamaged means the kit decrypted but its content does not match its
// manifest, or the file was changed or cut short.
var ErrDamaged = errors.New("the kit is damaged or was changed")

// Open decrypts and checks a kit: every file listed with the right
// checksum, nothing extra, the check code consistent.
func Open(r io.Reader, identities ...age.Identity) (*Kit, error) {
	dec, err := age.Decrypt(r, identities...)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, ErrWrongKey
		}
		return nil, fmt.Errorf("%w: not a readable age file", ErrDamaged)
	}
	k := &Kit{Files: map[string][]byte{}}
	tr := tar.NewReader(dec)
	var manifest []byte
	total := int64(0)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: the archive inside is cut short or changed", ErrDamaged)
		}
		if h.Typeflag != tar.TypeReg || h.Size > maxFileSize || !validName(h.Name) {
			return nil, fmt.Errorf("%w: unexpected entry %q", ErrDamaged, h.Name)
		}
		total += h.Size
		if total > maxTotalSize+maxFileSize {
			return nil, fmt.Errorf("%w: too large", ErrDamaged)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxFileSize+1))
		if err != nil {
			return nil, fmt.Errorf("%w: %s is cut short or changed", ErrDamaged, h.Name)
		}
		switch h.Name {
		case "MANIFEST.json":
			manifest = b
		case "README.txt":
		default:
			if _, dup := k.Files[h.Name]; dup {
				return nil, fmt.Errorf("%w: %s twice", ErrDamaged, h.Name)
			}
			k.Files[h.Name] = b
		}
	}
	if manifest == nil {
		return nil, fmt.Errorf("%w: no manifest", ErrDamaged)
	}
	if err := json.Unmarshal(manifest, &k.Manifest); err != nil {
		return nil, fmt.Errorf("%w: the manifest is not valid", ErrDamaged)
	}
	if k.Manifest.Format != Format {
		return nil, fmt.Errorf("%w: format %q is not %s", ErrDamaged, k.Manifest.Format, Format)
	}
	if code, err := checkCode(k.Manifest); err != nil || code != k.Manifest.CheckCode {
		return nil, fmt.Errorf("%w: the check code does not match the manifest", ErrDamaged)
	}
	if len(k.Manifest.Files) != len(k.Files) {
		return nil, fmt.Errorf("%w: %d files listed, %d present", ErrDamaged, len(k.Manifest.Files), len(k.Files))
	}
	for _, f := range k.Manifest.Files {
		b, ok := k.Files[f.Path]
		if !ok {
			return nil, fmt.Errorf("%w: %s is listed but missing", ErrDamaged, f.Path)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != f.SHA256 || int64(len(b)) != f.Size {
			return nil, fmt.Errorf("%w: %s does not match its checksum", ErrDamaged, f.Path)
		}
	}
	return k, nil
}

func validName(n string) bool {
	return n != "" && !strings.HasPrefix(n, "/") && path.Clean(n) == n && !strings.HasPrefix(n, "..")
}

// PartFiles returns the kit's files of one part, by path inside the part.
func (k *Kit) PartFiles(part string) map[string][]byte {
	out := map[string][]byte{}
	for p, b := range k.Files {
		if rest, ok := strings.CutPrefix(p, part+"/"); ok {
			out[rest] = b
		}
	}
	return out
}

// Tar writes the kit's files as a plain tar archive (for extraction on
// restore), the manifest and README included.
func (k *Kit) Tar(w io.Writer) error {
	tw := tar.NewWriter(w)
	mb, err := json.MarshalIndent(k.Manifest, "", "  ")
	if err != nil {
		return err
	}
	entries := map[string][]byte{"MANIFEST.json": append(mb, '\n'), "README.txt": []byte(readme(k.Manifest))}
	modes := map[string]int64{}
	for _, f := range k.Manifest.Files {
		entries[f.Path] = k.Files[f.Path]
		modes[f.Path] = int64(f.Mode)
	}
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		mode := modes[n]
		if mode == 0 {
			mode = 0o600
		}
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: mode, Size: int64(len(entries[n])),
			ModTime: k.Manifest.CreatedAt, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := tw.Write(entries[n]); err != nil {
			return err
		}
	}
	return tw.Close()
}

// equalFiles reports whether two sets of files are byte for byte the same.
func equalFiles(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for p, x := range a {
		y, ok := b[p]
		if !ok || !bytes.Equal(x, y) {
			return false
		}
	}
	return true
}

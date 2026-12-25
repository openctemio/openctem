package recoverykit

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/term"
)

const usage = `recovery-kit: the installation's recovery kit (encrypted with age)

  recovery-kit create  [-host NAME] [-version vX.Y.Z] [-recipient age1...] [paths]
      stdin: the recovery passphrase (one line), unless -recipient is given.
      stdout: the encrypted kit. stderr: what it holds and its check code.
  recovery-kit verify  [-running NAME=CHECK,...] [-identity FILE] [paths]
      stdin: the passphrase line, then the kit (with -identity: the kit only).
      Opens the kit, checks every checksum and compares each piece with this
      installation. Exit 0 pass, 1 a piece is missing or differs, 2 the kit
      does not open or is damaged.
  recovery-kit extract [-identity FILE]
      stdin as for verify; stdout: the kit's files as a tar archive (restore).
  recovery-kit key-check
      the check values of this process's APP_ENCRYPTION_KEY(_PREVIOUS) and
      FINGERPRINT_KEY, for verify -running (never the keys themselves).

  Encrypted backups (backup.sh; ./openctem backup-encryption):
  recovery-kit backup-key
      stdin: the recovery passphrase. stdout: a new key file (a public key,
      and its secret key sealed to the passphrase).
  recovery-kit seal    -recipient age1...
      stdin: a file; stdout: the file encrypted to the public key.
  recovery-kit unseal
      stdin: the passphrase line, the key file, then an encrypted file;
      stdout: the file. Exit 1 damaged, 2 the passphrase does not open it.

Paths (defaults: the recovery-kit service of the Compose deployment):
  -root DIR (/kit): -env DIR/env/.env, -secrets-dir DIR/secrets (when it
  exists; the secret files of the Ansible kit), -signer-keys DIR/signer-keys,
  -gateway-pki DIR/gateway-data/caddy/pki/authorities/local,
  -sensor-ca DIR/api-data/sensor-ca, -backup-secrets DIR/backup-secrets

The passphrase is never read from the command line or the environment, the
kit is never written unencrypted and never to a terminal.
`

// scryptWorkFactor overrides age's default scrypt cost (tests only; 0 keeps
// the default).
var scryptWorkFactor int

// Main is the recovery-kit command (a link to the server binary).
func Main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type sourceFlags struct {
	root, env, secrets, signer, gateway, sensorCA, backup *string
}

func addSourceFlags(fs *flag.FlagSet) sourceFlags {
	return sourceFlags{
		root:     fs.String("root", "/kit", "base directory of the default paths"),
		env:      fs.String("env", "", "the deployment's .env"),
		secrets:  fs.String("secrets-dir", "", "a directory of one file per secret (instead of or besides .env)"),
		signer:   fs.String("signer-keys", "", "the job signer's key directory"),
		gateway:  fs.String("gateway-pki", "", "the gateway's local CA directory"),
		sensorCA: fs.String("sensor-ca", "", "the sensor CA directory"),
		backup:   fs.String("backup-secrets", "", "the backup secrets directory"),
	}
}

func (s sourceFlags) sources() Sources {
	or := func(v, def string) string {
		if v != "" {
			return v
		}
		return filepath.Join(*s.root, def)
	}
	secrets := *s.secrets
	if secrets == "" {
		if _, err := os.Stat(filepath.Join(*s.root, "secrets")); err == nil {
			secrets = filepath.Join(*s.root, "secrets")
		}
	}
	return Sources{
		EnvFile:          or(*s.env, "env/.env"),
		SecretsDir:       secrets,
		SignerKeysDir:    or(*s.signer, "signer-keys"),
		GatewayPKIDir:    or(*s.gateway, "gateway-data/caddy/pki/authorities/local"),
		SensorCADir:      or(*s.sensorCA, "api-data/sensor-ca"),
		BackupSecretsDir: or(*s.backup, "backup-secrets"),
	}
}

// Subcommands.
const (
	cmdCreate   = "create"
	cmdVerify   = "verify"
	cmdExtract  = "extract"
	cmdKeyCheck = "key-check"

	cmdBackupKey = "backup-key"
	cmdSeal      = "seal"
	cmdUnseal    = "unseal"
)

// cli is one invocation: its streams and the error printer.
type cli struct {
	in     *bufio.Reader
	stdout io.Writer
	stderr io.Writer
}

func (c cli) fail(code int, format string, a ...any) int {
	_, _ = fmt.Fprintf(c.stderr, "recovery-kit: "+format+"\n", a...)
	return code
}

func run(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = io.WriteString(stderr, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	c := cli{in: bufio.NewReaderSize(stdin, 64<<10), stdout: stdout, stderr: stderr}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet("recovery-kit "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch cmd {
	case cmdCreate:
		return c.create(fs, rest)
	case cmdVerify, cmdExtract:
		return c.open(fs, cmd, rest)
	case cmdBackupKey:
		return c.backupKey(fs, rest)
	case cmdSeal:
		return c.seal(fs, rest)
	case cmdUnseal:
		return c.unseal(fs, rest)
	case cmdKeyCheck:
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		var parts []string
		for _, n := range checkedKeys {
			if v := os.Getenv(n); v != "" {
				parts = append(parts, n+"="+KeyCheck(n, v))
			}
		}
		_, _ = fmt.Fprintln(stdout, strings.Join(parts, ","))
		return 0
	}
	return c.fail(2, "unknown command %q (create, verify, extract, key-check, backup-key, seal, unseal)", cmd)
}

func (c cli) create(fs *flag.FlagSet, args []string) int {
	src := addSourceFlags(fs)
	host := fs.String("host", "", "the installation's host name (recorded in the kit)")
	version := fs.String("version", "", "the installation's release (recorded in the kit)")
	recipient := fs.String("recipient", "", "an age public key (age1...) instead of a passphrase")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if isTerminal(c.stdout) {
		return c.fail(2, "the kit is binary: redirect stdout to a file")
	}
	r, err := c.recipient(*recipient)
	if err != nil {
		return c.fail(2, "%v", err)
	}
	m, files, err := Collect(src.sources(), *host, *version, time.Now())
	if err != nil {
		return c.fail(1, "%v", err)
	}
	m, err = Write(c.stdout, m, files, r)
	if err != nil {
		return c.fail(1, "writing the kit: %v", err)
	}
	_, _ = fmt.Fprintf(c.stderr, "recovery kit: %d files (%s)\n", len(m.Files), describeParts(m))
	_, _ = fmt.Fprintf(c.stderr, "check_code: %s\n", m.CheckCode)
	return 0
}

// recipient is the age public key given, else the passphrase on stdin.
func (c cli) recipient(public string) (age.Recipient, error) {
	if public = strings.TrimSpace(public); public != "" {
		if r, err := age.ParseHybridRecipient(public); err == nil {
			return r, nil
		}
		// The backup recipients of existing installations are X25519 keys.
		//lint:ignore SA1019 X25519 keys are accepted alongside hybrid keys on purpose
		r, err := age.ParseX25519Recipient(public) //nolint:staticcheck // as above
		if err != nil {
			return nil, errors.New("-recipient is not an age public key (age1...)")
		}
		return r, nil
	}
	pass, err := readPassphrase(c.in)
	if err != nil {
		return nil, err
	}
	if len([]rune(pass)) < MinPassphraseLen {
		return nil, fmt.Errorf("the passphrase must be at least %d characters", MinPassphraseLen)
	}
	s, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, fmt.Errorf("passphrase: %w", err)
	}
	if scryptWorkFactor > 0 {
		s.SetWorkFactor(scryptWorkFactor)
	}
	return s, nil
}

func (c cli) open(fs *flag.FlagSet, cmd string, args []string) int {
	var src sourceFlags
	if cmd == cmdVerify {
		src = addSourceFlags(fs)
	}
	identity := fs.String("identity", "", "an age identity file instead of a passphrase")
	runningFlag := fs.String("running", "", "NAME=CHECK,... from key-check in the running API")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if cmd == cmdExtract && isTerminal(c.stdout) {
		return c.fail(2, "extract writes a tar archive: redirect stdout to a file or pipe it to tar")
	}
	ids, err := identities(c.in, *identity)
	if err != nil {
		return c.fail(2, "%v", err)
	}
	k, err := Open(c.in, ids...)
	if err != nil {
		return c.fail(2, "%v", err)
	}
	if cmd == cmdExtract {
		if err := k.Tar(c.stdout); err != nil {
			return c.fail(1, "%v", err)
		}
		_, _ = fmt.Fprintf(c.stderr, "check_code: %s\n", k.Manifest.CheckCode)
		return 0
	}
	m := k.Manifest
	_, _ = fmt.Fprintf(c.stdout, "recovery kit made %s for %s, release %s\ncheck code: %s\n",
		m.CreatedAt.Format(time.RFC3339), orNone(m.Host), orNone(m.Version), m.CheckCode)
	checks := Verify(k, src.sources(), parseRunning(*runningFlag))
	for _, ck := range checks {
		_, _ = fmt.Fprintf(c.stdout, "  %-4s  %-24s %s\n", ck.Status, ck.Item, ck.Detail)
	}
	if Passed(checks) {
		_, _ = fmt.Fprintln(c.stdout, "result: PASS")
		return 0
	}
	_, _ = fmt.Fprintln(c.stdout, "result: FAIL (see the FAIL lines)")
	return 1
}

// parseRunning reads NAME=CHECK,...; empty means the API was not asked.
func parseRunning(s string) map[string]string {
	if s == "" {
		return nil
	}
	out := map[string]string{}
	for _, kv := range strings.Split(s, ",") {
		if n, v, ok := strings.Cut(kv, "="); ok && n != "" {
			out[n] = v
		}
	}
	return out
}

// readPassphrase reads the first line of stdin: the passphrase, without its
// line ending.
func readPassphrase(in *bufio.Reader) (string, error) {
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading the passphrase: %w", err)
	}
	if len(line) > 1024 {
		return "", errors.New("the passphrase line is longer than 1024 characters")
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return "", errors.New("no passphrase on stdin (one line, then the kit)")
	}
	return line, nil
}

func identities(in *bufio.Reader, file string) ([]age.Identity, error) {
	if file != "" {
		b, err := os.ReadFile(file) //nolint:gosec // operator-chosen identity file
		if err != nil {
			return nil, fmt.Errorf("identity: %w", err)
		}
		ids, err := age.ParseIdentities(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("identity: %w", err)
		}
		return ids, nil
	}
	pass, err := readPassphrase(in)
	if err != nil {
		return nil, err
	}
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	return []age.Identity{id}, nil
}

func describeParts(m Manifest) string {
	var have, absent []string
	for _, p := range []string{PartEnv, PartSecrets, PartSignerKeys, PartGatewayCA, PartSensorCA, PartBackupSecrets} {
		label := partLabel[p]
		if p == PartEnv {
			label = ".env"
		}
		if (p == PartEnv || p == PartSecrets) && !m.Parts[p] {
			continue // one of the two holds the settings
		}
		if m.Parts[p] {
			have = append(have, label)
		} else {
			absent = append(absent, label)
		}
	}
	s := strings.Join(have, ", ")
	if len(absent) > 0 {
		s += "; not on this installation: " + strings.Join(absent, ", ")
	}
	return s
}

// isTerminal reports whether w is a terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd())) //nolint:gosec // a file descriptor fits in an int
}

package recoverykit

// Encrypted backups of the Compose deployment (deploy/backup.sh). A key file
// holds a public key and the matching secret key, the latter encrypted to the
// recovery passphrase. Backups are sealed to the public key, so the host that
// writes them cannot read them; each backup carries a copy of the key file,
// so the backup and the passphrase are all a restore needs.
// Spec: docs/specs/backup-encryption-option.md.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const (
	recipientLine = "# recipient: "
	// maxKeyFile bounds the key file read from stdin; a real one is about 6 KB.
	maxKeyFile = 32 << 10
)

// backupKey writes a new key file to stdout; stdin is the passphrase.
func (c cli) backupKey(fs *flag.FlagSet, args []string) int {
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pass, err := c.recipient("")
	if err != nil {
		return c.fail(2, "%v", err)
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return c.fail(1, "creating the key: %v", err)
	}
	var sealed bytes.Buffer
	a := armor.NewWriter(&sealed)
	w, err := age.Encrypt(a, pass)
	if err == nil {
		_, err = io.WriteString(w, id.String()+"\n")
	}
	if err == nil {
		err = errors.Join(w.Close(), a.Close())
	}
	if err != nil {
		return c.fail(1, "sealing the key: %v", err)
	}
	if _, err := fmt.Fprintf(c.stdout, "# OpenCTEM backup key, sealed to the recovery passphrase\n%s%s\n%s\n",
		recipientLine, id.Recipient(), strings.TrimSpace(sealed.String())); err != nil {
		return c.fail(1, "writing the key: %v", err)
	}
	return 0
}

// seal encrypts stdin to a public key.
func (c cli) seal(fs *flag.FlagSet, args []string) int {
	public := fs.String("recipient", "", "the age public key of the key file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*public) == "" {
		return c.fail(2, "seal needs -recipient")
	}
	if isTerminal(c.stdout) {
		return c.fail(2, "the output is binary: redirect stdout to a file")
	}
	r, err := c.recipient(*public)
	if err != nil {
		return c.fail(2, "%v", err)
	}
	w, err := age.Encrypt(c.stdout, r)
	if err != nil {
		return c.fail(1, "encrypting: %v", err)
	}
	if _, err := io.Copy(w, c.in); err != nil {
		return c.fail(1, "encrypting: %v", err)
	}
	if err := w.Close(); err != nil {
		return c.fail(1, "encrypting: %v", err)
	}
	return 0
}

// unseal decrypts to stdout. stdin: the passphrase line, the key file, then
// the sealed file. Exit 2: the passphrase or the key does not open it; 1: the
// file is damaged. Output written before damage is found is only a part, so a
// caller must check the exit code before it uses any of it.
func (c cli) unseal(fs *flag.FlagSet, args []string) int {
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pass, err := readPassphrase(c.in)
	if err != nil {
		return c.fail(2, "%v", err)
	}
	ids, err := c.openKeyFile(pass)
	if err != nil {
		return c.fail(2, "%v", err)
	}
	r, err := age.Decrypt(c.in, ids...)
	if err != nil {
		return c.fail(2, "the key does not open this file: %v", err)
	}
	if _, err := io.Copy(c.stdout, r); err != nil {
		return c.fail(1, "the file is damaged or incomplete: %v", err)
	}
	return 0
}

// openKeyFile reads the key file at the head of stdin and opens it.
func (c cli) openKeyFile(pass string) ([]age.Identity, error) {
	var sealed bytes.Buffer
	for inside, read := false, 0; ; {
		line, err := c.in.ReadString('\n')
		if read += len(line); err != nil || read > maxKeyFile {
			return nil, errors.New("no backup key on stdin (the passphrase line, the key, then the file)")
		}
		inside = inside || strings.TrimSpace(line) == armor.Header
		if inside {
			sealed.WriteString(line)
		}
		if strings.TrimSpace(line) == armor.Footer {
			break
		}
	}
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(armor.NewReader(&sealed), id)
	if err != nil {
		return nil, errors.New("the passphrase does not open this backup's key")
	}
	secret, err := io.ReadAll(io.LimitReader(r, maxKeyFile))
	if err != nil {
		return nil, errors.New("the backup's key is damaged")
	}
	ids, err := age.ParseIdentities(bytes.NewReader(secret))
	if err != nil {
		return nil, errors.New("the backup's key is not usable") // never the parser's text: it may quote the key
	}
	return ids, nil
}

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/rekey"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/scannertemplate"
)

// consequence says, in plain words, what a changed key does to sensors.
func consequence(k rekey.PinnedKey, openPairings int) string {
	switch k.Name {
	case rekey.PinnedContent:
		return "every paired sensor refuses new content packs until it is paired again"
	case rekey.PinnedTemplate:
		return "sensors given these keys in SENSOR_TEMPLATE_SIGNING_KEYS refuse custom templates until the setting is updated (sensors that verify signed jobs do not use it)"
	case rekey.PinnedPairing:
		msg := "paired sensors keep working; a sensor started with SENSOR_PLATFORM_KEY needs the new value before it pairs again"
		if openPairings > 0 {
			msg += fmt.Sprintf("; %d pairing request(s) in progress must start again", openPairings)
		}
		return msg
	}
	return ""
}

// printPinned lists the keys sensors hold that this rotation changes. It
// prints nothing when no sensor holds any of them.
func printPinned(w io.Writer, p *rekey.PinnedReport) {
	if p == nil {
		return
	}
	var lines []string
	for _, k := range p.Keys {
		switch {
		case k.Changes && (k.Sensors > 0 || (k.Name == rekey.PinnedPairing && p.OpenPairings > 0)):
			lines = append(lines, fmt.Sprintf("CHANGES  %s (%d sensor(s)): %s", k.Name, k.Sensors, consequence(k, p.OpenPairings)))
		case k.NotDerived && k.Sensors > 0:
			lines = append(lines, fmt.Sprintf("CHECK    %s: %s is set but is not the key the old encryption key derives; sensors paired while it was unset hold the derived key and refuse what it signs", k.Name, k.Variable))
		}
	}
	if len(lines) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, "\nKeys sensors hold that follow the encryption key:")
	for _, l := range lines {
		_, _ = fmt.Fprintln(w, l)
	}
}

// printRefusal explains why an apply was refused and what to do.
func printRefusal(p *rekey.PinnedReport) {
	blocking := p.Blocking()
	vars := make([]string, 0, len(blocking))
	for _, k := range blocking {
		vars = append(vars, k.Variable)
	}
	names, verb := strings.Join(vars, " and "), "are"
	if len(vars) == 1 {
		verb = "is"
	}
	fmt.Fprintf(os.Stderr, `
rekey: refused, nothing written.
Sensors keep the public half of these signing keys outside the platform.
%s %s unset, so the keys are derived from APP_ENCRYPTION_KEY and a new
encryption key gives new signing keys that those sensors do not accept.

To keep them (recommended):
  1. rekey -write-signing-keys <dir>   (reads REKEY_OLD_KEY; writes today's keys, mode 600; prints no key)
  2. set %s on the API from those files and recreate it
     (same keys as now, nothing changes for sensors)
  3. run rekey -apply again with those variables in its environment

To rotate anyway, add -accept-sensor-re-pair, then pair every listed sensor again
(and update SENSOR_TEMPLATE_SIGNING_KEYS where it is set).
`, names, verb, names)
}

// runWriteSigningKeys writes, for each signing-key variable not set in the
// environment, the value REKEY_OLD_KEY derives today into dir (one file per
// variable, mode 600, never overwritten). The keys are never printed.
func runWriteSigningKeys(dir string) int {
	old := os.Getenv("REKEY_OLD_KEY")
	if old == "" {
		fail(2, "-write-signing-keys needs REKEY_OLD_KEY (the encryption key in use now) in the environment")
	}
	raw, err := crypto.ParseKey(old, os.Getenv("REKEY_OLD_KEY_FORMAT"))
	if err != nil {
		fail(2, "REKEY_OLD_KEY: "+err.Error())
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		fail(2, "-write-signing-keys: "+dir+" is not an existing directory")
	}
	wrote := 0
	for _, k := range []struct {
		variable string
		derive   func([]byte) ([]byte, error)
	}{
		{"APP_CONTENT_SIGNING_KEY", contentpack.MasterFromEncryptionKey},
		{"APP_TEMPLATE_SIGNING_KEY", scannertemplate.MasterFromEncryptionKey},
	} {
		if os.Getenv(k.variable) != "" {
			fmt.Printf("%s is already set: it keeps its own value, nothing written\n", k.variable)
			continue
		}
		master, err := k.derive(raw)
		if err != nil {
			fail(2, k.variable+": "+err.Error())
		}
		path := filepath.Join(dir, strings.ToLower(k.variable))
		if err := writeSecretFile(path, hex.EncodeToString(master)+"\n"); err != nil {
			fail(2, err.Error())
		}
		clear(master)
		fmt.Printf("wrote %s (value for %s)\n", path, k.variable)
		wrote++
	}
	clear(raw)
	if wrote > 0 {
		fmt.Println("\nSet each variable on the API from its file and recreate the API before `rekey -apply`. Keep the files as protected as the encryption key, or delete them once the values are stored.")
	}
	return 0
}

func writeSecretFile(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists; not overwritten", path)
		}
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.WriteString(value); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return f.Close()
}

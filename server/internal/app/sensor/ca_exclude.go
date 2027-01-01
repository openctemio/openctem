package sensor

// The certificates the platform must not name as its CA.
//
// The gateway exports the root of its built-in CA into the CA volume in the
// "internal" TLS mode. After a switch to another mode that file stays, and the
// API would go on naming a root the public listener no longer uses (and
// signing it into the pairing answer, so a sensor refuses the platform). In
// those modes the gateway writes the SHA-256 of its own root to a small file
// next to the CA file; the certificates listed there are dropped.
//
// Threat model: the list can only remove certificates from what the API names.
// It never adds one, so whoever can write it gains no trust. A list that is
// missing, unreadable or malformed changes nothing.

import (
	"bytes"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PlatformCAExcludeFile is the list's name, in the directory of the CA file.
// The gateway writes it (deploy/gateway/entrypoint.sh).
const PlatformCAExcludeFile = "platform-ca-exclude.sha256"

const (
	maxCAExcludeSize    = 4 << 10
	maxCAExcludeEntries = maxPlatformCACerts
)

var errCAExcludeMalformed = errors.New("not a list of SHA-256 fingerprints")

// fileState tells whether a file changed since it was last read.
type fileState struct {
	exists  bool
	modTime time.Time
	size    int64
}

func statFile(path string) fileState {
	st, err := os.Stat(path)
	if err != nil {
		return fileState{}
	}
	return fileState{exists: true, modTime: st.ModTime(), size: st.Size()}
}

// readCAExclusions returns the listed fingerprints (lower-case hex).
func readCAExclusions(path string) (map[string]bool, error) {
	f, err := os.Open(path) //nolint:gosec // fixed name next to the operator-configured CA file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxCAExcludeSize+1))
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(raw))
	if len(raw) > maxCAExcludeSize || len(fields) == 0 || len(fields) > maxCAExcludeEntries {
		return nil, errCAExcludeMalformed
	}
	out := make(map[string]bool, len(fields))
	for _, v := range fields {
		if b, err := hex.DecodeString(v); err != nil || len(b) != 32 {
			return nil, errCAExcludeMalformed
		}
		out[strings.ToLower(v)] = true
	}
	return out, nil
}

// without returns the bundle minus the listed certificates: nil when none is
// left.
func (c *PlatformCA) without(listed map[string]bool) *PlatformCA {
	out := &PlatformCA{}
	var b bytes.Buffer
	rest := []byte(c.PEM)
	// PEM and Certs hold the same certificates in the same order.
	for _, x := range c.Certs {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || listed[x.SHA256Hex] {
			continue
		}
		out.Certs = append(out.Certs, x)
		b.Write(pem.EncodeToMemory(block))
	}
	if len(out.Certs) == 0 {
		return nil
	}
	out.PEM = b.String()
	return out
}

func (s *PlatformCASource) excludePath() string {
	return filepath.Join(filepath.Dir(s.path), PlatformCAExcludeFile)
}

// SetNotice sets where the source reports the state of the exclusion list:
// one call per change of state. Set it before the first Get.
func (s *PlatformCASource) SetNotice(fn func(warn bool, msg string)) { s.notice = fn }

func (s *PlatformCASource) note(warn bool, msg string) {
	if s.notice == nil || msg == s.lastNote {
		return
	}
	s.lastNote = msg
	s.notice(warn, msg)
}

// applyExclusions drops the listed certificates. cacheable is false when the
// list could not be read, so that it is read again.
func (s *PlatformCASource) applyExclusions(ca *PlatformCA) (_ *PlatformCA, cacheable bool) {
	listed, err := readCAExclusions(s.excludePath())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.note(false, "no "+PlatformCAExcludeFile+" next to the CA file: every certificate in it is offered")
		return ca, true
	case err != nil:
		s.note(true, fmt.Sprintf("%s is ignored: %v", PlatformCAExcludeFile, err))
		return ca, errors.Is(err, errCAExcludeMalformed)
	}
	kept := ca.without(listed)
	dropped := len(ca.Certs)
	if kept != nil {
		dropped -= len(kept.Certs)
	}
	s.note(false, fmt.Sprintf("%s: %d certificate(s) of the CA file are not offered", PlatformCAExcludeFile, dropped))
	return kept, true
}

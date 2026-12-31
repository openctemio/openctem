// Package aipermnames finds an old AI permission name outside the one package
// that pairs old and new names (pkg/domain/aiperm, see
// docs/specs/ai-permission-names.md). Code that knows only the old name misses
// a role, a key or a request that carries the new one.
//
// It reads the text of every non-test file, comments included, so no generated
// reference or message names an old permission. A name put together at run
// time is not seen.
package aipermnames

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	pairsDir = "pkg/domain/aiperm/"
	// The migration that rewords the nine permissions; migrations up to it
	// were written while the old names were the only ones.
	wordingMigration = "20261231100000"
)

var reOld = regexp.MustCompile(`\b(ai_triage:(trigger|read)|ai_work:take|ai_knowledge:(read|manage)|ai_settings:(read|limit)|ai_access:manage|ai_connections:manage)\b`)

// Finding is one line that names an old permission.
type Finding struct {
	File string // relative to the scanned root, slash-separated
	Line int
	Name string
}

// Scan checks the .go, .sql, .yaml and .json files below root/dirs.
func Scan(root string, dirs ...string) ([]Finding, error) {
	var out []Finding
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if !scanned(rel) {
				return nil
			}
			f, err := os.Open(path) //nolint:gosec // a source file below the scanned root
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
			for line := 1; sc.Scan(); line++ {
				for _, name := range reOld.FindAllString(sc.Text(), -1) {
					out = append(out, Finding{File: rel, Line: line, Name: name})
				}
			}
			return sc.Err()
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func scanned(rel string) bool {
	switch filepath.Ext(rel) {
	case ".go":
		return !strings.HasSuffix(rel, "_test.go") && !strings.HasPrefix(rel, pairsDir)
	case ".sql":
		version, _, _ := strings.Cut(filepath.Base(rel), "_")
		return len(version) == len(wordingMigration) && version > wordingMigration
	case ".yaml", ".json":
		return !strings.Contains(rel, "testdata/")
	}
	return false
}

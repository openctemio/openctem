package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// A rule is one lock-safety check. Its name is the one the opt-out marker
// carries: -- lock-ok(<name>): <reason>.
type rule struct {
	name string
	what string // what was found
	fix  string // the safe shape
}

var (
	ruleIndex = rule{"index",
		"builds an index on an existing table without CONCURRENTLY (writes to the table wait for the whole build)",
		"CREATE INDEX CONCURRENTLY as the only statement of its own file; for UNIQUE/PRIMARY KEY build the index " +
			"concurrently first, then ADD CONSTRAINT ... USING INDEX"}
	ruleConstraint = rule{"constraint",
		"adds a FOREIGN KEY or CHECK to an existing table without NOT VALID (the whole table is checked under the lock)",
		"ADD CONSTRAINT ... NOT VALID here, VALIDATE CONSTRAINT in a later migration file"}
	ruleValidate = rule{"validate",
		"validates a constraint in the same file that adds it NOT VALID (one transaction: the add's lock is held " +
			"for the whole check)",
		"move VALIDATE CONSTRAINT to a later migration file"}
	ruleNotNull = rule{"not-null",
		"SET NOT NULL on an existing table without a validated CHECK (col IS NOT NULL) in an earlier file " +
			"(the whole table is scanned under an exclusive lock)",
		"add CHECK (col IS NOT NULL) NOT VALID, VALIDATE it in a later file, then SET NOT NULL in a file after that"}
	ruleType = rule{"type",
		"changes a column type on an existing table (most type changes rewrite the table under an exclusive lock)",
		"add a new column, backfill it in batches, switch the code over, drop the old column later; a " +
			"binary-compatible change (varchar(n) to text, a longer varchar) does not rewrite: say so in the marker"}
	ruleDML = rule{"dml",
		"UPDATE or DELETE on an existing table in one statement (every touched row stays locked until the file " +
			"commits, and a large table makes one long transaction)",
		"backfill in batches from code (the *_backfill.go jobs), or a DO block that works in batches; a statement " +
			"that touches a few rows of a small table names that in the marker"}

	rules = []rule{ruleIndex, ruleConstraint, ruleValidate, ruleNotNull, ruleType, ruleDML}
)

// minReason is the shortest opt-out reason accepted: a reason names why the
// statement is safe, so a word or a placeholder does not count.
const minReason = 12

var markerRe = regexp.MustCompile(`(?i)--\s*lock-ok\(([a-z-]*)\)\s*:?(.*)$`)

// Finding is one problem in one file.
type Finding struct {
	File string
	Rule string // "" for a malformed marker
	Msg  string
}

// parsed is one migration file.
type parsed struct {
	path  string
	raw   string // the file as written (markers are comments)
	stmts []stmt
}

func parseFile(path string) (parsed, error) {
	body, err := os.ReadFile(path) // #nosec G304 -- a migration file named by the caller
	if err != nil {
		return parsed{}, err
	}
	return parsed{path: path, raw: string(body), stmts: statements(string(body))}, nil
}

// notNullIndex knows, over every migration in the directory, which CHECK
// (col IS NOT NULL) constraints exist and which of them are validated, and in
// which file, so a SET NOT NULL can be matched with a check validated in
// another (earlier) file.
type notNullIndex struct {
	checks    map[string][]string        // table.col -> constraint names
	validated map[string]map[string]bool // table.constraint -> files that validate it
}

func buildNotNullIndex(files []parsed) notNullIndex {
	idx := notNullIndex{checks: map[string][]string{}, validated: map[string]map[string]bool{}}
	mark := func(key, file string) {
		if idx.validated[key] == nil {
			idx.validated[key] = map[string]bool{}
		}
		idx.validated[key][file] = true
	}
	for _, f := range files {
		for _, s := range f.stmts {
			m := alterTableRe.FindStringSubmatch(s.text)
			if m == nil {
				continue
			}
			table := tableName(m[1])
			for _, a := range actions(m[2]) {
				if c := addNotNullCheck.FindStringSubmatch(a); c != nil {
					idx.checks[table+"."+c[2]] = append(idx.checks[table+"."+c[2]], c[1])
					if !notValidRe.MatchString(a) {
						mark(table+"."+c[1], f.path)
					}
				}
				if v := validateRe.FindStringSubmatch(a); v != nil {
					mark(table+"."+v[1], f.path)
				}
			}
		}
	}
	return idx
}

// validatedBefore: a CHECK (col IS NOT NULL) on table.col is validated in a
// migration that runs before self (a lower version: file names sort by version).
func (idx notNullIndex) validatedBefore(table, col, self string) bool {
	for _, name := range idx.checks[table+"."+col] {
		for file := range idx.validated[table+"."+name] {
			if filepath.Base(file) < filepath.Base(self) {
				return true
			}
		}
	}
	return false
}

// Check runs every rule over files (the new migrations). dirFiles is every
// up migration in the directory, for the SET NOT NULL rule. A table created
// by any of the new files is new: it has no rows yet, and no rule applies to it.
func Check(files, dirFiles []parsed) []Finding {
	created := map[string]bool{}
	for _, f := range files {
		for _, s := range f.stmts {
			if m := createTableRe.FindStringSubmatch(s.text); m != nil {
				created[tableName(m[1])] = true
			}
		}
	}
	idx := buildNotNullIndex(dirFiles)

	var out []Finding
	for _, f := range files {
		waived, bad := markers(f.raw)
		for _, msg := range bad {
			out = append(out, Finding{File: f.path, Msg: msg})
		}
		hits := map[string][]string{}
		seen := map[string]bool{}
		hit := func(r rule, s string) {
			if !waived[r.name] && !seen[r.name+"\x00"+s] {
				seen[r.name+"\x00"+s] = true
				hits[r.name] = append(hits[r.name], s)
			}
		}

		notValidHere := map[string]bool{}
		for _, s := range f.stmts {
			if m := alterTableRe.FindStringSubmatch(s.text); m != nil {
				for _, a := range actions(m[2]) {
					if c := addConstraintRe.FindStringSubmatch(a); c != nil && notValidRe.MatchString(a) {
						notValidHere[tableName(m[1])+"."+c[1]] = true
					}
				}
			}
		}

		for _, s := range f.stmts {
			t := s.text
			if m := createIndexRe.FindStringSubmatch(t); m != nil {
				if m[2] == "" && m[3] == "" && !created[tableName(m[4])] {
					hit(ruleIndex, t)
				}
				continue
			}
			if m := alterTableRe.FindStringSubmatch(t); m != nil {
				table := tableName(m[1])
				existing := !created[table]
				for _, a := range actions(m[2]) {
					switch {
					case existing && addFKOrCheckRe.MatchString(a) && !notValidRe.MatchString(a):
						hit(ruleConstraint, t)
					case existing && addUniqueOrPKRe.MatchString(a) && !usingIndexRe.MatchString(a):
						hit(ruleIndex, t)
					}
					if v := validateRe.FindStringSubmatch(a); v != nil && notValidHere[table+"."+v[1]] {
						hit(ruleValidate, t)
					}
					if c := setNotNullRe.FindStringSubmatch(a); c != nil && existing &&
						!idx.validatedBefore(table, c[1], f.path) {
						hit(ruleNotNull, t)
					}
					if existing && alterTypeRe.MatchString(a) {
						hit(ruleType, t)
					}
				}
				continue
			}
			if s.inDo {
				continue // a DO block that updates rows is where batching loops live
			}
			for _, re := range []*regexp.Regexp{updateRe, deleteRe} {
				if m := re.FindStringSubmatch(t); m != nil && !created[tableName(m[1])] {
					hit(ruleDML, t)
				}
			}
		}

		for _, r := range rules {
			for _, s := range hits[r.name] {
				out = append(out, Finding{File: f.path, Rule: r.name, Msg: fmt.Sprintf("%s\n      statement: %s", r.what, clip(s))})
			}
		}
	}
	return out
}

// markers reads the opt-out markers of a file: the rules waived, and a
// message for each malformed marker (unknown rule, missing or too short reason).
func markers(raw string) (map[string]bool, []string) {
	waived := map[string]bool{}
	var bad []string
	for _, line := range strings.Split(raw, "\n") {
		m := markerRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, reason := strings.ToLower(m[1]), strings.TrimSpace(m[2])
		if !knownRule(name) {
			bad = append(bad, fmt.Sprintf("marker names unknown rule %q (rules: %s)", name, ruleNames()))
			continue
		}
		if len(reason) < minReason || strings.HasPrefix(reason, "<") {
			bad = append(bad, fmt.Sprintf("marker lock-ok(%s) needs a reason: -- lock-ok(%s): <why this statement is safe here>", name, name))
			continue
		}
		waived[name] = true
	}
	return waived, bad
}

func knownRule(name string) bool {
	for _, r := range rules {
		if r.name == name {
			return true
		}
	}
	return false
}

func ruleNames() string {
	names := make([]string, 0, len(rules))
	for _, r := range rules {
		names = append(names, r.name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func ruleByName(name string) rule {
	for _, r := range rules {
		if r.name == name {
			return r
		}
	}
	return rule{}
}

func clip(s string) string {
	const n = 140
	if len(s) > n {
		return s[:n] + " ..."
	}
	return s
}

// upFiles lists every *.up.sql in dir.
func upFiles(dir string) ([]string, error) {
	return filepath.Glob(filepath.Join(dir, "*.up.sql"))
}

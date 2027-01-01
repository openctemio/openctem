// Package aiperm holds the two spellings of the renamed AI permissions
// (design: docs/specs/ai-permission-names.md). The server works with the
// current names and the database still holds the old ones. This package is the
// only place that writes an old name.
package aiperm

import (
	"slices"
	"strings"
)

// pairs are {old, current}, one to one.
var pairs = [][2]string{ //nolint:gochecknoglobals // fixed table
	{"ai_triage:trigger", "ai:work:assign"},
	{"ai_work:take", "ai:work:assign_own"},
	{"ai_triage:read", "ai:runs:read"},
	{"ai_knowledge:read", "ai:knowledge:read"},
	{"ai_knowledge:manage", "ai:knowledge:manage"},
	{"ai_settings:read", "ai:settings:read"},
	{"ai_settings:limit", "ai:settings:limit"},
	{"ai_access:manage", "ai:access:manage"},
	{"ai_connections:manage", "ai:connections:manage"},
}

var current, old = func() (map[string]string, map[string]string) { //nolint:gochecknoglobals // index of pairs
	c, o := map[string]string{}, map[string]string{}
	for _, p := range pairs {
		c[p[0]], o[p[1]] = p[1], p[0]
	}
	return c, o
}()

// Canonical returns the name the server works with. Every name that comes in
// goes through it before any check.
func Canonical(s string) string {
	if n, ok := current[s]; ok {
		return n
	}
	return s
}

// Stored returns the name the database holds. Every name written goes through it.
func Stored(s string) string {
	if n, ok := old[s]; ok {
		return n
	}
	return s
}

// Spellings returns every name a row may hold for s: for a renamed permission
// the old and the current one. A query that names a permission uses it.
func Spellings(s string) []string {
	c := Canonical(s)
	if o, ok := old[c]; ok {
		return []string{o, c}
	}
	return []string{c}
}

// Contains reports whether list holds p under either name.
func Contains(list []string, p string) bool {
	c := Canonical(p)
	return slices.ContainsFunc(list, func(q string) bool { return Canonical(q) == c })
}

// CanonicalAll is Canonical over a list, without duplicates. A nil list stays nil.
func CanonicalAll(list []string) []string { return mapAll(list, Canonical) }

// StoredAll is Stored over a list, without duplicates.
func StoredAll(list []string) []string { return mapAll(list, Stored) }

// SpellingsAll is every name a row may hold for any of list.
func SpellingsAll(list []string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, p := range list {
		for _, s := range Spellings(p) {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// WithBothSpellings returns list under the current names followed by the old
// names of the renamed ones, for a client that still compares the old ones.
func WithBothSpellings(list []string) []string {
	out := CanonicalAll(list)
	for _, p := range out {
		if o, ok := old[p]; ok {
			out = append(out, o)
		}
	}
	return out
}

// SearchVariants returns text as typed, or, when it names a renamed permission,
// the text with every such name in its old spelling and in its current one.
func SearchVariants(text string) []string {
	// The longer name comes first where one name starts another.
	byLength := slices.Clone(pairs)
	slices.SortStableFunc(byLength, func(a, b [2]string) int { return len(b[1]) - len(a[1]) })
	toCurrent := make([]string, 0, 2*len(byLength))
	toOld := make([]string, 0, 2*len(byLength))
	for _, p := range byLength {
		toCurrent = append(toCurrent, p[0], p[1])
		toOld = append(toOld, p[1], p[0])
	}
	now := strings.NewReplacer(toCurrent...).Replace(text)
	then := strings.NewReplacer(toOld...).Replace(text)
	if now == then {
		return []string{text}
	}
	return []string{then, now}
}

// Pairs returns the renamed permissions as {old, current}.
func Pairs() [][2]string { return slices.Clone(pairs) }

func mapAll(list []string, f func(string) string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, p := range list {
		if n := f(p); !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

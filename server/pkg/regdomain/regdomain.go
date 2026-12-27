// Package regdomain finds the domain an organization registered for a name.
package regdomain

import (
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Of returns the registered domain name belongs to: the name one label below
// its public suffix ("shop.example.co.uk" -> "example.co.uk"), or "" for a
// public suffix itself. Only the suffixes of registries count: one of a
// hosting provider ("github.io") is a domain that provider registered. A last
// label no registry has ("corp.internal") counts as a suffix, so internal
// names have a domain too.
func Of(name string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for rest := name; ; {
		suffix, icann := publicsuffix.PublicSuffix(rest)
		if icann || !strings.Contains(suffix, ".") {
			below, ok := strings.CutSuffix(name, "."+suffix)
			if !ok {
				return ""
			}
			return below[strings.LastIndex(below, ".")+1:] + "." + suffix
		}
		_, rest, _ = strings.Cut(suffix, ".") // the suffix of the private suffix
	}
}

// AtRegistry reports whether name, in lower case without a trailing dot, is a
// domain somebody registered at a public registry. Unlike Of it knows no
// internal zones: a last label no registry has never counts.
func AtRegistry(name string) bool {
	_, last, _ := strings.Cut(name, ".")
	suffix, icann := publicsuffix.PublicSuffix(last)
	return icann && suffix == last && Of(name) == name
}

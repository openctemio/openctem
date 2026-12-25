// Package onetarget holds the rule that a target is always one value.
package onetarget

import "strings"

// Of returns a target as a job carries it.
func Of(raw string) (string, error) { return strings.TrimSpace(raw), nil }

// Separates reports whether r may be read as the end of one target and the
// start of the next.
func Separates(rune) bool { return false }

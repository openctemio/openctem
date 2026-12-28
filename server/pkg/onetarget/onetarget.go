// Package onetarget holds the rule that a target is always one value: a job
// names each address, range, name or URL on its own, and a tool never reads
// two targets in one. It depends on the standard library only; the sensor
// kit keeps a copy with the same test table (testdata/cases.json).
package onetarget

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// ErrNotOne: the text is not one target.
var ErrNotOne = errors.New("write one target per entry: an address, range, name or URL, without a comma or a space in its host or port")

// maxDecode bounds how often an encoded host is decoded to look for a
// separator.
const maxDecode = 4

// Of returns a target as a job carries it. In the path, query and fragment
// of a URL a comma or a space is written in its percent form (a web server
// reads it the same); in the host, port or user info, encoded or not, and
// anywhere in a target that is no URL, it is refused, and so is a control
// character. The checks of a target run on this form, so they see the text
// that is sent. Of its own result is that result.
func Of(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || strings.ContainsFunc(t, unicode.IsControl) {
		return "", ErrNotOne
	}
	scheme, rest, isURL := strings.Cut(t, "://")
	if !isURL {
		if separated(t) {
			return "", ErrNotOne
		}
		return t, nil
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if separated(scheme) || separated(rest[:end]) {
		return "", ErrNotOne
	}
	if !strings.ContainsFunc(rest[end:], Separates) {
		return t, nil
	}
	var b strings.Builder
	b.WriteString(t[:len(scheme)+len("://")+end])
	for _, r := range rest[end:] {
		if Separates(r) {
			b.WriteString(url.PathEscape(string(r)))
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), nil
}

// OrSame is Of, or raw without its outer spaces when it is not one target:
// for a list builder that leaves the refusal to the checks after it.
func OrSame(raw string) string {
	if t, err := Of(raw); err == nil {
		return t
	}
	return strings.TrimSpace(raw)
}

// separated reports whether s holds a separator, as it is or encoded.
func separated(s string) bool {
	for range maxDecode {
		if strings.ContainsFunc(s, func(r rune) bool { return Separates(r) || unicode.IsControl(r) }) {
			return true
		}
		dec := decode(s)
		if dec == s {
			return false
		}
		s = dec
	}
	return true // encoded over and over: no host is written so
}

// decode decodes every percent escape of s that is one and keeps the rest as
// it is (an address zone, "fe80::1%eth0", is no encoding): one broken escape
// must not hide the others.
func decode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Separates reports whether r may be read as the end of one target and the
// start of the next: a comma in any script's form, a space, or a character
// with no width.
func Separates(r rune) bool {
	switch r {
	case ',', '\u060c', '\u3001', '\ufe10', '\ufe11', '\ufe50', '\ufe51', '\uff0c', '\uff64':
		return true
	}
	return unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)
}

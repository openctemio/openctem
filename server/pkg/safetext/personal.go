package safetext

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// Personal data a pattern can recognize in a text that leaves the platform:
// e-mail addresses (MaskEmails) and phone, identity and card numbers. This is
// the one set of patterns for them.
//
// Recognized: 9 to 19 digits in one run (phone, identity and card numbers);
// a phone number in groups, with a leading "+" or 0; a card number in groups
// that passes its check digit; the form 000-00-0000.
//
// Not recognized, because nothing in the text says so: names, postal
// addresses, dates of birth, user names, numbers of fewer than 9 digits,
// identity numbers with letters, and phone numbers in groups without "+" or 0
// in front. Any other number of 9 digits or more (an order, a timestamp in
// seconds) is masked too.

// NumberMask replaces a phone, identity or card number.
const NumberMask = "***"

var (
	longNumberRE = regexp.MustCompile(`\+?[0-9]{9,19}`)
	plusPhoneRE  = regexp.MustCompile(`\+[0-9]{1,3}(?:[ .-]?\(?[0-9]{1,4}\)?){2,7}`)
	groupPhoneRE = regexp.MustCompile(`\(?0[0-9]{1,4}\)?(?:[ .-][0-9]{2,4}){2,4}`)
	groupCardRE  = regexp.MustCompile(`[0-9]{4}[ -](?:[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}|[0-9]{6}[ -][0-9]{5})`)
	dashedIDRE   = regexp.MustCompile(`[0-9]{3}-[0-9]{2}-[0-9]{4}`)
	uuidRE       = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	lastGroupRE  = regexp.MustCompile(`[ .-]?\(?[0-9]+\)?$`)
	groupSepRE   = regexp.MustCompile(`[ .-]`)
)

const (
	stampLayout   = "20060102150405"
	minPhone      = 9
	maxLocalPhone = 11
	maxPhone      = 15
)

// MaskPersonal masks the personal data a pattern can recognize in s: the
// local part of e-mail addresses, and phone, identity and card numbers. A
// second pass changes nothing.
func MaskPersonal(s string) string { return MaskPersonalMoving(s) }

// MaskPersonalMoving is MaskPersonal for a text that byte offsets point into,
// as MaskEmailsMoving is.
func MaskPersonalMoving(s string, offsets ...*int) string {
	s = MaskEmailsMoving(s, offsets...)
	spans := numberSpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	prev := 0
	var masked [][2]int
	for _, sp := range spans {
		if sp[0] < prev {
			continue // inside the number before it
		}
		b.WriteString(s[prev:sp[0]])
		b.WriteString(NumberMask)
		prev = sp[1]
		masked = append(masked, sp)
	}
	b.WriteString(s[prev:])
	for _, o := range offsets {
		if o != nil {
			*o = movedOffset(*o, masked, len(NumberMask))
		}
	}
	return b.String()
}

func numberSpans(s string) [][2]int {
	uuids := uuidRE.FindAllStringIndex(s, -1)
	var out [][2]int
	add := func(re *regexp.Regexp, accept func(string) int) {
		for _, m := range re.FindAllStringIndex(s, -1) {
			end := m[0] + accept(s[m[0]:m[1]])
			if end > m[0] && standsAlone(s, m[0], end, re != longNumberRE) &&
				!slices.ContainsFunc(uuids, func(u []int) bool { return m[0] < u[1] && end > u[0] }) {
				out = append(out, [2]int{m[0], end})
			}
		}
	}
	add(groupCardRE, func(m string) int { return lengthIf(m, luhn(digitsOf(m))) })
	add(plusPhoneRE, func(m string) int { return phoneLength(m, maxPhone, false) })
	add(groupPhoneRE, func(m string) int { return phoneLength(m, maxLocalPhone, true) })
	add(dashedIDRE, func(m string) int { return len(m) })
	add(longNumberRE, func(m string) int { return lengthIf(m, !isTimestamp(m)) })
	slices.SortFunc(out, func(a, b [2]int) int {
		if a[0] != b[0] {
			return a[0] - b[0]
		}
		return b[1] - a[1] // the longer one first
	})
	return out
}

// phoneLength is how much of m is a phone number of at most limit digits (0
// for none): what follows it in the same form ("... 100 times") is given
// back group by group. oneSeparator refuses groups split in different ways,
// as a date followed by a time is.
func phoneLength(m string, limit int, oneSeparator bool) int {
	for m != "" {
		n := len(digitsOf(m))
		if n < minPhone {
			return 0
		}
		seps := groupSepRE.FindAllString(m, -1)
		if strings.HasPrefix(m, "(") && len(seps) > 0 {
			seps = seps[1:] // "(024) 3825-1234"
		}
		uniform := len(slices.Compact(seps)) <= 1
		if n <= limit && (uniform || !oneSeparator) {
			return len(m)
		}
		cut := lastGroupRE.FindStringIndex(m)
		if cut == nil {
			return 0
		}
		m = m[:cut[0]]
	}
	return 0
}

// standsAlone reports whether s[from:to] is a number of its own: not part of
// a word, a hash, a decimal or, when it is written in groups, of a longer
// dashed identifier.
func standsAlone(s string, from, to int, grouped bool) bool {
	isAlnum := func(i int) bool {
		if i < 0 || i >= len(s) {
			return false
		}
		c := s[i]
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
	}
	isDigit := func(i int) bool { return i >= 0 && i < len(s) && s[i] >= '0' && s[i] <= '9' }
	at := func(i int, c byte) bool { return i >= 0 && i < len(s) && s[i] == c }
	switch {
	case isAlnum(from - 1), isAlnum(to):
		return false
	case at(from-1, '.') && isDigit(from-2), at(to, '.') && isDigit(to+1):
		return false
	case grouped && (at(from-1, '-') && isAlnum(from-2) || at(to, '-') && isAlnum(to+1)):
		return false
	}
	return true
}

func lengthIf(m string, ok bool) int {
	if ok {
		return len(m)
	}
	return 0
}

func digitsOf(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// isTimestamp reports whether m is a compact date and time, as file and
// migration names carry.
func isTimestamp(m string) bool {
	if len(m) != len(stampLayout) || (m[:2] != "19" && m[:2] != "20") {
		return false
	}
	_, err := time.Parse(stampLayout, m)
	return err == nil
}

// luhn checks the check digit of a card number.
func luhn(digits string) bool {
	sum := 0
	for i := range len(digits) {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

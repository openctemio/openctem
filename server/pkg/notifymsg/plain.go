package notifymsg

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Plain words for server-written notification text (in-app title and body,
// e-mail, chat). That text is English and is read by people, so a count is
// written with thousands separators and the noun that agrees with it, and a
// code (a target type, a tier, a capability, a duration) is written as the
// words it stands for. The language-neutral message code and its params sit
// next to the text for the web console to word in the reader's language.

// Integer is any integer a count may be held in.
type Integer interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64
}

// Count writes n with comma thousands separators: 1500 is "1,500".
func Count[T Integer](n T) string {
	s := fmt.Sprint(n)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// Counted is n and the noun that agrees with it: "1 host", "1,500 hosts".
func Counted[T Integer](n T, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return Count(n) + " " + many
}

// Words is the last resort for a code that has no label: separators become
// spaces ("ip_address" is "ip address", "lookup.asn" is "lookup asn").
// Prefer the code's own label where one exists.
func Words(code string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("_", " ", ".", " ", "-", " ").Replace(code)), " ")
}

// DurationWords writes a span in the largest whole unit that fits it, the
// way people say it: "3 days", "71 hours", "15 minutes", "40 seconds".
func DurationWords(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d >= 72*time.Hour:
		return Counted(int64(d/(24*time.Hour)), "day", "days")
	case d >= 2*time.Hour:
		return Counted(int64(d/time.Hour), "hour", "hours")
	case d >= 2*time.Minute:
		return Counted(int64(d/time.Minute), "minute", "minutes")
	default:
		return Counted(int64(d/time.Second), "second", "seconds")
	}
}

// Time writes a moment the way people read it, in UTC: "6 Jan 2027 14:00 UTC".
func Time(t time.Time) string { return t.UTC().Format("2 Jan 2006 15:04 UTC") }

// Date writes a day the way people read it: "6 Jan 2027".
func Date(t time.Time) string { return t.UTC().Format("2 Jan 2006") }

// List joins items the way a sentence does: "a", "a and b", "a, b and c".
func List(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

var (
	// snake_case or dotted lower-case identifiers: ip_address, lookup.asn.
	rawSnake = regexp.MustCompile(`\b[a-z][a-z0-9]*(?:[_.][a-z0-9]+)+\b`)
	// A bare number of four or more digits; digits next to ":" or "." are
	// part of an address or a version, not a count.
	rawNumber = regexp.MustCompile(`(?:^|[^\w:.,])(\d{4,})(?:$|[^\w:.,])`)
	// A year in a written date ("5 Jan 2027") is not a count.
	yearLike = regexp.MustCompile(`^(?:19|20)\d\d$`)
	// A day code (30d) or a Go duration (71h0m0s, 15m0s).
	rawDuration = regexp.MustCompile(`\b\d+d\b|\b\d+h\d+m\d+(?:\.\d+)?s\b|\b\d+m\d+(?:\.\d+)?s\b`)
	rawTier     = regexp.MustCompile(`\(t[0-3]\)|\btier t[0-3]\b`)
	rawPlural   = regexp.MustCompile(`\w\(s\)`)
	rawStamp    = regexp.MustCompile(`\b\d{4}-\d\d-\d\dT\d\d:\d\d`)
	rawUUID     = regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	oneMany     = regexp.MustCompile(`(?:^|[^\d,.])1 (?:findings|assets|hosts|entries|scope entries|changes|approvals|days|targets|members)\b`)
)

// RawTextProblems lists what in s reads as a code rather than plain words: a
// snake_case or dotted identifier, a number of four or more digits without
// separators, a day code or a Go duration, a tier code, a "(s)" plural or
// "1" with a plural noun. Tests run the text a notification builder writes
// through it; the fixtures they use must not hold host names or other dotted
// values of their own.
func RawTextProblems(s string) []string {
	var out []string
	for _, re := range []*regexp.Regexp{rawSnake, rawDuration, rawTier, rawPlural, oneMany, rawStamp, rawUUID} {
		out = append(out, re.FindAllString(s, -1)...)
	}
	for _, m := range rawNumber.FindAllStringSubmatch(s, -1) {
		if !yearLike.MatchString(m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

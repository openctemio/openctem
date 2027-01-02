package filterspec

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// maxRelative bounds a relative time ("-P30D", "P30D") to ten years.
const maxRelative = 10 * 366 * 24 * time.Hour

// durationRE is an ISO 8601 duration relative to now: "-P30D" is thirty days
// ago, "P30D" or "+P30D" thirty days ahead (an acceptance that expires
// within a month: acceptance_expires_at_lte=P30D).
var durationRE = regexp.MustCompile(`^([-+]?)P(?:(\d{1,4})W)?(?:(\d{1,5})D)?(?:T(?:(\d{1,6})H)?(?:(\d{1,7})M)?)?$`)

// parseScalar converts one textual value to the field's type. endOfDay
// makes a bare date mean the end of that day (for lte).
func parseScalar(f *Field, raw string, now time.Time, endOfDay bool) (any, error) {
	if err := checkText(raw, MaxValueLen); err != nil {
		return nil, err
	}
	switch f.Type {
	case TypeEnum:
		v := strings.TrimSpace(raw)
		for _, e := range f.Enum {
			if strings.EqualFold(e, v) {
				return e, nil // the registry's spelling
			}
		}
		if hint, ok := f.EnumRetired[strings.ToLower(v)]; ok {
			return nil, errors.New(hint)
		}
		return nil, fmt.Errorf("must be one of: %s", strings.Join(f.Enum, ", "))
	case TypeString:
		return raw, nil
	case TypeID:
		id, err := uuid.Parse(strings.TrimSpace(raw))
		if err != nil || len(strings.TrimSpace(raw)) != 36 {
			return nil, errors.New("must be a UUID")
		}
		return id.String(), nil
	case TypeInt:
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return nil, errors.New("must be an integer")
		}
		return n, nil
	case TypeNumber:
		n, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, errors.New("must be a number")
		}
		return n, nil
	case TypeBool:
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "true", "1":
			return true, nil
		case "false", "0":
			return false, nil
		}
		return nil, errors.New("must be true or false")
	case TypeTime:
		s := strings.TrimSpace(raw)
		if f.ZoneSQL != "" {
			if _, err := time.Parse(time.DateOnly, s); err == nil {
				return Day{Date: s, End: endOfDay}, nil
			}
		}
		return parseTime(s, now, endOfDay)
	case TypeInet:
		v, err := ParseInet(raw)
		if err != nil {
			return nil, err
		}
		if err := CheckInetFilterWidth(v); err != nil {
			return nil, err
		}
		return v, nil
	}
	return nil, errors.New("unsupported type")
}

var errInet = errors.New("must be an IP address or a CIDR range, e.g. 10.0.0.0/8")

// MinInetFilterBits4 and MinInetFilterBits6 bound how wide an address range
// filter may be: a /8 of IPv4 or a /32 of IPv6, the same bounds as a pasted
// asset-group range. A wider range (0.0.0.0/0, ::/0) selects nothing a
// narrower filter could not and only makes the database walk every address
// of the organization.
const (
	MinInetFilterBits4 = 8
	MinInetFilterBits6 = 32
)

var errInetTooWide = fmt.Errorf("a range is at most /%d (IPv4) or /%d (IPv6) wide", MinInetFilterBits4, MinInetFilterBits6)

// CheckInetFilterWidth refuses a range wider than MinInetFilterBits4 /
// MinInetFilterBits6. A single address (no "/") always passes, and so does
// text that is not a range (ParseInet reports that).
func CheckInetFilterWidth(raw string) error {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "/") {
		return nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return nil //nolint:nilerr // not a range: ParseInet reports it
	}
	minBits := MinInetFilterBits6
	if p.Addr().Unmap().Is4() {
		minBits = MinInetFilterBits4
		if p.Addr().Is4In6() {
			minBits += 96
		}
	}
	if p.Bits() < minBits {
		return errInetTooWide
	}
	return nil
}

// ParseInet parses an IP address or a CIDR range and returns its canonical
// text: an address as net/netip prints it (IPv4-mapped IPv6 unmapped, no
// zone), a range as its masked prefix ("10.1.2.3/8" is "10.0.0.0/8"). A
// bracketed IPv6 address ("[::1]") is accepted.
func ParseInet(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if s == "" || len(s) > 64 || strings.Contains(s, "%") {
		return "", errInet
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", errInet
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(0, p.Bits()-96))
		}
		return p.Masked().String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", errInet
	}
	return a.Unmap().String(), nil
}

// Day is a bare date of a field read in a time zone (Field.ZoneSQL): the
// start of that day there, or its end.
type Day struct {
	Date string
	End  bool
}

func parseTime(s string, now time.Time, endOfDay bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		if endOfDay {
			return t.Add(24*time.Hour - time.Nanosecond).UTC(), nil
		}
		return t.UTC(), nil
	}
	if m := durationRE.FindStringSubmatch(s); m != nil {
		units := []time.Duration{7 * 24 * time.Hour, 24 * time.Hour, time.Hour, time.Minute}
		var d time.Duration
		for i, u := range units {
			if m[i+2] == "" {
				continue
			}
			n, _ := strconv.ParseInt(m[i+2], 10, 64)
			d += time.Duration(n) * u
			if d > maxRelative {
				return time.Time{}, errors.New("relative time is longer than ten years")
			}
		}
		if d == 0 {
			return time.Time{}, errors.New("relative time must not be zero")
		}
		if m[1] == "-" {
			d = -d
		}
		return now.Add(d).UTC(), nil
	}
	return time.Time{}, errors.New("must be RFC 3339, YYYY-MM-DD or an ISO 8601 duration from now such as -P30D (ago) or P30D (ahead)")
}

// checkText rejects values Postgres or the logs cannot take safely: invalid
// UTF-8, NUL and other control bytes, and over-long values.
func checkText(s string, maxLen int) error {
	if !utf8.ValidString(s) {
		return errors.New("must be valid UTF-8")
	}
	if utf8.RuneCountInString(s) > maxLen {
		return fmt.Errorf("must be at most %d characters", maxLen)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return errors.New("must not contain control characters")
		}
	}
	return nil
}

// jsonScalar converts a decoded JSON value (UseNumber) to text for
// parseScalar, refusing objects and arrays.
func jsonScalar(f *Field, v any) (string, error) {
	switch x := v.(type) {
	case string:
		if f.Type == TypeBool {
			return "", errors.New("must be a JSON boolean")
		}
		return x, nil
	case json.Number:
		if f.Type != TypeInt && f.Type != TypeNumber {
			return "", fmt.Errorf("must be a %s, not a number", f.Type)
		}
		return x.String(), nil
	case bool:
		if f.Type != TypeBool {
			return "", fmt.Errorf("must be a %s, not a boolean", f.Type)
		}
		return strconv.FormatBool(x), nil
	case nil:
		return "", errors.New("must not be null")
	}
	return "", errors.New("must be a scalar")
}

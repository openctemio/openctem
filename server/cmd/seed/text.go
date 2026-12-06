package main

import (
	"fmt"
	"hash/fnv"
	"math/rand" //nolint:gosec // deterministic synthetic data, not security
	"net/netip"
	"strings"
	"unicode/utf8"
)

// Synthetic-data rules: names under example.com/.org/.net or *.test (RFC 2606),
// addresses in the documentation ranges (RFC 5737, RFC 3849), no real people,
// companies or products besides OpenCTEM.

// SyntheticDomains are the only registrable names the seed writes.
var SyntheticDomains = []string{"example.com", "example.org", "example.net", "seedfull.test"}

var docPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// IsDocAddress reports whether a is inside a documentation range.
func IsDocAddress(a netip.Addr) bool {
	for _, p := range docPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IsSyntheticHost reports whether a host name is under a reserved name.
func IsSyntheticHost(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	for _, d := range SyntheticDomains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return strings.HasSuffix(h, ".test") || strings.HasSuffix(h, ".example") || strings.HasSuffix(h, ".invalid")
}

// RNG is a deterministic random source keyed by a seed and a label, so the
// same table/column gets the same values on every run.
type RNG struct{ *rand.Rand }

// NewRNG returns a generator for (seed, label).
func NewRNG(seed int64, label string) RNG {
	h := fnv.New64a()
	_, _ = h.Write([]byte(label))
	return RNG{rand.New(rand.NewSource(seed ^ int64(h.Sum64()&0x7fffffffffffffff)))} //nolint:gosec // deterministic
}

// IPv4 returns a documentation IPv4 address for index i.
func IPv4(i int) string {
	nets := []string{"192.0.2", "198.51.100", "203.0.113"}
	return fmt.Sprintf("%s.%d", nets[(i/254)%3], i%254+1)
}

// IPv6 returns a documentation IPv6 address for index i.
func IPv6(i int) string { return fmt.Sprintf("2001:db8:%x::%x", (i/65535)%65535, i%65535+1) }

// Host returns a synthetic host name for index i.
func Host(prefix string, i int) string {
	return fmt.Sprintf("%s%d.%s", prefix, i, SyntheticDomains[i%len(SyntheticDomains)])
}

// Email returns a synthetic e-mail address.
func Email(local string, i int) string {
	return fmt.Sprintf("%s.%d@seedfull.example.com", local, i)
}

// EdgeTexts are the free-text values the full profile rotates through: every
// one must survive storage, search, rendering (escaping) and export.
var EdgeTexts = []string{
	"Tên tài sản: Máy chủ cơ sở dữ liệu chính (môi trường sản xuất) – kiểm thử tiếng Việt đầy đủ dấu",
	"خادم قاعدة البيانات الرئيسي — نص من اليمين إلى اليسار",
	"עברית: שרת בדיקה \u200f(RTL)\u200f mixed with LTR 123 and an override \u202eabc\u202c",
	"Emoji 🔥🛡️👩\u200d💻🇻🇳 flags, ZWJ sequences and skin tones 👍🏽",
	`<script>alert("seedfull-xss")</script><img src=x onerror=alert(1)>`,
	`"><svg/onload=alert('seedfull')> {{constructor.constructor('alert(1)')()}} ${7*7}`,
	"Robert'); DROP TABLE findings;-- ' OR '1'='1",
	"line one\nline two\r\nline\tthree with tabs and trailing spaces   ",
	"Zero\u200bwidth\u200djoiner and combining é à marks, NBSP\u00a0here",
	"supercalifragilisticexpialidocious-without-any-space-" + strings.Repeat("x", 120),
	"日本語のテキスト、中文文本、한국어 텍스트",
	"Markdown **bold** _italic_ `code` [link](https://example.com/a?b=c&d=e) # heading\n- item\n> quote",
	"   ",
	"%s %d %n %x {0} {{.Name}} \\x00 \\u0000 ../../etc/passwd",
	"Ünïcödé Ñandú façade naïve coöperate Ångström",
}

// EdgeText returns edge-case text i, cut to max runes when max > 0.
func EdgeText(i, maxRunes int) string {
	return Truncate(EdgeTexts[i%len(EdgeTexts)], maxRunes)
}

// MaxText fills n runes with a recognizable multi-byte pattern.
func MaxText(n int) string {
	if n <= 0 {
		n = 4000
	}
	const unit = "Dữ liệu dài tối đa — max length 🔒 "
	var b strings.Builder
	for utf8.RuneCountInString(b.String()) < n {
		b.WriteString(unit)
	}
	return Truncate(b.String(), n)
}

// Truncate cuts s to at most n runes (n <= 0 keeps s).
func Truncate(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

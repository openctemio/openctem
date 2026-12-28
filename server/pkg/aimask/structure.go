package aimask

import (
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// What stands around a secret or looks like an address is often what a check is
// about. This file says which of it stays.

var (
	cookieNameRE  = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)
	hexRunRE      = regexp.MustCompile(`[0-9A-Fa-f]{16,}`)
	cookiePathRE  = regexp.MustCompile(`^/[A-Za-z0-9._~/\-]{0,100}$`)
	maxAgeRE      = regexp.MustCompile(`^-?[0-9]{1,12}$`)
	versionLineRE = regexp.MustCompile(`(?m)^(?:Installed version|Fixed in|Affected): .*$`)
	// removedRE is what the cleaner of recorded evidence leaves (aievidence). Only
	// these words: any other text in such brackets is looked at as usual.
	removedRE = regexp.MustCompile(`\[removed: (?:login data|secret value|long code|token, alg (?:none|not known|EdDSA|[HREP]S(?:256|384|512))` +
		`(?:, claims(?: (?:aud|exp|iat|iss|jti|nbf|scope|sub))+)?(?: and [0-9]{1,4} more)?(?:, no signature)?` +
		`(?:, (?:no expiry|expiry not known|valid when recorded|expired when recorded))?)\]`)
)

// protocols name themselves "SSH-2.0": no ticket.
var protocols = map[string]bool{"SSH": true, "SMB": true, "RFB": true, "SNMP": true, "NTP": true, "IKE": true, "DTLS": true,
	"SOCKS": true, "SIP": true, "RTSP": true, "AMQP": true, "MQTT": true, "LDAP": true, "IMAP": true, "POP": true, "SMTP": true, "FTP": true}

// protocolVersion: "SSH-2" at the end of head is followed by ".0".
func protocolVersion(prefix, rest string) bool {
	return protocols[prefix] && len(rest) > 1 && rest[0] == '.' && rest[1] >= '0' && rest[1] <= '9'
}

// inMark reports that a secret found at a, b is only the mark of one that was
// taken out before.
func inMark(marks [][]int, a, b int) bool {
	for _, ix := range marks {
		if ix[0] <= a && b <= ix[1] {
			return true
		}
	}
	return false
}

// foundSecret is one text the masker hides, and the values the finder found in
// it.
type foundSecret struct {
	safetext.SecretSpan
	values []string
}

// findSecrets returns the secrets of text in order, none over another, and the
// Domain attributes of cookies. The finder says where a value starts and ends;
// around a cookie it leaves the names and attributes. Of those only names that
// look like names stay, and of a cookie that is set the attributes the standard
// knows.
func findSecrets(text string) (secrets []foundSecret, domains [][2]int) {
	marks := removedRE.FindAllStringIndex(text, -1)
	headers := safetext.CookieHeaders(text)
	whole := make(map[[2]int]bool, len(headers))
	for _, h := range headers {
		whole[[2]int{h.Start, h.End}] = false
	}
	var found []foundSecret
	for _, sp := range safetext.FindSecrets(text) {
		if inMark(marks, sp.Start, sp.End) {
			continue
		}
		at := [2]int{sp.Start, sp.End}
		if _, ok := whole[at]; ok && sp.Kind == kindCookie {
			whole[at] = true // a header without any name: read part by part below
			continue
		}
		found = append(found, foundSecret{sp, []string{text[sp.Start:sp.End]}})
	}
	for _, h := range headers {
		parts, domain := cookieParts(text, h, whole[[2]int{h.Start, h.End}])
		for _, p := range parts {
			if v := text[p[0]:p[1]]; removedRE.FindString(v) != v {
				found = append(found, foundSecret{safetext.SecretSpan{Start: p[0], End: p[1], Kind: kindCookie}, []string{v}})
			}
		}
		domains = append(domains, domain...)
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].Start < found[j].Start })
	for _, f := range found {
		last := len(secrets) - 1
		if last < 0 || f.Start >= secrets[last].End {
			secrets = append(secrets, f)
			continue
		}
		secrets[last].End = max(secrets[last].End, f.End)
		secrets[last].values = append(secrets[last].values, f.values...)
		if f.Kind == kindPrivateKey {
			secrets[last].Kind = f.Kind
		}
	}
	return secrets, domains
}

// cookieParts returns what is hidden in a header: the value of each cookie, the
// whole part when its name does not look like one, and every attribute that is
// not known. nameless: the header has no name=value pair.
func cookieParts(text string, h safetext.CookieHeader, nameless bool) (parts, domains [][2]int) {
	pos := h.Start
	for i, part := range strings.SplitAfter(text[h.Start:h.End], ";") {
		from, to := pos, pos+len(strings.TrimSuffix(part, ";"))
		pos += len(part)
		for from < to && (text[from] == ' ' || text[from] == '\t') {
			from++
		}
		for to > from && strings.IndexByte(" \t\r", text[to-1]) >= 0 {
			to--
		}
		if from == to {
			continue
		}
		name, value, pair := strings.Cut(text[from:to], "=")
		switch {
		case h.Set && i > 0:
			if strings.EqualFold(name, "domain") && pair {
				domains = append(domains, [2]int{from + len(name) + 1, to})
			} else if !cookieAttribute(strings.ToLower(name), value, pair) {
				parts = append(parts, [2]int{from, to})
			}
		case nameless || !pair || !cookieNameRE.MatchString(name) || hexRunRE.MatchString(name) || idLike(name) || tokenShapeRE.MatchString(name):
			parts = append(parts, [2]int{from, to})
		case value != "":
			parts = append(parts, [2]int{from + len(name) + 1, to})
		}
	}
	return parts, domains
}

// addSecret hides what is still free of a secret. A link in front of it can
// have taken its first part.
func (m *Masker) addSecret(text string, s *spanSet, f foundSecret) {
	for a := f.Start; a < f.End; a++ {
		b := a
		for b < f.End && !s.taken[b] {
			b++
		}
		if part := text[a:b]; strings.ContainsFunc(part, func(r rune) bool { return r > 0x7f || unicode.IsLetter(r) || unicode.IsDigit(r) }) ||
			b-a == f.End-f.Start {
			s.add(a, b, func() string { return m.secretToken(f.Kind, part, f.values...) })
		}
		a = b
	}
}

func cookieAttribute(name, value string, pair bool) bool {
	switch name {
	case "secure", "httponly", "partitioned":
		return !pair
	case "samesite":
		v := strings.ToLower(value)
		return v == "lax" || v == "strict" || v == "none"
	case "priority":
		v := strings.ToLower(value)
		return v == "low" || v == "medium" || v == "high"
	case "max-age":
		return maxAgeRE.MatchString(value)
	case "expires":
		_, err := http.ParseTime(strings.ReplaceAll(value, "-", " "))
		return err == nil
	case "path":
		if !cookiePathRE.MatchString(value) || tokenShapeRE.MatchString(value) {
			return false
		}
		for _, seg := range strings.Split(value, "/") {
			if seg != "" && idLike(seg) {
				return false
			}
		}
		return true
	}
	return false
}

func (m *Masker) addCookieDomain(text string, s *spanSet, a, b int) {
	for a < b && text[a] == '.' {
		a++
	}
	if a == b || m.policy.Real {
		return
	}
	v := text[a:b]
	s.add(a, b, func() string {
		if addr, err := netip.ParseAddr(v); err == nil {
			return m.ipToken(addr)
		}
		if hostRE.FindString(v) != v {
			return m.secretToken(kindCookie, v)
		}
		return m.maskHost(v)
	})
}

// MaskPackage is MaskText for the versions of a package as the platform writes
// them: "2.2.8.1" in a version line is no address.
func (m *Masker) MaskPackage(text string) string {
	m.versions = versionLineRE.FindAllStringIndex(text, -1)
	defer func() { m.versions = nil }()
	return m.MaskText(text)
}

func (m *Masker) isVersion(a, b int) bool {
	for _, v := range m.versions {
		if v[0] <= a && b <= v[1] {
			return true
		}
	}
	return false
}

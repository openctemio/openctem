package aimask

import (
	"net/http"
	"net/netip"
	"regexp"
	"strings"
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

// inRemoved reports that a secret found at a, b is only the mark of one that was
// taken out before.
func inRemoved(text string, a, b int) bool {
	for _, ix := range removedRE.FindAllStringIndex(text, -1) {
		if ix[0] <= a && b <= ix[1] {
			return true
		}
	}
	return false
}

// addCookies masks the values of a Cookie or Set-Cookie header. The names stay,
// and of a cookie that is set the attributes the standard knows.
func (m *Masker) addCookies(text string, s *spanSet, a, b int) {
	head := strings.TrimRight(strings.ToLower(text[max(0, a-24):a]), " \t:\"'")
	set := strings.HasSuffix(head, "set-cookie")
	secret := func(from, to int) {
		if v := text[from:to]; v != "" && removedRE.FindString(v) != v {
			s.add(from, to, func() string { return m.secretToken("cookie", v) })
		}
	}
	pos := a
	for i, part := range strings.SplitAfter(text[a:b], ";") {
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
		if set && i > 0 {
			if strings.EqualFold(name, "domain") && pair {
				m.addCookieDomain(text, s, from+len(name)+1, to)
			} else if !cookieAttribute(strings.ToLower(name), value, pair) {
				secret(from, to)
			}
			continue
		}
		if !pair || !cookieNameRE.MatchString(name) || hexRunRE.MatchString(name) || idLike(name) || tokenShapeRE.MatchString(name) {
			secret(from, to)
			continue
		}
		secret(from+len(name)+1, to)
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
			return m.secretToken("cookie", v)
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

package safetext

import "strings"

// maxPlainHostLen bounds a host name with its optional port.
const maxPlainHostLen = 261

// PlainHost returns raw lower-cased when it is a bare host name (or IP
// literal) with an optional port, and "" otherwise. Anything that could carry
// more than a host (a scheme, a path, a query, user information, spaces,
// control characters, a very long value) yields "": the caller shows a host
// or nothing, never a fragment of a URL that may be a secret.
func PlainHost(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" || len(raw) > maxPlainHostLen {
		return ""
	}
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == ':', r == '[', r == ']':
		default:
			return ""
		}
	}
	return raw
}

package feedstatus

// Unreachable reports a code that says the platform could not get the feed
// from where it asked: the network, the proxy or the server's answer. Every
// other code is about what was fetched or about the setting, and fetching it
// another way would not help (or would hide a refusal).
func Unreachable(code string) bool {
	switch code {
	case CodeUnreachable, CodeProxyUnreachable, CodeProxyRefused, CodeHTTPStatus:
		return true
	}
	return false
}

// Refused reports a code of a feed that was fetched and refused by the
// checks: fetching it again at once gives the same answer.
func Refused(code string) bool { return refusedCodes[code] }

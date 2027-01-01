package httpsec

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// EnvWarning is an entry of the standard NO_PROXY variable that was not
// understood (or, for "*", turns the proxy off).
type EnvWarning struct {
	Variable string
	// Entry is the entry as written, "(hidden)" when it holds a sign-in.
	Entry  string
	Reason string
}

// Reasons of an EnvWarning.
const (
	envReasonNotUnderstood = "not understood, ignored"
	envReasonOverLimit     = "over the limit of entries, ignored"
	envReasonEverything    = "every destination is reached directly, so the proxy is not used"
)

// maxWarningEntry bounds how much of an entry a warning repeats.
const maxWarningEntry = 100

// envWarnings are the warnings of the server environment (see init).
var envWarnings []EnvWarning

// EnvironmentWarnings returns what was ignored or surprising in the server
// environment's NO_PROXY.
func EnvironmentWarnings() []EnvWarning { return slices.Clone(envWarnings) }

// readNoProxy reads the standard NO_PROXY the way other tools do. An entry
// that is not understood is skipped with a warning: the destination is then
// judged like any other, so skipping opens nothing.
func readNoProxy(variable string, entries []string) ([]string, []EnvWarning) {
	var kept []string
	var warnings []EnvWarning
	for _, e := range entries {
		use, reason := readNoProxyEntry(strings.ToLower(e))
		if use != "" && len(kept) >= MaxRouteListEntries {
			use, reason = "", envReasonOverLimit
		}
		if use != "" {
			kept = append(kept, use)
		}
		if reason != "" {
			warnings = append(warnings, EnvWarning{Variable: variable, Entry: shownEntry(e), Reason: reason})
		}
	}
	return kept, warnings
}

// readNoProxyEntry returns the entry to use ("" to skip it) and the reason of
// a warning ("" for none).
func readNoProxyEntry(e string) (string, string) {
	switch {
	case e == "*":
		return e, envReasonEverything
	case strings.Contains(e, "@") || IsAddressDashRange(e):
		return "", envReasonNotUnderstood
	}
	if cidr := wildcardRange(e); cidr != "" {
		return cidr, ""
	}
	if validStandardEntry(e) {
		return e, ""
	}
	if host, port, err := net.SplitHostPort(e); err == nil {
		n, perr := strconv.Atoi(port)
		if perr == nil && n >= 1 && n <= 65535 && !strings.Contains(host, "/") && validStandardEntry(host) {
			return e, ""
		}
	}
	return "", envReasonNotUnderstood
}

// validStandardEntry is checkNoProxyEntry, also accepting "_" in a name.
func validStandardEntry(e string) bool {
	return checkNoProxyEntry(strings.ReplaceAll(e, "_", "a")) == nil
}

var wildcardPattern = regexp.MustCompile(`^(\d{1,3})(\.\d{1,3})?(\.\d{1,3})?\.\*$`)

// wildcardRange reads "10.*", "192.168.*" and "192.168.1.*" as their ranges.
func wildcardRange(e string) string {
	if !wildcardPattern.MatchString(e) {
		return ""
	}
	octets := strings.Split(strings.TrimSuffix(e, ".*"), ".")
	bits := 8 * len(octets)
	for len(octets) < net.IPv4len {
		octets = append(octets, "0")
	}
	cidr := strings.Join(octets, ".") + "/" + strconv.Itoa(bits)
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		return ""
	}
	return cidr
}

// IsAddressDashRange says whether a reach-directly entry is an address range
// written with a dash ("10.0.0.1-10.0.0.9" or "10.0.0.1-9"), which matches
// nothing.
func IsAddressDashRange(e string) bool {
	from, to, ok := strings.Cut(e, "-")
	if !ok || net.ParseIP(from) == nil {
		return false
	}
	if net.ParseIP(to) != nil {
		return true
	}
	_, err := strconv.Atoi(to)
	return err == nil
}

func shownEntry(e string) string {
	if strings.Contains(e, "@") {
		return "(hidden)"
	}
	if r := []rune(e); len(r) > maxWarningEntry {
		return string(r[:maxWarningEntry]) + "..."
	}
	return e
}

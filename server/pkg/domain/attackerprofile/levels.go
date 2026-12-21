package attackerprofile

import "strings"

// Capability keys whose value is one level of a fixed set. Threat model
// generation ranks them (pkg/domain/threatmodel), and an unknown value would
// silently rank as the weakest level, so writes refuse it.
const (
	CapNetworkAccess   = "network_access"
	CapCredentialLevel = "credential_level"
)

var capabilityLevels = map[string][]string{
	CapNetworkAccess:   {"external", "internal", "physical"},
	CapCredentialLevel: {"none", "user", "admin"},
}

// LevelProblem names a capability key whose value is not one of its levels.
type LevelProblem struct {
	Key     string
	Allowed []string
}

// Message is the fixed text for the response; it never echoes the value sent.
func (p *LevelProblem) Message() string {
	return "capabilities." + p.Key + " must be one of: " + strings.Join(p.Allowed, ", ")
}

// CheckCapabilityLevels validates the level keys of a capabilities object and
// returns the first problem, or nil.
// A missing or empty key is allowed (no requirement). keep holds values
// already stored on the profile: an unchanged stored value is accepted even
// when it is no longer offered, so editing an older profile never fails on
// a field the person did not touch.
func CheckCapabilityLevels(caps map[string]any, keep map[string]string) *LevelProblem {
	for key, allowed := range capabilityLevels {
		raw, ok := caps[key]
		if !ok || raw == nil {
			continue
		}
		v, isString := raw.(string)
		if !isString {
			return &LevelProblem{Key: key, Allowed: allowed}
		}
		if v == "" || v == keep[key] || contains(allowed, v) {
			continue
		}
		return &LevelProblem{Key: key, Allowed: allowed}
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

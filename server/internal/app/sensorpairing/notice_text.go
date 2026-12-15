package sensorpairing

import (
	"fmt"
	"strings"
	"time"

	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// Plain-word text of the administrators' notices. The audit trail keeps the
// code-bearing sentences; the notice a person reads names the grant profile
// and the times the way the console does.

const (
	profileCollectorWords = "collector"
	profileCustomWords    = "custom"
)

var profileWordsByCode = map[string]string{
	"ai_worker":                "AI worker",
	"authenticated_scanner":    "authenticated scanner",
	"ci_runner":                "CI runner",
	sensordom.ProfileCollector: profileCollectorWords,
	sensordom.ProfileCustom:    profileCustomWords,
	"easm_external":            "external attack surface",
	"endpoint_agent":           "endpoint",
	"internal_network_scanner": "internal network scanner",
	"legacy_broad":             "legacy broad",
	"scan_connector":           "scan connector",
}

// profileWords is a grant profile ("internal-network-scanner") in words.
func profileWords(profile string) string {
	if w, ok := profileWordsByCode[strings.ReplaceAll(profile, "-", "_")]; ok {
		return w
	}
	return profileCustomWords
}

func fromWords(from string) string { return firstNonEmpty(from, "an unknown address") }

func pairedNoticeBody(name, verb, by, from, sas, fingerprint, profile string) string {
	return fmt.Sprintf("Sensor %q %s by %s from %s; fingerprint %s (%s), grant profile %s.",
		name, verb, by, fromWords(from), sas, fingerprint, profileWords(profile))
}

func enrolledNoticeBody(name, token, from, sas, fingerprint, profile string) string {
	return fmt.Sprintf("Sensor %q enrolled with token %q from %s; fingerprint %s (%s), grant profile %s.",
		name, token, fromWords(from), sas, fingerprint, profileWords(profile))
}

func waitsNoticeBody(name, token, from, sas string) string {
	return fmt.Sprintf("Sensor %q enrolled with token %q from %s; fingerprint %s. Compare it and approve under Sensors > Enrollment tokens.",
		name, token, fromWords(from), sas)
}

func tokenCreatedNoticeBody(name string, uses int, expires time.Time, approval, by string) string {
	return fmt.Sprintf("Created sensor enrollment token %q: %s, expires %s, approval %s (by %s).",
		name, notifymsg.Counted(uses, "use", "uses"), notifymsg.Time(expires), approval, by)
}

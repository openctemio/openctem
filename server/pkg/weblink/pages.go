package weblink

import "net/url"

// CI/CD (web/src/features/ci-runners/components/ci-cd-integration.tsx): the
// lists use ?view=, the setup tabs ?tab=.
const (
	CICoverage    = "/ci-cd?view=coverage"
	CIOverrides   = "/ci-cd?view=runs&overrides=1"
	CIConnections = "/ci-cd?tab=connections"
	// CIRefusals opens the list of refused CI jobs on Connections.
	CIRefusals = "/ci-cd?tab=connections&refused=1"
	CIGate     = "/ci-cd?tab=gate"
	CIFeedback = "/ci-cd?tab=feedback"
)

// CIRun is the Runs list with one run open.
func CIRun(id string) string { return "/ci-cd?view=runs&run=" + url.QueryEscape(id) }

// CIPipeline is the Pipelines list with one pipeline open.
func CIPipeline(id string) string { return "/ci-cd?pipeline=" + url.QueryEscape(id) }

// CIConnection is Connections with one CI trust configuration open.
func CIConnection(id string) string {
	return "/ci-cd?tab=connections&connection=" + url.QueryEscape(id)
}

// Exposure is the exposures list with one exposure open.
func Exposure(id string) string { return "/exposures?exposure=" + url.QueryEscape(id) }

// Sensor is the sensors list with one sensor open.
func Sensor(id string) string { return "/sensors?sensor=" + url.QueryEscape(id) }

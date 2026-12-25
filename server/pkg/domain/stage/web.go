package stage

import (
	"slices"
	"strings"
)

// webStages are the stages whose tools request web paths: a job of theirs
// keeps to the tenant's path exclusions through its web scope
// (docs/rfcs/RFC-056-web-attack-surface.md §5, RFC-055 §6.1).
var webStages = map[Key]bool{CrawlWeb: true, EnumerateWebPaths: true, VulnTemplates: true, DASTWeb: true}

// IsWebStage reports whether a stage's tools request web paths.
func IsWebStage(k Key) bool { return webStages[k] }

// OpensSites reports whether a stage's tools open the web site of a target: a
// web stage, or one that only loads its first page.
func OpensSites(k Key) bool {
	return webStages[k] || k == ProbeHTTP || k == CaptureScreenshot || k == MonitorWebContent
}

// SiteTool is OpensSites decided by the tool alone.
func SiteTool(tool string) bool {
	return slices.ContainsFunc(ForTool(tool), func(s Stage) bool { return OpensSites(s.Key) })
}

// KeepsToSite reports whether a tool asks only the scheme, host and port of the
// site it was given: it follows no redirect and no link. Every other tool that
// opens sites may ask another site of the same host.
func KeepsToSite(tool string) bool {
	return strings.EqualFold(strings.TrimSpace(tool), toolWebguess)
}

// redirectSettings is the setting of a tool that opens sites without a web
// scope and can be told to follow no redirect (sensor v0.11.0 and later).
var redirectSettings = map[string]string{HTTPProbeTool: "follow_redirects"}

// HTTPProbeTool is the platform's own tool of the stages that load only the
// first page of a site or a listed URL.
const HTTPProbeTool = "httpx"

// RedirectSetting is the config key that says whether a tool follows
// redirects, "" when it has none.
func RedirectSetting(tool string) string {
	return redirectSettings[strings.ToLower(strings.TrimSpace(tool))]
}

// WebTool reports whether a tool implements a web stage. It is decided by
// the tool alone, so a web tool in a step outside the stage catalog (a
// quick scan, a step without a stage) is still one.
func WebTool(tool string) bool {
	for _, s := range ForTool(tool) {
		if webStages[s.Key] {
			return true
		}
	}
	return false
}

// WebCapability reports whether a capability word names a web stage: a
// stage key, its versioned id ("vuln.templates@1") or a pre-catalog word
// that names one stage ("crawler").
func WebCapability(word string) bool {
	word, _, _ = strings.Cut(strings.TrimSpace(word), "@")
	s, ok := ForWord(word)
	return ok && webStages[s.Key]
}

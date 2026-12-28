package scope

// URL exclusions for the tools that open a site by themselves (crawler,
// template scanner, HTTP probe): a whole excluded site is not handed to them,
// an excluded path of a site travels as a deny path of the job's web scope.

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// WebTargets is a target list for a tool that opens web sites.
type WebTargets struct {
	// Targets is the list without the excluded sites, in order. A host of
	// which one scheme is excluded is there as the URL of the other.
	Targets []string
	// LeftOut are the excluded sites, each with its exclusion.
	LeftOut []WebLeftOut
	// Shared are the path and URL exclusions whose path is denied to a whole
	// job although they name only some of the targets.
	Shared []WebSharedDeny
	// PathHosts are the Targets whose host has an excluded path.
	PathHosts []string
}

// WebLeftOut is a site a list does not hold. Target is as given; Whole says
// nothing of it is left.
type WebLeftOut struct {
	Target string
	Site   string
	Whole  bool
	Rule   scopedom.RuleRef
	// Hint says why an exclusion that does not name the site leaves it out,
	// and what to write instead ("" when it names the site).
	Hint string
}

// WebSharedDeny is a path no host of a job is asked for.
type WebSharedDeny struct {
	Path string
	Rule scopedom.RuleRef
}

// WebTargets applies the tenant's URL exclusions of whole sites to the targets
// of tool ("" for the web tools of a workflow). A tool that keeps to the site it
// was given loses only the scheme and port of the exclusion; any other tool is
// not given the host at all. A failed lookup is an error: the caller does not
// dispatch.
func (s *Service) WebTargets(ctx context.Context, tenantID shared.ID, tool string, targets []string) (*WebTargets, error) {
	exclusions, err := s.effectiveExclusions(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list active scope exclusions: %w", err)
	}
	out := &WebTargets{Targets: make([]string, 0, len(targets))}
	hosts := make([]scopedom.WebHost, 0, len(targets))
	hostTargets := make([]string, 0, len(targets))
	rules := siteRulesFor(tool, exclusions)
	for _, t := range targets {
		kept, left := rules.webTarget(t)
		out.LeftOut = append(out.LeftOut, left...)
		if kept == "" {
			continue
		}
		out.Targets = append(out.Targets, kept)
		if h := hostOfTarget(kept); h != "" {
			hosts = append(hosts, scopedom.ParseWebHost(h))
			hostTargets = append(hostTargets, kept)
		}
	}
	now := time.Now()
	hasPath := make([]bool, len(hosts))
	for _, e := range exclusions {
		named := 0
		path := ""
		for i, h := range hosts {
			if p, ok := denyPathOn(e, h, now); ok {
				path = p
				named++
				hasPath[i] = true
			}
		}
		if named > 0 && named < len(hosts) {
			out.Shared = append(out.Shared, WebSharedDeny{Path: path, Rule: exclusionRef(e)})
		}
	}
	for i, t := range hostTargets {
		if hasPath[i] || rules.neverAsked(hosts[i]) {
			out.PathHosts = append(out.PathHosts, t)
		}
	}
	return out, nil
}

// denyPathOn is the path a path or URL exclusion denies on host.
func denyPathOn(e *scopedom.Exclusion, host scopedom.WebHost, now time.Time) (string, bool) {
	if web := e.Web(); e.ExclusionType() == scopedom.ExclusionTypePath && web != nil {
		blocked := web.BlockedMethods(now)
		reads := slices.ContainsFunc(readMethods, func(m string) bool { return slices.Contains(blocked, m) })
		return web.PathPrefix, reads && scopedom.HostPatternMatches(e.HostPattern(), host.String())
	}
	return e.WebDenyPathOn(host)
}

// siteRules are the exclusions a tool's targets are compared with.
type siteRules struct {
	exclusions []*scopedom.Exclusion
	// sites are those of a whole site, for a tool that may ask another site of
	// the host it was given; nil for a tool that keeps to its site.
	sites []*scopedom.Exclusion
	// unasked are, for a tool that asks only probePaths and the path it was
	// given, the exclusions without a fixed start that cover none of
	// probePaths. They are in neither list above; the tool keeps their host and
	// follows no redirect on it.
	unasked []*scopedom.Exclusion
	// all are the exclusions as loaded.
	all []*scopedom.Exclusion
}

// probePaths are the paths an HTTP probe asks for besides the one of its target.
// The icon may also be where the page says.
var probePaths = []string{"/", "/favicon.ico"}

func siteRulesFor(tool string, exclusions []*scopedom.Exclusion) siteRules {
	r := siteRules{exclusions: exclusions, all: exclusions}
	if stage.KeepsToSite(tool) {
		return r
	}
	r.sites = scopedom.SiteExclusions(exclusions)
	if stage.RedirectSetting(tool) == "" {
		return r
	}
	asked := func(e *scopedom.Exclusion) bool { return e.MayCoverPath(probePaths...) }
	r.unasked = slices.DeleteFunc(slices.Clone(r.sites), asked)
	if len(r.unasked) > 0 {
		unasked := func(e *scopedom.Exclusion) bool { return slices.Contains(r.unasked, e) }
		r.sites = slices.DeleteFunc(slices.Clone(r.sites), unasked)
		r.exclusions = slices.DeleteFunc(slices.Clone(exclusions), unasked)
	}
	return r
}

// neverAsked reports whether an exclusion on host covers only paths the tool
// does not ask for by itself.
func (r siteRules) neverAsked(host scopedom.WebHost) bool {
	return scopedom.PartOfHost(r.unasked, host) != nil
}

// forTarget is r with the exclusions that cover the path of t itself.
func (r siteRules) forTarget(t string) siteRules {
	path := scopedom.TargetPath(t)
	if len(r.unasked) == 0 || path == "" || path == "/" {
		return r
	}
	for _, e := range r.unasked {
		if e.MayCoverPath(path) {
			r.exclusions = append(slices.Clip(r.exclusions), e)
			r.sites = append(slices.Clip(r.sites), e)
		}
	}
	return r
}

// webTarget is t without its excluded sites ("" when none is left).
func (r siteRules) webTarget(t string) (kept string, left []WebLeftOut) {
	r = r.forTarget(t)
	kept, left = webTarget(r.exclusions, t)
	if kept == "" || len(r.sites) == 0 {
		return kept, left
	}
	open := scopedom.WebSites(kept)
	if len(open) == 0 {
		return kept, left
	}
	by := scopedom.PartOfHost(r.sites, scopedom.ParseWebHost(open[0].Host))
	if by == nil {
		return kept, left
	}
	ref := exclusionRef(by)
	ref.OtherSite = true
	return "", []WebLeftOut{{Target: t, Site: open[0].String(), Whole: true, Rule: ref}}
}

// webTarget is t without the sites that are excluded themselves.
func webTarget(exclusions []*scopedom.Exclusion, t string) (kept string, left []WebLeftOut) {
	sites := scopedom.WebSites(t)
	var open []scopedom.WebSite
	for _, site := range sites {
		by := scopedom.SiteExclusion(exclusions, site)
		if by == nil {
			open = append(open, site)
			continue
		}
		out := WebLeftOut{Target: t, Site: site.String(), Rule: exclusionRef(by)}
		if by.NamesNoPath(site) {
			out.Hint = fmt.Sprintf("the exclusion %s does not say how the path starts, and web tools can only keep out of a path with a fixed start, "+
				"so they leave out the whole site (an HTTP probe keeps it when it never asks for such a path); to keep the rest of the site, write the start of the path, for example %s/files/*",
				out.Rule.Pattern, out.Site)
		}
		left = append(left, out)
	}
	switch {
	case len(left) == 0:
		return t, nil
	case len(open) == 0 || !bareHost(t):
		// A host:port is one service: it is left out when the exclusion
		// names it with either scheme.
		left = left[:1]
		left[0].Whole = true
		return "", left
	}
	return open[0].String(), left
}

func bareHost(t string) bool {
	t = strings.Trim(strings.TrimSpace(t), "[]")
	if _, err := netip.ParseAddr(t); err == nil {
		return true
	}
	return !strings.Contains(t, ":")
}

func exclusionRef(e *scopedom.Exclusion) scopedom.RuleRef {
	return scopedom.RuleRef{Kind: scopedom.RuleExclusion, ID: e.ID().String(), Pattern: e.Pattern()}
}

// refuseExcludedSites refuses a web job that still names an excluded site: the
// planners leave those out (WebTargets), and a web scope cannot say it.
func refuseExcludedSites(rules siteRules, targets []string) error {
	for _, t := range targets {
		// Scans give no range to these tools (stage.AcceptsKind); a job
		// created directly may.
		if rg, ok := ipset.Parse(t); ok && rg.Lo != rg.Hi &&
			slices.ContainsFunc(rules.all, func(e *scopedom.Exclusion) bool { return e.WebHostIn(rg) }) {
			return shared.NewDomainError(scanrundom.FailureTargetRefused,
				fmt.Sprintf("%s is a range, and part of a web site on one of its addresses is excluded; name the addresses to scan instead", t), shared.ErrValidation)
		}
		if _, left := rules.webTarget(t); len(left) > 0 {
			if left[0].Rule.OtherSite {
				// Who reads a refusal is not known here.
				return shared.NewDomainError(scanrundom.FailureTargetRefused,
					fmt.Sprintf("%s is left out: %s", left[0].Site, left[0].Rule.ResolvedText()), shared.ErrValidation)
			}
			text := fmt.Sprintf("%s is out of scope by the exclusion %q; remove it from the targets or change the exclusion", left[0].Site, left[0].Rule.Pattern)
			if left[0].Hint != "" {
				text = fmt.Sprintf("%s is left out: %s", left[0].Site, left[0].Hint)
			}
			return shared.NewDomainError(scanrundom.FailureTargetRefused, text, shared.ErrValidation)
		}
	}
	return nil
}

// CheckSiteJob refuses a job of a tool that opens sites without a web scope when
// it names a site the tool must not be given, and says whether a target's host
// has an excluded path. A failed lookup is an error.
func (s *Service) CheckSiteJob(ctx context.Context, tenantID shared.ID, tool string, targets []string) (pathExcluded bool, err error) {
	exclusions, err := s.effectiveExclusions(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("list active scope exclusions: %w", err)
	}
	rules := siteRulesFor(tool, exclusions)
	if err := refuseExcludedSites(rules, targets); err != nil {
		return false, err
	}
	now := time.Now()
	for _, t := range targets {
		h := hostOfTarget(t)
		if h == "" {
			continue
		}
		host := scopedom.ParseWebHost(h)
		if rules.neverAsked(host) || slices.ContainsFunc(exclusions, func(e *scopedom.Exclusion) bool { _, ok := denyPathOn(e, host, now); return ok }) {
			return true, nil
		}
	}
	return false, nil
}

// denyURL adds the path of a URL exclusion on one of hosts.
func (w *WebScope) denyURL(e *scopedom.Exclusion, hosts []string) {
	for _, h := range hosts {
		if path, ok := e.WebDenyPath(h); ok {
			w.addDeny(path)
			w.addRule(e)
			return
		}
	}
}

// addRule names an exclusion of the scope.
func (w *WebScope) addRule(e *scopedom.Exclusion) {
	if !slices.Contains(w.Rules, e.Pattern()) {
		w.Rules = append(w.Rules, e.Pattern())
	}
}

// ruleText names the scope's exclusions in a refusal, at most three.
func (w *WebScope) ruleText() string {
	if len(w.Rules) == 0 {
		return "a web scope"
	}
	names := make([]string, 0, 3)
	for _, r := range w.Rules[:min(len(w.Rules), 3)] {
		names = append(names, fmt.Sprintf("%q", r))
	}
	text := "the exclusion " + strings.Join(names, ", ")
	if n := len(w.Rules) - len(names); n > 0 {
		text += fmt.Sprintf(" and %d more", n)
	}
	return text
}

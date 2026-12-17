package rulesuggest

// Suggestions for the organization's own detection (content) rules
// (server/docs/architecture/rule-suggestions.md): sensitive-information
// rules that flag the organization's internal host names when a web page
// shows them.

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/contentrule"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// KindContentRule is the organization's detection rules.
const KindContentRule Kind = "content-rule"

// ContentStore reads the internal domain suffixes of the organization's
// assets, within the caller's data scope.
type ContentStore interface {
	// InternalDomainSuffixes returns the parent domains (three labels or
	// more) of live domain assets in the internal scope, most names first.
	InternalDomainSuffixes(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]Count, error)
}

// ContentRuleLister lists the organization's detection rules.
type ContentRuleLister interface {
	List(ctx context.Context, tenantID shared.ID) ([]*contentrule.StoredRule, error)
}

// SetContentKinds wires the detection rule kind; a nil reader answers with
// an error.
func (s *Service) SetContentKinds(store ContentStore, rules ContentRuleLister) {
	s.content, s.contentRules = store, rules
}

// ContentRuleDraft is the new-detection-rule form: its kind and the rule.
type ContentRuleDraft struct {
	Kind string           `json:"kind" enums:"secret-rules"`
	Rule contentrule.Rule `json:"rule"`
}

// internalTLDs are names that never resolve on the internet: a page that
// shows one leaks an internal host.
var internalTLDs = []string{"internal", "corp", "local", "lan", "intranet"}

var suffixPattern = regexp.MustCompile(`^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$`)

// internalHostRule flags host names under any of the suffixes in a page
// body or script.
func internalHostRule(id, name string, suffixes []string) contentrule.Rule {
	alts := make([]string, 0, len(suffixes))
	keywords := make([]string, 0, len(suffixes))
	for _, s := range suffixes {
		alts = append(alts, regexp.QuoteMeta(s))
		keywords = append(keywords, "."+s)
	}
	pattern := `(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:` + strings.Join(alts, "|") + `)\b`
	m := func(loc contentrule.Location) contentrule.Matcher {
		return contentrule.Matcher{Location: loc, Keywords: keywords, Pattern: pattern}
	}
	return contentrule.Rule{ID: id, Name: name, Matchers: []contentrule.Matcher{m(contentrule.LocBody), m(contentrule.LocScript)},
		Secret: &contentrule.Secret{Category: contentrule.CategoryInternalHost, Severity: "low"}}
}

// ruleSlug turns a domain into a rule id part ("corp.example.com" ->
// "corp-example-com").
func ruleSlug(s string) string {
	return strings.Trim(strings.NewReplacer(".", "-", "_", "-").Replace(strings.ToLower(s)), "-")
}

func (s *Service) contentRule(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.content == nil || s.contentRules == nil {
		return nil, errKindNotWired
	}
	rules, err := s.contentRules.List(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	// Covered: a secret rule of the organization already keys on the name.
	keyed := map[string]bool{}
	ids := map[string]bool{}
	for _, r := range rules {
		ids[r.Rule.ID] = true
		if r.Kind != contentrule.KindSecret {
			continue
		}
		for _, m := range r.Rule.Matchers {
			for _, k := range m.Keywords {
				keyed[strings.TrimPrefix(strings.ToLower(k), ".")] = true
			}
		}
	}
	draft := func(id, name string, suffixes []string) ContentRuleDraft {
		return ContentRuleDraft{Kind: string(contentrule.KindSecret), Rule: internalHostRule(id, name, suffixes)}
	}
	var out []Suggestion
	if req.WithData {
		suffixes, err := s.content.InternalDomainSuffixes(ctx, tenantID, req.Scope, maxDataRows)
		if err != nil {
			return nil, err
		}
		for _, c := range suffixes {
			suffix := strings.ToLower(c.Value)
			if len(out) == 4 || !suffixPattern.MatchString(suffix) || keyed[suffix] ||
				slices.Contains(internalTLDs, suffix[strings.LastIndex(suffix, ".")+1:]) {
				continue
			}
			id := truncate("internal-host-"+ruleSlug(suffix), contentrule.MaxRuleIDLen)
			if ids[id] {
				continue
			}
			out = append(out, Suggestion{ID: "data.internalHost." + suffix, Source: SourceData, Tighten: true,
				Text: "contentRule.internalHost", Params: map[string]string{"domain": suffix, paramCount: n(c.N)},
				Rule: draft(id, "Internal host names under "+suffix, []string{suffix})})
		}
	}
	missing := slices.DeleteFunc(slices.Clone(internalTLDs), func(t string) bool { return keyed[t] })
	if len(missing) > 0 && !ids["internal-host-names"] {
		out = append(out, Suggestion{ID: "template.internalTLDs", Source: SourceTemplate, Tighten: true,
			Text: "contentRule.internalTLDs", Params: map[string]string{"names": "." + strings.Join(missing, ", .")},
			Rule: draft("internal-host-names", "Internal host names", missing)})
	}
	return out, nil
}

package templatefact

// Same-check families (docs/architecture/deduplication.md, "Same issue
// across tools"): templates that test the same thing at the same place,
// such as two templates that both request /robots.txt and match the same
// answer. Their findings at one URL are linked as one issue (issue link
// rule dast_same_check): each finding keeps its own history, the group is
// shown and counted once.
//
// A family is curated content, never inferred: two templates join a family
// only when they request the same path and match the same fact. A family
// only links, it never merges, so removing a template from a family later
// releases the links and loses nothing.

import (
	"fmt"
	"strings"
)

// Limits of the families of one map.
const (
	MaxFamilies        = 500
	MaxFamilyTemplates = 20
	minFamilyTemplates = 2
)

// Family is a set of templates that test the same thing.
type Family struct {
	ID string `yaml:"id"`
	// Reason says why the templates test the same thing (required: a
	// reviewer must have compared them).
	Reason    string   `yaml:"reason"`
	Templates []string `yaml:"templates"`
}

// Validate checks a family.
func (f *Family) Validate() error {
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }
	if !entryIDPattern.MatchString(f.ID) {
		add("id must be 2-64 of a-z 0-9 . _ - and start with a letter or digit")
	}
	if strings.TrimSpace(f.Reason) == "" || !cleanText(f.Reason, MaxReasonLen) {
		add("reason is required: one line of at most %d bytes", MaxReasonLen)
	}
	if len(f.Templates) < minFamilyTemplates || len(f.Templates) > MaxFamilyTemplates {
		add("a family names %d to %d templates", minFamilyTemplates, MaxFamilyTemplates)
	}
	seen := map[string]bool{}
	for _, t := range f.Templates {
		if !templatePattern.MatchString(t) {
			add("template %q is not a template id", t)
		}
		if seen[t] {
			add("template %q appears twice", t)
		}
		seen[t] = true
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalid, strings.Join(errs, "; "))
	}
	return nil
}

// addFamilies indexes the families: a family id or a template that appears
// twice is refused (a template in two families would link unrelated
// checks through it).
func (m *Map) addFamilies(families []Family) error {
	if len(families) == 0 {
		return nil
	}
	if len(families) > MaxFamilies {
		return fmt.Errorf("%w: more than %d families", ErrInvalid, MaxFamilies)
	}
	m.family = make(map[string]string, len(families)*2)
	ids := map[string]bool{}
	for i := range families {
		f := families[i]
		if err := f.Validate(); err != nil {
			return fmt.Errorf("family %s: %w", f.ID, err)
		}
		// A family's id is its curated name (a slug of the pack), not a
		// record id.
		name := f.ID
		if ids[name] {
			return fmt.Errorf("%w: family %q appears twice", ErrInvalid, name)
		}
		ids[name] = true
		for _, t := range f.Templates {
			if prev, dup := m.family[t]; dup {
				return fmt.Errorf("%w: template %q is in families %q and %q", ErrInvalid, t, prev, name)
			}
			m.family[t] = name
		}
	}
	m.nfam = len(families)
	return nil
}

// Family returns the same-check family of a template id, "" when it has
// none. Nil-safe.
func (m *Map) Family(templateID string) string {
	if m == nil || m.family == nil {
		return ""
	}
	return m.family[strings.TrimSpace(templateID)]
}

// Families is the number of same-check families. Nil-safe.
func (m *Map) Families() int {
	if m == nil {
		return 0
	}
	return m.nfam
}

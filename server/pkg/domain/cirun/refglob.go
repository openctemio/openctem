package cirun

import (
	"fmt"
	"path"
	"strings"
)

// Patterns for refs (the trust configuration's refs rule, the ref part of
// workflow_refs) and repository paths are slash-separated globs:
//
//   - a part "**" matches zero or more whole parts, anywhere in the pattern
//     and any number of times: "feature/**" admits everything below
//     "feature/" (but not "feature" itself), "**/hotfix-*" admits "hotfix-1"
//     and "a/b/hotfix-2", "team/*/feature/**" admits "team/core/feature/a/b";
//   - any other part matches exactly one part, with the semantics of
//     path.Match ("*", "?", "[a-z]"), and never crosses a slash;
//   - a pattern without wildcards matches the whole value only.
//
// web/src/features/ci-runners/lib/ref-rules.ts mirrors this; both are tested
// against testdata/ref-rules.json.

// Limits on a ref pattern.
const (
	maxRefPatternLen = 200
	maxRefPatternSeg = 32
)

// globMatch matches a slash-separated value against a pattern. It is
// iterative (one backtrack point), so a pattern with many "**" parts cannot
// blow up.
func globMatch(pattern, value string) bool {
	pp := strings.Split(pattern, "/")
	// A trailing "**" after a prefix stands for at least one part: "feature/**"
	// is what lies below "feature/", not "feature" itself.
	if n := len(pp); n > 1 && pp[n-1] == "**" {
		pp = append(pp[:n-1], "*", "**")
	}
	vv := strings.Split(value, "/")
	p, v := 0, 0
	star, mark := -1, 0
	for v < len(vv) {
		switch {
		case p < len(pp) && pp[p] == "**":
			star, mark = p, v
			p++
		case p < len(pp) && segMatch(pp[p], vv[v]):
			p++
			v++
		case star >= 0:
			mark++
			p, v = star+1, mark
		default:
			return false
		}
	}
	for p < len(pp) && pp[p] == "**" {
		p++
	}
	return p == len(pp)
}

func segMatch(pattern, seg string) bool {
	ok, err := path.Match(pattern, seg)
	return err == nil && ok
}

// validateGlob refuses a pattern globMatch could not read as written.
func validateGlob(p string) error {
	if len(p) > maxRefPatternLen {
		return fmt.Errorf("is longer than %d characters", maxRefPatternLen)
	}
	parts := strings.Split(p, "/")
	if len(parts) > maxRefPatternSeg {
		return fmt.Errorf("has more than %d parts", maxRefPatternSeg)
	}
	for _, s := range parts {
		switch {
		case s == "":
			return fmt.Errorf("has an empty part")
		case s != "**" && strings.Contains(s, "**"):
			return fmt.Errorf("may use ** only as a whole part (feature/**), not mixed with other text")
		}
		if _, err := path.Match(s, ""); err != nil {
			return fmt.Errorf("is not a valid pattern")
		}
	}
	return nil
}

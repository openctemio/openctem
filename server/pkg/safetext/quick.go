package safetext

import (
	"regexp"
	"strings"
)

// Most rules of find are regular expressions, and reading a whole page with each
// of them is slow. Each rule therefore reads only the pieces of a text that can
// hold one of its matches:
//
//   - a match has one of the rule's words or starts in it, and
//   - a match is made of the rule's characters only, so it never goes beyond the
//     piece between two other characters. No letter, digit or "_" is such an
//     other character, so a word begins and ends in a piece as in the text.
//
// The result is the one of the rule on the whole text (TestFind_AsOnTheWholeText).
// Private keys and the values beside a name (findAssigned) are read apart.

// rule is one regular expression with what its matches are made of.
type rule struct {
	re     *regexp.Regexp
	kind   string
	group  int
	words  []string // lower case letters; found in any case
	starts []string // found as written
	needs  string   // one of these characters stands behind the word
	chars  *[256]bool
}

const (
	letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
	spaces  = " \t\n\f\r"
)

func charSet(chars string) *[256]bool {
	var t [256]bool
	for _, b := range []byte(chars) {
		t[b] = true
	}
	return &t
}

// allBut is every byte but these, all bytes of the characters outside ASCII too.
func allBut(chars string) *[256]bool {
	t := charSet(chars)
	for b := range t {
		t[b] = !t[b]
	}
	return t
}

// The places of the rules whose matches find reads in its own way.
const (
	ruleCookie = iota
	ruleBearer
	ruleLink
	ruleShapes // and all behind it
)

var secretRules = func() []rule {
	token := charSet(letters + "-.")
	shape := func(re *regexp.Regexp, kind string, starts ...string) rule {
		return rule{re: re, kind: kind, starts: starts, chars: token}
	}
	return []rule{
		ruleCookie: {re: cookieHeadRE, kind: kindCookie, words: []string{"cookie"}, needs: ":", chars: charSet(letters + `-\"':` + " \t")},
		ruleBearer: {re: bearerRE, kind: kindAuthorization, group: 2, words: []string{kindAuthorization, "bearer"}, chars: charSet(letters + `"':=-.~+/[]` + spaces)},
		ruleLink:   {re: linkUserRE, kind: kindCredential, starts: []string{":/", `:\/`}, needs: "@", chars: allBut(`?#"'<>` + spaces)},
		ruleShapes: shape(secretShapes[0], shapeKinds[0], "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA"),
		shape(secretShapes[1], shapeKinds[1], "eyJ"),
		shape(secretShapes[2], shapeKinds[2], "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
		shape(secretShapes[3], shapeKinds[3], "github_pat_"),
		shape(secretShapes[4], shapeKinds[4], "xox"),
		shape(secretShapes[5], shapeKinds[5], "xapp-"),
		shape(secretShapes[6], shapeKinds[6], "AIza"),
		shape(secretShapes[7], shapeKinds[7], "ya29."),
	}
}()

// trigger is a word or start that makes a rule read the piece around it.
type trigger struct {
	text    string
	anyCase bool
	rule    int
}

// finder reads a text once and runs each rule where a trigger of it stands.
type finder struct {
	rules []rule
	by    [256][]trigger // by the first byte
	look  [256]bool      // the bytes that need a look
}

var secretFinder = newFinder(secretRules)

func newFinder(rules []rule) *finder {
	f := &finder{rules: rules}
	add := func(b byte, t trigger) {
		f.by[b] = append(f.by[b], t)
		f.look[b] = true
	}
	for i, r := range rules {
		for _, w := range r.words {
			add(w[0], trigger{w, true, i})
			add(w[0]-'a'+'A', trigger{w, true, i})
		}
		for _, s := range r.starts {
			add(s[0], trigger{s, false, i})
		}
	}
	for b := range f.look {
		if b >= 0x7f || b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			f.look[b] = true
		}
	}
	return f
}

// find returns the matches of each rule in text, in order. mayHide reports
// whether text can hold a character nobody sees.
func (f *finder) find(text string) (found [][][]int, mayHide bool) {
	var done []int // by rule: up to here the text was read
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !f.look[c] {
			continue
		}
		if c >= 0x7f || c < 0x20 {
			mayHide = true
			// Two letters outside ASCII count as "s" and "k" in any case: they
			// stand in a word that no trigger knows.
			if strings.HasPrefix(text[i:], "\u017f") || strings.HasPrefix(text[i:], "\u212a") {
				return f.findAll(text), true
			}
			continue
		}
		for _, t := range f.by[c] {
			if len(done) > 0 && i < done[t.rule] || !t.at(text[i:]) {
				continue
			}
			if done == nil {
				done, found = make([]int, len(f.rules)), make([][][]int, len(f.rules))
			}
			r := &f.rules[t.rule]
			from, to := i, i+len(t.text)
			for from > 0 && r.chars[text[from-1]] {
				from--
			}
			for to < len(text) && r.chars[text[to]] {
				to++
			}
			done[t.rule] = to
			if r.needs != "" && !strings.ContainsAny(text[i:to], r.needs) {
				continue
			}
			for _, m := range r.re.FindAllStringSubmatchIndex(text[from:to], -1) {
				for k := range m {
					if m[k] >= 0 {
						m[k] += from
					}
				}
				found[t.rule] = append(found[t.rule], m)
			}
		}
	}
	return found, mayHide
}

// findAll runs each rule on the whole text.
func (f *finder) findAll(text string) [][][]int {
	found := make([][][]int, len(f.rules))
	for i, r := range f.rules {
		found[i] = r.re.FindAllStringSubmatchIndex(text, -1)
	}
	return found
}

// at reports whether text begins with the trigger.
func (t trigger) at(text string) bool {
	if !t.anyCase {
		return strings.HasPrefix(text, t.text)
	}
	if len(text) < len(t.text) {
		return false
	}
	for i := range len(t.text) {
		if text[i]|0x20 != t.text[i] {
			return false
		}
	}
	return true
}

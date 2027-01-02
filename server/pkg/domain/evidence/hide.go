package evidence

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// noValuePlaceholder stands for a value that is hidden without being kept:
// nobody can reveal it.
const noValuePlaceholder = placeholderPrefix + "redacted#0»"

// nextPart is where something new begins behind an unquoted value: the next
// parameter of an address, field of a form or a connection text, or a page
// element. The shared finder reads such a value up to the next space; here what
// follows is often the proof.
var nextPart = regexp.MustCompile(`[&#;,][A-Za-z0-9_.\-\[\]%]{1,64}[=:]|</?[A-Za-z]`)

// part is one secret value of a text: text[start:end].
type part struct {
	start, end int
	kind       string
}

// secretParts are the values the shared finder (safetext.FindReceived) sees in
// s, in order. A placeholder in s is no secret, but what stands beside it in the
// same value is.
func secretParts(s string) []part {
	plain, held := s, [][]int(nil)
	if strings.Contains(s, placeholderPrefix) {
		held = placeholderPattern.FindAllStringIndex(s, -1)
		// The same length, so the places stay; one word, so a value stays whole.
		plain = placeholderPattern.ReplaceAllStringFunc(s, func(p string) string { return strings.Repeat("x", len(p)) })
	}
	var out []part
	for _, sp := range safetext.FindReceived(plain) {
		for _, p := range ownValues(plain, sp) {
			out = append(out, beside(s, p, held)...)
		}
	}
	return out
}

// ownValues ends an unquoted value where the next part begins and looks for
// secrets in the parts behind it.
func ownValues(s string, sp safetext.SecretSpan) []part {
	whole := part{sp.Start, sp.End, storedKind(sp.Kind)}
	if sp.Kind != "credential" || sp.Start > 0 && strings.IndexByte(`"'/`, s[sp.Start-1]) >= 0 ||
		sp.End < len(s) && s[sp.End] == '@' || // in quotes, or the user or password of a link
		strings.ContainsAny(s[sp.Start:sp.End], `"'`) { // more than one value, hidden as one
		return []part{whole}
	}
	cuts := nextPart.FindAllStringIndex(s[sp.Start:sp.End], -1)
	if len(cuts) == 0 {
		return []part{whole}
	}
	out := []part{{sp.Start, sp.Start + cuts[0][0], whole.kind}}
	for i, c := range cuts {
		from, to := sp.Start+c[0], sp.End
		if i+1 < len(cuts) {
			to = sp.Start + cuts[i+1][0]
		}
		for _, in := range safetext.FindReceived(s[from:to]) {
			out = append(out, part{from + in.Start, from + in.End, storedKind(in.Kind)})
		}
	}
	return out
}

// beside returns what is left of p without the placeholders in held, trimmed.
func beside(s string, p part, held [][]int) []part {
	var out []part
	add := func(from, to int) {
		v := s[from:to]
		from += len(v) - len(strings.TrimLeftFunc(v, unicode.IsSpace))
		v = strings.TrimSpace(v)
		if saysSomething(v) {
			out = append(out, part{from, from + len(v), p.kind})
		}
	}
	from := p.start
	i, _ := slices.BinarySearchFunc(held, p.start, func(h []int, at int) int { return h[1] - at })
	for ; i < len(held) && held[i][0] < p.end; i++ {
		if held[i][0] > from {
			add(from, held[i][0])
		}
		from = max(from, min(held[i][1], p.end))
	}
	if from < p.end {
		add(from, p.end)
	}
	return out
}

// saysSomething: v is more than marks, a word that stands for no value, or a
// mask of the tool.
func saysSomething(v string) bool {
	word := strings.Trim(v, ",;:.()[]{}<>\"'\\")
	switch strings.ToLower(word) {
	case "null", "true", "false", "none", "undefined":
		return false
	}
	return !alreadyMasked(v) && !alreadyMasked(word) && strings.ContainsFunc(word, func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	})
}

// The kinds in a placeholder that more than one rule gives.
const (
	kindAPIKey        = "api_key"
	kindAuthorization = "authorization"
	kindCookie        = "cookie"
	kindToken         = "token"
)

// storedKind is the kind in a placeholder for a kind of the shared finder.
func storedKind(kind string) string {
	switch kind {
	case "aws_access_key":
		return "aws_key"
	case "google_api_key":
		return kindAPIKey
	case "private_key", "jwt", kindCookie, kindAuthorization:
		return kind
	}
	return kindToken
}

// ShownText is a stored text as it may be shown. Only for the answer: the
// stored text stays as it is.
func ShownText(s string) string {
	it := Item{Kind: KindRawText, Text: s}
	hideRest(&it)
	return it.Text
}

// hiddenRun is one or more placeholders with nothing but space between them.
var hiddenRun = regexp.MustCompile(`«secret:[a-z_]{1,32}#[0-9]{1,4}»(?:\s*«secret:[a-z_]{1,32}#[0-9]{1,4}»)*`)

// CompareText is s for comparing two stored texts that were masked by different
// versions of the masking: hidden the same way, with one mark for every hidden
// value. Never for showing or storing.
func CompareText(s string) string {
	return hiddenRun.ReplaceAllString(ShownText(s), "«»")
}

// Shown is a stored item as it may be shown: a secret that was not taken out
// when it was stored is hidden, without a way to reveal it. It returns a copy.
// The lines of a file are code and have a masker of their own (codesecret).
func Shown(it Item) Item {
	it = copied(it)
	hideRest(&it)
	return it
}

// copied is it with its own copy of everything that hiding changes.
func copied(it Item) Item {
	it.Extracted = slices.Clone(it.Extracted)
	it.Match = slices.Clone(it.Match)
	for i, m := range it.Match {
		if m.Start != nil && m.End != nil {
			start, end := *m.Start, *m.End
			it.Match[i].Start, it.Match[i].End = &start, &end
		}
	}
	if it.File != nil {
		f := *it.File
		it.File = &f
	}
	if it.HTTP != nil {
		h := *it.HTTP
		if h.Request != nil {
			q := *h.Request
			q.Headers = slices.Clone(q.Headers)
			h.Request = &q
		}
		if h.Response != nil {
			r := *h.Response
			r.Headers = slices.Clone(r.Headers)
			h.Response = &r
		}
		it.HTTP = &h
	}
	return it
}

// credentialRule is the name of a check that looks for credentials.
var credentialRule = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:tokens?|secrets?|passwords?|passwd|pwd|passphrase|credentials?|creds|` +
	`(?:api|access|private|secret|auth|account|master|signing|encryption|ssh|rsa|service)?[-_ ]?keys?)(?:$|[^a-z])`)

// plainValue is a value that is no credential whatever the check is called: an
// address, a path or a version.
var plainValue = regexp.MustCompile(`^(?:https?://\S*|/\S*|v?\d+(?:\.\d+)+)$`)

// Shown is the item of r as it may be shown (see Shown). What a check for
// credentials extracted is a credential, also when nothing beside it says so.
func (r Record) Shown() Item {
	it := copied(r.Item)
	about := credentialRule.MatchString(r.RuleID) || credentialRule.MatchString(it.Label)
	for _, m := range it.Match {
		about = about || credentialRule.MatchString(m.Matcher)
	}
	if about {
		hideExtracted(&it)
	}
	hideRest(&it)
	return it
}

// hideExtracted hides the extracted values that stand alone, there and
// wherever else in the item they are.
func hideExtracted(it *Item) {
	var found []string
	for i, x := range it.Extracted {
		v := strings.TrimSpace(x)
		if !saysSomething(v) || strings.Contains(v, placeholderPrefix) || plainValue.MatchString(v) || len(secretParts(v)) > 0 {
			continue
		}
		if len(v) < minSecretLen {
			it.Extracted[i] = noValuePlaceholder
			continue
		}
		found = append(found, forms(v)...)
	}
	if len(found) > 0 {
		replaceEverywhere(it, found)
	}
}

// replaceEverywhere hides each of values wherever it stands in the item. What
// is already hidden stays as it is.
func replaceEverywhere(it *Item, values []string) {
	pairs := []string{}
	for _, s := range proseFields(it) {
		if strings.Contains(*s, placeholderPrefix) {
			for _, p := range Placeholders(*s) {
				pairs = append(pairs, p, p)
			}
		}
	}
	values = slices.Clone(values)
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })
	for _, v := range values {
		if len(v) >= minSecretLen {
			pairs = append(pairs, v, noValuePlaceholder)
		}
	}
	r := strings.NewReplacer(pairs...)
	matched := matchedTexts(*it)
	for _, s := range textFields(it) {
		*s = r.Replace(*s)
	}
	for _, h := range allHeaders(it) {
		h.Value = r.Replace(h.Value)
	}
	remapMatches(it, matched, r.Replace)
}

// hideRest hides every secret still in the item: first each value wherever it
// stands, as Mask does, then what is too short for that in its own place.
func hideRest(it *Item) {
	values := map[string]bool{}
	found := []string{}
	seen := map[*string][]part{}
	collect := func(s *string, parts []part) {
		if len(parts) > 0 {
			seen[s] = parts
		}
		for _, p := range parts {
			for _, v := range forms((*s)[p.start:p.end]) {
				if len(v) >= minSecretLen && !values[v] {
					values[v] = true
					found = append(found, v)
				}
			}
		}
	}
	for _, s := range proseFields(it) {
		collect(s, secretParts(*s))
	}
	for _, h := range allHeaders(it) {
		collect(&h.Value, headerParts(*h))
	}
	if len(seen) == 0 {
		return
	}
	if len(found) > 0 {
		replaceEverywhere(it, found)
		clear(seen)
		for _, s := range proseFields(it) {
			seen[s] = secretParts(*s)
		}
		for _, h := range allHeaders(it) {
			seen[&h.Value] = headerParts(*h)
		}
	}
	for _, s := range proseFields(it) {
		if parts := seen[s]; len(parts) > 0 {
			moveMatches(it, s, parts)
			*s = withoutParts(*s, parts)
		}
	}
	for _, h := range allHeaders(it) {
		h.Value = withoutParts(h.Value, seen[&h.Value])
	}
}

// proseFields are the text fields the shared finder reads: all but code.
func proseFields(it *Item) []*string {
	fields := textFields(it)
	if it.File == nil {
		return fields
	}
	return slices.DeleteFunc(fields, func(s *string) bool { return s == &it.File.Snippet })
}

func allHeaders(it *Item) []*Header {
	if it.HTTP == nil {
		return nil
	}
	var out []*Header
	for _, hs := range []*[]Header{headersOf(it.HTTP.Request), headersOf2(it.HTTP.Response)} {
		if hs != nil {
			for i := range *hs {
				out = append(out, &(*hs)[i])
			}
		}
	}
	return out
}

// headerParts are the secret parts of a header's value; the finder knows some
// of them only by the header's name.
func headerParts(h Header) []part {
	before := len(h.Name) + len(": ")
	parts := secretParts(h.Name + ": " + h.Value)
	out := parts[:0]
	for _, p := range parts {
		if p.end > before {
			out = append(out, part{max(p.start-before, 0), p.end - before, p.kind})
		}
	}
	return out
}

func withoutParts(s string, parts []part) string {
	if len(parts) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	at := 0
	for _, p := range parts {
		b.WriteString(s[at:p.start])
		b.WriteString(noValuePlaceholder)
		at = p.end
	}
	b.WriteString(s[at:])
	return b.String()
}

// moveMatches keeps the matches in body on their text when parts of it are
// replaced. A match inside a hidden part is on the whole placeholder.
func moveMatches(it *Item, body *string, parts []part) {
	if it.HTTP == nil {
		return
	}
	for i := range it.Match {
		m := &it.Match[i]
		if m.Part != partBody || m.Start == nil || m.End == nil {
			continue
		}
		in := m.Location == locRequest && it.HTTP.Request != nil && body == &it.HTTP.Request.Body ||
			m.Location == locResponse && it.HTTP.Response != nil && body == &it.HTTP.Response.Body
		if !in {
			continue
		}
		start, end := *m.Start, *m.End
		moved := 0
		for _, p := range parts {
			grown := len(noValuePlaceholder) - (p.end - p.start)
			switch {
			case *m.Start >= p.end:
				start += grown
			case *m.Start > p.start:
				start = p.start + moved
			}
			switch {
			case *m.End >= p.end:
				end += grown
			case *m.End > p.start:
				end = p.start + moved + len(noValuePlaceholder)
			}
			moved += grown
		}
		m.Start, m.End = &start, &end
	}
}

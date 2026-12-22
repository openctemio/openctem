package assistant

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
)

// turn is one reply of the model: a tool call or the answer.
type turn struct {
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Answer *string         `json:"answer"`
}

var errBadTurn = errors.New("assistant: the reply is not a tool call or an answer")

// parseTurn reads the model's JSON reply. Text around the object (a code
// fence, a sentence) is tolerated; a reply without one is refused.
func parseTurn(content string) (turn, error) {
	start := strings.IndexByte(content, '{')
	if start < 0 {
		return turn{}, errBadTurn
	}
	var t turn
	if err := json.NewDecoder(strings.NewReader(content[start:])).Decode(&t); err != nil {
		return turn{}, errBadTurn
	}
	t.Tool = strings.TrimSpace(t.Tool)
	switch {
	case t.Answer != nil && strings.TrimSpace(*t.Answer) != "" && t.Tool == "":
		return t, nil
	case t.Tool != "" && t.Answer == nil:
		return t, nil
	}
	return turn{}, errBadTurn
}

var (
	citeRE = regexp.MustCompile(`\[\[([a-z_]{1,20}):([^\[\]\s]{1,200})\]\]`)
	// Markdown images and links: only the text stays. Links an answer shows
	// come from citations alone.
	mdLinkRE = regexp.MustCompile(`!?\[([^\[\]\n]*)\]\([^)\n]*\)`)
	refLink  = regexp.MustCompile(`(?m)^\s{0,3}\[[^\]\n]+\]:\s*\S+.*$`)
	// htmlTagRE is any HTML tag or comment.
	htmlTagRE = regexp.MustCompile(`(?s)<!--.*?-->|</?[a-zA-Z][^<>]*>`)
	// blankLines collapses the holes removals leave.
	blankLines = regexp.MustCompile(`\n{3,}`)
	// skipNumbers is text whose digits are names, not figures: identifiers,
	// dates, times, versions and list markers.
	skipNumbers = regexp.MustCompile(`(?m)^\s*\d+[.)]\s|\b(?:CVE|CWE|GHSA|RFC|KB|ISO|TLS|SSL|HTTP|P)[- ]?\d[\w.-]*|\b\d{4}-\d{2}(?:-\d{2})?\b|\b\d{1,2}:\d{2}\b|\b\d+(?:\.\d+){2,}\b|[A-Za-z_]+[\w-]*\d[\w-]*`)
)

// checked is a model answer after the server's checks.
type checked struct {
	content          string
	refs             []Ref
	uncheckedNumbers bool
}

// checkAnswer turns the model's (unmasked) answer into what may be stored and
// shown. Links and markup are removed, a citation stays only when its record
// was read in this run, and every figure must come from a result or the
// question. A record the text names without citing is added to the citations,
// so losing access to it later also hides the answer.
func checkAnswer(answer, question string, s *seen) checked {
	text := strings.ReplaceAll(answer, "\r\n", "\n")
	text = htmlTagRE.ReplaceAllString(text, "")
	text = refLink.ReplaceAllString(text, "")

	var refs []Ref
	have := map[Ref]bool{}
	keep := func(r Ref) {
		if !have[r] {
			have[r] = true
			refs = append(refs, r)
		}
	}
	text = citeRE.ReplaceAllStringFunc(text, func(tok string) string {
		m := citeRE.FindStringSubmatch(tok)
		r := Ref{Type: m[1], ID: m[2]}
		if r.Type == RefVulnerability {
			r.ID = strings.ToUpper(r.ID)
		}
		if _, ok := s.names[r]; !ok {
			return ""
		}
		keep(r)
		return "[[" + r.Type + ":" + r.ID + "]]"
	})
	// After the citations, so "[[finding:x]](https://…)" loses its target too.
	text = strings.ReplaceAll(text, "]](", "]] (")
	text = mdLinkRE.ReplaceAllString(text, "$1")
	text = blankLines.ReplaceAllString(strings.TrimSpace(text), "\n\n")
	if utf8.RuneCountInString(text) > maxAnswerRunes {
		text = string([]rune(text)[:maxAnswerRunes])
	}

	prose := citeRE.ReplaceAllString(text, " ")
	lower := strings.ToLower(prose)
	for _, r := range s.order {
		if s.namedIn(r, lower) {
			keep(r)
		}
	}
	if len(refs) > assistantdom.MaxCitations {
		refs = refs[:assistantdom.MaxCitations]
	}

	asked := newSeen()
	asked.addNumbers(question)
	unchecked := false
	for _, n := range numberRE.FindAllString(skipNumbers.ReplaceAllString(prose, " "), -1) {
		c := canonicalNumber(n)
		if !s.numbers[c] && !asked.numbers[c] {
			unchecked = true
			break
		}
	}
	return checked{content: text, refs: refs, uncheckedNumbers: unchecked}
}

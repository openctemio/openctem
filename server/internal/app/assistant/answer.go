package assistant

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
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
	// urlRE is an address with a scheme; wwwRE is the form renderers link
	// without one; it takes a whole run of w, so nothing before it joins what
	// follows. tagStart begins an HTML tag or an autolink.
	urlRE    = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s<>\[\]()]*`)
	wwwRE    = regexp.MustCompile(`(?i)(?:w{3,}\.)+`)
	tagStart = regexp.MustCompile(`<([A-Za-z/!?])`)
	// bangs is what makes an image of the bracket after it.
	bangs = regexp.MustCompile(`!+\[`)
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

// inert makes sure no Markdown renderer finds an image, a link or HTML in
// text, whatever the removals before it missed: the characters that open one
// are pulled apart instead of matched as a whole. An image is fetched without a
// click, so its address would carry data out. Two brackets in a row are the
// server's own citation marks, which no renderer links. A client may drop such
// a mark; marksApart covers that.
func inert(text string) string {
	text = urlRE.ReplaceAllStringFunc(text, urlHost)
	text = wwwRE.ReplaceAllString(text, "")
	text = tagStart.ReplaceAllString(text, "< $1")
	text = bangs.ReplaceAllString(text, "[")
	text = strings.ReplaceAll(text, "](", "] (")
	return marksApart(text)
}

// urlHost is the host of an address, as text.
func urlHost(u string) string {
	_, rest, _ := strings.Cut(u, "://")
	rest, _, _ = strings.Cut(rest, "/")
	if i := strings.IndexAny(rest, "?#\\"); i >= 0 {
		rest = rest[:i]
	}
	rest = rest[strings.LastIndexByte(rest, '@')+1:]
	host, _, _ := strings.Cut(rest, ":")
	return host
}

// marksApart pulls "]:" apart, which gives a link or a footnote its target, and
// keeps a space before each citation mark, so dropping the mark joins nothing.
// The colon after a mark is punctuation and stays.
func marksApart(text string) string {
	var b strings.Builder
	last := 0
	for _, m := range citeRE.FindAllStringIndex(text, -1) {
		before := strings.ReplaceAll(text[last:m[0]], "]:", "] :")
		b.WriteString(before)
		if m[0] > 0 && !strings.ContainsAny(text[m[0]-1:m[0]], " \t\n(*_") {
			b.WriteByte(' ')
		}
		b.WriteString(text[m[0]:m[1]])
		last = m[1]
	}
	b.WriteString(strings.ReplaceAll(text[last:], "]:", "] :"))
	return b.String()
}

// checkAnswer turns the model's (unmasked) answer into what may be stored and
// shown. Links and markup are removed, a citation stays only when its record
// was read in this run, and every figure must come from a result or the
// question. A record the text names without citing is added to the citations,
// so losing access to it later also hides the answer.
func checkAnswer(answer, question string, s *seen) checked {
	text := strings.ReplaceAll(strings.ReplaceAll(answer, "\r\n", "\n"), "\r", "\n")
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
	text = mdLinkRE.ReplaceAllString(text, "$1")
	text = blankLines.ReplaceAllString(strings.TrimSpace(text), "\n\n")
	if utf8.RuneCountInString(text) > maxAnswerRunes {
		text = string([]rune(text)[:maxAnswerRunes])
	}

	// Names are looked for before inert rewrites the addresses in them.
	lower := strings.ToLower(citeRE.ReplaceAllString(text, " "))
	text = strings.TrimSpace(inert(text))
	prose := citeRE.ReplaceAllString(text, " ")
	lower += "\n" + strings.ToLower(prose)
	for _, r := range s.order {
		if s.namedIn(r, lower) {
			keep(r)
		}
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

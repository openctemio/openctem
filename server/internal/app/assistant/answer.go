package assistant

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
)

// turn is one reply of the model: a tool call or the answer.
type turn struct {
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Answer *string         `json:"answer"`
	// Records are the rows under the answer; Closed is the area the question
	// needs and the person may not read.
	Records json.RawMessage `json:"records"`
	Closed  string          `json:"closed"`
}

// modelRow is a row as the model writes it.
type modelRow struct {
	Ref string `json:"ref"`
	Why string `json:"why"`
}

// rows are the readable rows of t: a broken list costs the rows, not the answer.
func (t turn) rows() []modelRow {
	var out []modelRow
	if json.Unmarshal(t.Records, &out) != nil {
		return nil
	}
	return out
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
	t.Tool, t.Closed = strings.TrimSpace(t.Tool), strings.TrimSpace(t.Closed)
	switch {
	case t.Closed != "" && t.Tool == "" && t.Answer == nil:
		return t, nil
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
	rows             []row
}

// row is a record listed under an answer, with the model's reason, cleaned.
type row struct {
	ref Ref
	why string
}

const (
	maxRows     = 5
	maxWhyRunes = 200
)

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
	text := withoutMarkup(answer)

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
	return checked{content: text, refs: refs, uncheckedNumbers: s.unchecked(prose, question)}
}

// withoutMarkup drops HTML and link definitions.
func withoutMarkup(text string) string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	return refLink.ReplaceAllString(htmlTagRE.ReplaceAllString(text, ""), "")
}

// unchecked reports a figure in prose that is in no result and not in the
// question.
func (s *seen) unchecked(prose, question string) bool {
	asked := newSeen()
	asked.addNumbers(question)
	for _, n := range numberRE.FindAllString(skipNumbers.ReplaceAllString(prose, " "), -1) {
		if c := canonicalNumber(n); !s.numbers[c] && !asked.numbers[c] {
			return true
		}
	}
	return false
}

// checkRows keeps the first rows whose record was read, each record once. The
// reason goes through the checks of the text: one plain line, no link, no
// citation, its figures checked. refs are the rows' records and any other record
// a reason names.
func checkRows(rows []modelRow, question string, s *seen) (out []row, extra checked) {
	have := map[Ref]bool{}
	keep := func(r Ref) {
		if !have[r] {
			have[r] = true
			extra.refs = append(extra.refs, r)
		}
	}
	var named []string
	for _, mr := range rows {
		typ, id, _ := strings.Cut(strings.Trim(strings.TrimSpace(mr.Ref), "[]"), ":")
		r := Ref{Type: typ, ID: id}
		if r.Type == RefVulnerability {
			r.ID = strings.ToUpper(r.ID)
		}
		if _, read := s.names[r]; !read || have[r] {
			continue
		}
		if len(out) == maxRows {
			break
		}
		keep(r)
		why := mdLinkRE.ReplaceAllString(citeRE.ReplaceAllString(withoutMarkup(mr.Why), " "), "$1")
		why = strings.Join(strings.Fields(why), " ")
		if utf8.RuneCountInString(why) > maxWhyRunes {
			why = string([]rune(why)[:maxWhyRunes-1]) + "…"
		}
		plain := strings.TrimSpace(inert(why))
		named = append(named, strings.ToLower(why), strings.ToLower(plain))
		extra.uncheckedNumbers = extra.uncheckedNumbers || s.unchecked(plain, question)
		out = append(out, row{ref: r, why: plain})
	}
	all := strings.Join(named, "\n")
	for _, r := range s.order {
		if all != "" && s.namedIn(r, all) {
			keep(r)
		}
	}
	return out, extra
}

// add puts the rows' records first: they are the sources that matter most.
func (c *checked) add(rows []row, extra checked) {
	c.rows = rows
	c.uncheckedNumbers = c.uncheckedNumbers || extra.uncheckedNumbers
	refs := extra.refs
	for _, r := range c.refs {
		if !slices.Contains(refs, r) {
			refs = append(refs, r)
		}
	}
	c.refs = refs
}

// stored are the records as they are kept with the answer.
func (c *checked) stored() []assistantdom.Citation {
	out := make([]assistantdom.Citation, 0, len(c.refs))
	for _, r := range c.refs {
		cit := assistantdom.Citation{Type: r.Type, ID: r.ID}
		if i := slices.IndexFunc(c.rows, func(w row) bool { return w.ref == r }); i >= 0 {
			cit.Row, cit.Why = true, c.rows[i].why
		}
		out = append(out, cit)
	}
	return out
}

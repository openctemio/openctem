package assistant

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
)

// Product help: the public guides, built into the API and searched here, so
// a question about the product needs neither the network nor any of the
// organization's data. Built by scripts/help_index.py (make help-index).

//go:embed helpdocs/index.json.gz
var helpIndexGZ []byte

// HelpTool is the name of the help search as the model calls it.
const HelpTool = "search_help"

// docsBase is the documentation site; the only outside address an answer
// links to.
const docsBase = "https://docs.openctem.io/"

const (
	helpResults  = 5
	maxHelpQuery = 300
)

var helpTool = Tool{
	Name: HelpTool,
	Description: "Search the product documentation: how to do something in the product, what a screen, status or " +
		"setting means. The documentation is in English: search with English key words. Cite a section as [[help:<id>]].",
	InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","maxLength":300,"description":"English key words, e.g. add sensor docker"}},"required":["query"]}`),
	Class:       aipolicy.ClassPublic,
}

type helpChunk struct {
	ID      string `json:"id"`
	Page    string `json:"page"`
	Heading string `json:"heading"`
	Text    string `json:"text"`
}

func (c helpChunk) title() string {
	if c.Heading == "" || c.Heading == c.Page {
		return c.Page
	}
	return c.Page + ": " + c.Heading
}

func (c helpChunk) href() string {
	id, _, _ := strings.Cut(c.ID, "~")
	page, anchor, ok := strings.Cut(id, "#")
	if ok {
		return docsBase + page + "/#" + anchor
	}
	return docsBase + page + "/"
}

// HelpIndex searches the built-in documentation.
type HelpIndex struct {
	Commit string
	chunks []helpChunk
	byID   map[string]int
	terms  []map[string]float64 // weighted term frequency per chunk
	length []float64
	avg    float64
	docs   map[string]int // chunks holding a term
}

// LoadHelp decodes the built-in index, once.
var LoadHelp = sync.OnceValues(func() (*HelpIndex, error) {
	zr, err := gzip.NewReader(bytes.NewReader(helpIndexGZ))
	if err != nil {
		return nil, fmt.Errorf("help index: %w", err)
	}
	var file struct {
		Commit string      `json:"commit"`
		Chunks []helpChunk `json:"chunks"`
	}
	if err := json.NewDecoder(zr).Decode(&file); err != nil {
		return nil, fmt.Errorf("help index: %w", err)
	}
	return newHelpIndex(file.Commit, file.Chunks), nil
})

func newHelpIndex(commit string, chunks []helpChunk) *HelpIndex {
	h := &HelpIndex{Commit: commit, chunks: chunks, byID: map[string]int{}, docs: map[string]int{}}
	total := 0.0
	for i, c := range chunks {
		h.byID[c.ID] = i
		tf := map[string]float64{}
		n := 0.0
		// A word in a heading or a page title says more than one in the text.
		for weight, text := range map[float64]string{1: c.Text, 4: c.Heading, 2: c.Page} {
			for _, w := range helpWords(text) {
				tf[w] += weight
				n += weight
			}
		}
		for w := range tf {
			h.docs[w]++
		}
		h.terms = append(h.terms, tf)
		h.length = append(h.length, n)
		total += n
	}
	if len(chunks) > 0 {
		h.avg = total / float64(len(chunks))
	}
	return h
}

var helpStop = map[string]bool{
	"a": true, "an": true, "the": true, "is": true, "are": true, "do": true, "does": true, "how": true, "to": true,
	"i": true, "of": true, "in": true, "on": true, "for": true, "and": true, "or": true, "it": true, "what": true,
	"can": true, "my": true, "with": true, "this": true, "that": true, "you": true, "be": true, "by": true, "as": true,
}

// helpWords splits text into lower-case words, plural and verb endings cut.
func helpWords(text string) []string {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	out := words[:0]
	for _, w := range words {
		if helpStop[w] {
			continue
		}
		for _, end := range []string{"ing", "es", "ed", "s"} {
			if len(w) > len(end)+3 && strings.HasSuffix(w, end) {
				w = strings.TrimSuffix(w, end)
				break
			}
		}
		if len(w) > 4 {
			w = strings.TrimSuffix(w, "e")
		}
		out = append(out, w)
	}
	return out
}

// Search ranks sections for query (BM25), at most one per page heading.
func (h *HelpIndex) search(query string, limit int) []helpChunk {
	if h == nil {
		return nil
	}
	const k1, b = 1.2, 0.75
	type hit struct {
		i     int
		score float64
	}
	var hits []hit
	words := helpWords(clipRunes(query, maxHelpQuery))
	for i, tf := range h.terms {
		score := 0.0
		for _, w := range words {
			f := tf[w]
			if f == 0 {
				continue
			}
			n := float64(h.docs[w])
			idf := math.Log(1 + (float64(len(h.chunks))-n+0.5)/(n+0.5))
			score += idf * f * (k1 + 1) / (f + k1*(1-b+b*h.length[i]/h.avg))
		}
		if score > 0 {
			hits = append(hits, hit{i, score})
		}
	}
	sort.Slice(hits, func(a, b int) bool {
		if hits[a].score != hits[b].score {
			return hits[a].score > hits[b].score
		}
		return hits[a].i < hits[b].i
	})
	out := make([]helpChunk, 0, limit)
	for _, x := range hits[:min(limit, len(hits))] {
		out = append(out, h.chunks[x.i])
	}
	return out
}

// call runs search_help.
func (h *HelpIndex) call(args json.RawMessage) ToolResult {
	var a struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Query) == "" {
		return ToolResult{ErrorCode: "invalid_argument", ErrorMessage: "query is required"}
	}
	type section struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Text  string `json:"text"`
	}
	found := h.search(a.Query, helpResults)
	out := make([]section, 0, len(found))
	for _, c := range found {
		out = append(out, section{ID: c.ID, Title: c.title(), Text: c.Text})
	}
	b, err := json.Marshal(map[string]any{"help": out})
	if err != nil {
		return ToolResult{ErrorCode: "internal_error", ErrorMessage: "the documentation could not be searched"}
	}
	return ToolResult{Text: string(b)}
}

// record resolves a cited section.
func (h *HelpIndex) record(id string) (Record, bool) {
	if h == nil {
		return Record{}, false
	}
	i, ok := h.byID[id]
	if !ok {
		return Record{}, false
	}
	return Record{Label: h.chunks[i].title(), Href: h.chunks[i].href()}, true
}

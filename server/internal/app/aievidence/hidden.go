package aievidence

import (
	"encoding/base64"
	"html"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// SECURITY: a login value is known in one text by its name and can stand in
// another without it: a tool reports what it took out of a page as a bare value,
// a page repeats a parameter. hiddenValues collects the values the rules take out
// of any recorded text of the finding, and compose takes them out of all of them.

// fewestBytes of a value that is searched for elsewhere. A shorter one is in too
// many words.
const fewestBytes = 4

// plainWords stand where a login value could, and are none.
var plainWords = map[string]bool{
	"basic": true, "bearer": true, "digest": true, "negotiate": true, "ntlm": true, "token": true, "password": true, //nolint:goconst // a list of words
	"string": true, "undefined": true, "object": true, "function": true, "value": true, "hidden": true, "text": true, "required": true,
	"http": true, "https": true, "this": true, "null": true, "true": true, "false": true, "none": true, //nolint:goconst // a list of words
}

var (
	pairNameRE = regexp.MustCompile(`^\s*[A-Za-z0-9_.\-\[\]%]{1,64}=`)
	// memberRE is a name of a script ("document.cookie"), not a value.
	memberRE = regexp.MustCompile(`^[A-Za-z]+(?:\.[A-Za-z]+)+$`)
	// codeRunRE finds codes in the body of a sign-in, which goes as a whole.
	codeRunRE = regexp.MustCompile(`[A-Za-z0-9_+/=-]{8,}`)
	idRE      = regexp.MustCompile(`^(?i:cve|cwe|ghsa)-`)
	// listRE is a list of bare values as a tool prints it: ["a","b"].
	listRE     = regexp.MustCompile(`\["(?:[^"\n]*",\s*")*[^"\n]*"\]`)
	listItemRE = regexp.MustCompile(`"([^"\n]*)"`)
)

// hidden are the login values of one finding.
type hidden struct {
	values map[string]bool
	// stored: the stored copy of a request or answer has lost a value, which
	// nobody can search for now.
	stored bool
}

func (h *hidden) any() bool { return h.stored || len(h.values) > 0 }

// add takes a value as it stood, with the forms it can have elsewhere.
func (h *hidden) add(raw string) {
	if strings.Contains(raw, "«secret:") {
		raw = placeholderRE.ReplaceAllString(raw, " ")
	}
	for _, v := range []string{raw, unpercent(raw), html.UnescapeString(raw), unescape(raw)} {
		v = strings.Trim(v, " \t\r\n\"'\\,")
		if len(v) < fewestBytes || isFlag(v) || plainWords[strings.ToLower(v)] || strings.Trim(v, "*") == "" || strings.EqualFold(v, "[redacted]") ||
			memberRE.MatchString(v) {
			continue
		}
		for _, form := range []string{v, url.QueryEscape(v), url.PathEscape(v), html.EscapeString(v)} {
			h.values[form] = true
		}
	}
}

// addPart is add for a text that can also be "user:password", "name=value; ..."
// or either of them in base64.
func (h *hidden) addPart(v string) {
	h.add(v)
	v = strings.Trim(v, " \t\r\n\"'\\")
	if n := pairNameRE.FindString(v); n != "" {
		for _, pair := range strings.Split(v, ";") {
			if _, value, ok := strings.Cut(pair, "="); ok {
				h.add(value)
			}
		}
	}
	if user, password, ok := strings.Cut(v, ":"); ok && !strings.HasPrefix(password, "//") && !strings.ContainsAny(user, " \n") {
		h.add(password)
	}
	if raw, err := base64.StdEncoding.DecodeString(v); err == nil && len(v) >= 8 && utf8.Valid(raw) {
		if _, password, ok := strings.Cut(string(raw), ":"); ok {
			h.add(password)
		}
	}
}

// addHeader takes the values of a header whose name says login data.
func (h *hidden) addHeader(name, value string) {
	h.stored = h.stored || strings.Contains(value, "«secret:")
	switch strings.ToLower(name) {
	case "set-cookie": // what follows are its flags
		first, _, _ := strings.Cut(value, ";")
		_, v, _ := strings.Cut(first, "=")
		h.add(v)
	case "www-authenticate", "proxy-authenticate": // what the server asks for
	default:
		h.addPart(value[schemeOf(value):])
		for _, m := range pairRE.FindAllStringSubmatch(value, -1) {
			if codeValue(strings.Trim(m[2], `"'`)) {
				h.add(m[2])
			}
		}
	}
}

// addText takes the values the rules find in a text.
func (h *hidden) addText(s string, edits []edit, depth int) {
	h.stored = h.stored || strings.Contains(s, "«secret:")
	lines, done := headerLines(s)
	for _, m := range lineRE.FindAllStringSubmatchIndex(s, -1) {
		if name := s[m[2]:m[3]]; loginName(name) {
			h.addHeader(name, s[m[4]:m[5]])
		}
	}
	for _, e := range edits {
		if e.end <= e.start || e.guess || e.mark != loginMark && e.mark != secretMark ||
			slices.ContainsFunc(done, func(d [2]int) bool { return d[0] <= e.start && e.end <= d[1] }) || slices.Contains(lines, e) {
			continue
		}
		v := s[e.start:e.end]
		h.addPart(v)
		if plain := unpercent(v); plain != v && depth < maxDecode {
			h.addText(plain, textEditsAt(plain, depth+1), depth+1)
		}
	}
}

// addSignIn takes every code of a body that goes as a whole.
func (h *hidden) addSignIn(body string) {
	for _, v := range codeRunRE.FindAllString(body, -1) {
		if n := pairNameRE.FindString(v); n != "" {
			v = v[len(n):]
		}
		if len(v) >= 8 && strings.ContainsAny(v, "0123456789") && strings.ToLower(v)+strings.ToUpper(v) != v+v && !idRE.MatchString(v) {
			h.add(v)
		}
	}
}

// hiddenValues reads every recorded text of the finding.
func hiddenValues(rec evidencedom.ForAI, bodies *bodyCache) *hidden {
	h := &hidden{values: map[string]bool{}}
	text := func(s string) {
		if strings.TrimSpace(s) == "" {
			return
		}
		s, _ = safetext.CleanForModel(s)
		h.addText(s, append(textEdits(s), urlEdits(s, 0, 0)...), 0)
	}
	for _, r := range rec.Items {
		if r == nil || r.Item.HTTP == nil {
			continue
		}
		q, a := r.Item.HTTP.Request, r.Item.HTTP.Response
		half := func(headers []evidencedom.Header, body string, login bool) {
			contentType := ""
			for _, x := range headers {
				value, _ := safetext.CleanForModel(x.Value)
				if strings.EqualFold(x.Name, "content-type") {
					contentType = value
				}
				if loginName(x.Name) {
					h.addHeader(x.Name, value)
				} else {
					text(value)
				}
			}
			clean, _ := safetext.CleanForModel(body)
			if strings.TrimSpace(clean) == "" || unreadable(clean) {
				return
			}
			edits, reason := bodies.edits(clean, contentType)
			if reason != "" { // it does not go, and a value of it may stand elsewhere
				edits, _ = jsonEdits(clean)
				edits = append(edits, textEdits(clean)...)
			}
			h.addText(clean, edits, 0)
			if login {
				h.addSignIn(clean)
			}
		}
		login := q != nil && isSignIn(q)
		if q != nil {
			text(q.URL)
			half(q.Headers, q.Body, login)
		}
		if a != nil {
			half(a.Headers, a.Body, login)
		}
		for _, x := range r.Item.Extracted {
			text(x)
			if login {
				h.add(x)
			}
		}
	}
	return h
}

// finder searches a text for all values in one pass: a sign-in can hold thousands.
type finder struct {
	sorted []string
	// shorter is the longest other value that a value begins with, or -1.
	shorter []int
	// heads are the values that begin with the same four bytes.
	heads map[string][2]int
}

func (h *hidden) finder() *finder {
	f := &finder{sorted: slices.Sorted(maps.Keys(h.values)), heads: map[string][2]int{}}
	f.shorter = make([]int, len(f.sorted))
	for i, v := range f.sorted {
		at := i - 1
		for at >= 0 && !strings.HasPrefix(v, f.sorted[at]) {
			at = f.shorter[at]
		}
		f.shorter[i] = at
		head, ok := f.heads[v[:fewestBytes]]
		if !ok {
			head[0] = i
		}
		f.heads[v[:fewestBytes]] = [2]int{head[0], i + 1}
	}
	return f
}

// edits are the places of the values in a text.
func (f *finder) edits(s string) []edit {
	var out []edit
	done := 0
	for i := 0; i+fewestBytes <= len(s); i++ {
		head, ok := f.heads[s[i:i+fewestBytes]]
		if !ok {
			continue
		}
		// Every value the rest begins with is the last one not behind it in the
		// order, or one that value begins with.
		rest := s[i:]
		at := head[0] + sort.Search(head[1]-head[0], func(n int) bool { return f.sorted[head[0]+n] > rest }) - 1
		same := 0
		if at >= head[0] {
			same = common(f.sorted[at], rest)
		}
		for ; at >= head[0]; at = f.shorter[at] {
			n := len(f.sorted[at])
			// A short value can be a part of a word: "1234" of "123456".
			if n > same || n < 12 && (!begins(s, i) || !ends(s, i+n)) {
				continue
			}
			if i+n > done {
				out = append(out, edit{start: i, end: i + n, mark: loginMark})
				done = i + n
			}
			break
		}
	}
	return out
}

// common counts the bytes two texts begin with alike.
func common(value, rest string) int {
	if strings.HasPrefix(rest, value) {
		return len(value)
	}
	n := 0
	for n < len(value) && n < len(rest) && value[n] == rest[n] {
		n++
	}
	return n
}

var escapedRE = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|\\[nrt])$`)

func letter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b >= utf8.RuneSelf
}

func begins(s string, at int) bool {
	return at == 0 || !letter(s[at-1]) || !letter(s[at]) || escapedRE.MatchString(s[max(0, at-6):at])
}

func ends(s string, at int) bool { return at >= len(s) || !letter(s[at]) || !letter(s[at-1]) }

// bareEdits take out the values a tool lists without a name, other than those
// that were shown.
func bareEdits(s string, shown []string) []edit {
	var out []edit
	for _, l := range listRE.FindAllStringIndex(s, -1) {
		for _, m := range listItemRE.FindAllStringSubmatchIndex(s[l[0]:l[1]], -1) {
			if v := s[l[0]+m[2] : l[0]+m[3]]; !isFlag(v) && !slices.Contains(shown, v) {
				out = append(out, edit{start: l[0] + m[2], end: l[0] + m[3], mark: loginMark})
			}
		}
	}
	return out
}

// bodyCache keeps the edits of a body, which is read twice.
type bodyCache struct {
	kept map[[2]string]bodyRead
}

type bodyRead struct {
	edits  []edit
	reason Reason
}

func (b *bodyCache) edits(body, contentType string) ([]edit, Reason) {
	key := [2]string{body, contentType}
	r, ok := b.kept[key]
	if !ok {
		r.edits, r.reason = bodyEdits(body, contentType)
		b.kept[key] = r
	}
	return slices.Clone(r.edits), r.reason
}

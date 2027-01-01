package aievidence

import (
	"fmt"
	"html"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/codesecret"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Sizes in bytes. The cleaner for code cuts at 5,000; no part reaches it.
const (
	maxRequest     = 3 << 10
	maxResponse    = 4800
	maxOutput      = 3 << 10
	maxPackage     = 1 << 10
	maxRequestLine = 1500
	maxHeaderValue = 500
	maxFact        = 400
	maxExtracted   = 5
)

type composer struct {
	e Evidence
	// code reads the code the records quote.
	code codeview.Reader
	// full are the texts before the cut, for the hash.
	full    []Part
	ceiling aipolicy.Class
	finding *vulnerability.Finding
	// recorded is when the text at hand was recorded.
	recorded time.Time
	// hidden are the login values of the finding, values searches for them.
	hidden *hidden
	values *finder
	bodies *bodyCache
	// short: a fact was cut.
	short bool
	// personal: e-mail addresses and telephone numbers are masked before a cut,
	// because half of one is not recognized any more.
	personal bool
}

// cut is cutText of a text that may go.
func (c *composer) cut(t cleaned, room int, tail bool) (string, bool) {
	if c.personal {
		at, end := &t.at, &t.end
		if t.at < 0 {
			at, end = nil, nil
		}
		t.text = safetext.MaskPersonalMoving(t.text, at, end)
	}
	return cutText(t, room, tail)
}

// apply makes the edits in a text of the finding.
func (c *composer) apply(s string, edits []edit, at, end int) cleaned {
	return apply(s, append(dated(edits, c.recorded), c.values.edits(s)...), at, end)
}

// compose builds the evidence of one finding from its records.
func compose(f *vulnerability.Finding, rec evidencedom.ForAI, ceiling aipolicy.Class, hosts []string, personal bool, leaks codeview.Hidden) Evidence {
	c := &composer{code: codeview.For(f, leaks), personal: personal, ceiling: ceiling, finding: f, recorded: f.LastSeenAt(), bodies: &bodyCache{kept: map[[2]string]bodyRead{}}}
	c.hidden = hiddenValues(rec, c.bodies)
	c.values = c.hidden.finder()
	c.packageFacts(f, rec.Package)
	item := pickExchange(rec.Items)
	for _, r := range rec.Items {
		if r != nil && &r.Item == item && !r.CapturedAt.IsZero() {
			c.recorded = r.CapturedAt
		}
	}
	c.exchange(item)
	c.recorded = f.LastSeenAt()
	if item != nil {
		c.e.Others = max(rec.Exchanges-1, 0)
	}
	c.output(f, rec, item)

	// The hash is of the whole text, so a cut one has it too.
	leftOut := slices.ContainsFunc(c.e.Missing, func(m Missing) bool { return m.Reason != ReasonNone && m.Reason != ReasonCut })
	if len(c.e.Parts) > 0 && !leftOut && !c.e.Suspicious {
		c.e.GroupKey = groupKey(c.full, hosts)
	}
	return c.e
}

func (c *composer) miss(f aipolicy.Field, r Reason) {
	c.e.Missing = append(c.e.Missing, Missing{f, r})
}

func (c *composer) allowed(f aipolicy.Field) bool {
	if aipolicy.Allowed(f, c.ceiling) {
		return true
	}
	c.miss(f, ReasonClass)
	return false
}

func (c *composer) add(f aipolicy.Field, text, full string, cut bool) {
	c.e.Parts = append(c.e.Parts, Part{Field: f, Text: text, Cut: cut})
	c.full = append(c.full, Part{Field: f, Text: full})
	// An order can also stand in the page as entities.
	c.e.Suspicious = c.e.Suspicious || aiprompt.CleanCode(text).Suspicious || aiprompt.CleanCode(html.UnescapeString(text)).Suspicious
}

// seen removes what no person sees, before anything is looked for.
func (c *composer) seen(s string) string {
	text, hidden := safetext.CleanForModel(s)
	c.e.Suspicious = c.e.Suspicious || hidden
	return text
}

// line is one short fact without login data.
func (c *composer) line(s string, limit int) string {
	s = strings.Join(strings.Fields(c.seen(s)), " ")
	out, cut := c.cut(c.apply(s, append(textEdits(s), urlEdits(s, 0, 0)...), -1, -1), limit, false)
	c.short = c.short || cut
	return strings.ReplaceAll(out, "\n", " ")
}

func (c *composer) packageFacts(f *vulnerability.Finding, p *evidencedom.PackageFacts) {
	const field = aipolicy.FieldFindingPackage
	if !c.allowed(field) {
		return
	}
	if p == nil || strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Installed) == "" || len(p.Fixed)+len(p.Affected) == 0 {
		c.miss(field, ReasonNone)
		return
	}
	c.short = false
	join := func(list []string) string {
		if len(list) > 10 {
			c.short = true
			list = append(slices.Clone(list[:10]), fmt.Sprintf("and %d more", len(list)-10))
		}
		return c.line(strings.Join(list, ", "), 250)
	}
	var b strings.Builder
	name := c.line(p.Name, 150)
	if p.Ecosystem != "" {
		name += " (" + c.line(p.Ecosystem, 40) + ")"
	}
	fmt.Fprintf(&b, "Package: %s\nInstalled version: %s", name, c.line(p.Installed, 80))
	if len(p.Fixed) > 0 {
		b.WriteString("\nFixed in: " + join(p.Fixed))
	}
	if len(p.Affected) > 0 {
		b.WriteString("\nAffected: " + join(p.Affected))
	}
	if d := vulnerability.DependencyFromMeta(f.Metadata()); d != nil {
		if d.Direct {
			b.WriteString("\nDependency: direct")
		} else if len(d.Path) > 0 {
			b.WriteString("\nDependency: through " + c.line(strings.Join(d.Path, " > "), 250))
		}
	}
	text, cut := c.cut(cleaned{text: b.String(), at: -1, end: -1}, maxPackage, false)
	cut = cut || c.short
	if cut { // the version that counts may be behind it
		c.miss(field, ReasonCut)
	}
	c.add(field, text, b.String(), cut)
}

// pickExchange takes the exchange that shows most: the proof first, then one
// with both halves, then one with a matched place. Equal ones keep their order.
func pickExchange(records []*evidencedom.Record) *evidencedom.Item {
	var best *evidencedom.Item
	score := -1
	for _, r := range records {
		if r == nil || r.Item.Kind != evidencedom.KindHTTPExchange || r.Item.HTTP == nil {
			continue
		}
		n := 0
		if r.Role == evidencedom.RoleProof {
			n += 4
		}
		if r.Item.HTTP.Request != nil && r.Item.HTTP.Response != nil {
			n += 2
		}
		if len(r.Item.Match) > 0 {
			n++
		}
		if r.Role != evidencedom.RoleBaseline && r.Role != evidencedom.RoleVerification && n > score {
			best, score = &r.Item, n
		}
	}
	return best
}

var (
	methodRE     = regexp.MustCompile(`^[A-Z]{1,20}$`)
	headerNameRE = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,256}$")
	versionRE    = regexp.MustCompile(`^HTTP/[0-9.]{1,4}$`)
	// changing headers differ in every answer and say nothing about the issue.
	changing = map[string]bool{
		"date": true, "age": true, "expires": true, "last-modified": true, "etag": true, "content-length": true,
		"x-request-id": true, "x-correlation-id": true, "x-trace-id": true, "traceparent": true, "cf-ray": true,
		"x-amzn-trace-id": true, "x-amzn-requestid": true, "x-amz-cf-id": true, "x-amz-request-id": true, "x-amz-id-2": true,
		"x-runtime": true, "x-served-by": true, "x-timer": true, "report-to": true, "nel": true,
	}
)

func (c *composer) exchange(item *evidencedom.Item) {
	const reqField, respField = aipolicy.FieldFindingRequest, aipolicy.FieldFindingResponse
	reqOK, respOK := c.allowed(reqField), c.allowed(respField)
	if item == nil {
		if reqOK {
			c.miss(reqField, ReasonNone)
		}
		if respOK {
			c.miss(respField, ReasonNone)
		}
		return
	}
	req, resp := item.HTTP.Request, item.HTTP.Response
	// The answer to a sign-in holds a login, whatever it looks like. Without
	// the request only names and forms show it.
	login := req != nil && isSignIn(req)
	if reqOK {
		c.request(item, req, login)
		if req != nil && otherPage(c.finding, req.URL) {
			c.miss(reqField, ReasonOtherPage)
		}
	}
	if respOK {
		c.response(item, resp, login)
	}
}

func (c *composer) request(item *evidencedom.Item, q *evidencedom.HTTPRequest, login bool) {
	const field = aipolicy.FieldFindingRequest
	if q == nil {
		c.miss(field, ReasonNone)
		return
	}
	address := c.seen(q.URL)
	if !methodRE.MatchString(q.Method) || address == "" || strings.ContainsAny(address, " \t\n") {
		c.miss(field, ReasonUnsafe)
		return
	}
	address = c.apply(address, append(urlEdits(address, 0, 0), textEdits(address)...), -1, -1).text
	first := q.Method + " " + address + " " + version(q.HTTPVersion)
	if len(first) > maxRequestLine {
		c.miss(field, ReasonTooLong)
		return
	}
	c.message(field, first, q.Headers, message{body: q.Body, packed: q.BodyEncoding != "", item: item, location: "request", login: login, limit: maxRequest})
}

func (c *composer) response(item *evidencedom.Item, s *evidencedom.HTTPResponse, login bool) {
	const field = aipolicy.FieldFindingResponse
	if s == nil {
		c.miss(field, ReasonNone)
		return
	}
	if s.Status < 100 || s.Status > 599 {
		c.miss(field, ReasonUnsafe)
		return
	}
	first := strings.TrimSpace(version(s.HTTPVersion) + " " + strconv.Itoa(s.Status) + " " + c.line(s.Reason, 80))
	c.message(field, first, s.Headers, message{body: s.Body, packed: s.BodyEncoding != "", item: item, location: "response", login: login, limit: maxResponse})
}

func version(v string) string {
	if versionRE.MatchString(v) {
		return v
	}
	return "HTTP/1.1"
}

type message struct {
	body     string
	packed   bool // stored as base64: not text
	item     *evidencedom.Item
	location string
	login    bool
	limit    int
}

// head is the first line and the headers of one half of an exchange.
type head struct {
	// lines are as they go, stable without those that change in every answer.
	lines, stable []string
	contentType   string
	// login: a header with login data was among them. cut: one was cut.
	login, cut bool
}

// head cleans the headers. Without ok a name is none, and nothing goes.
func (c *composer) head(first string, headers []evidencedom.Header) (out head, ok bool) {
	out = head{lines: []string{first}, stable: []string{first}}
	for _, h := range headers {
		if !headerNameRE.MatchString(h.Name) {
			return head{}, false
		}
		value := strings.ReplaceAll(c.seen(h.Value), "\n", " ")
		name := strings.ToLower(h.Name)
		if name == "content-type" {
			out.contentType = value
		}
		if loginName(name) {
			out.login = out.login || name != "set-cookie"
			value = c.apply(value, headerEdits(name, value, 0), -1, -1).text
		} else {
			value = c.apply(value, append(textEdits(value), urlEdits(value, 0, 0)...), -1, -1).text
		}
		if !changing[name] {
			out.stable = append(out.stable, h.Name+": "+value)
		}
		short, cut := c.cut(cleaned{text: value, at: -1, end: -1}, maxHeaderValue, false)
		out.cut = out.cut || cut
		out.lines = append(out.lines, h.Name+": "+strings.ReplaceAll(short, "\n", " "))
	}
	return out, true
}

// body cleans the body of one half; at and end are the matched place, -1 without
// one. What cannot go is named.
func (c *composer) body(field aipolicy.Field, m message, contentType string, at, end int) cleaned {
	none := cleaned{at: -1, end: -1}
	switch {
	case strings.TrimSpace(m.body) == "":
		return none
	case m.login:
		c.miss(field, ReasonLogin)
		return cleaned{text: loginMark, at: -1, end: -1}
	case m.packed || unreadable(m.body):
		c.miss(field, ReasonUnsafe)
		return none
	}
	if at < 0 { // the check named what it took out, not where
		at, end = find(m.body, m.item.Extracted)
	}
	if at >= 0 {
		before, _ := safetext.CleanForModel(m.body[:at])
		match, _ := safetext.CleanForModel(m.body[at:end])
		at, end = len(before), len(before)+len(match)
		if whole, _ := safetext.CleanForModel(m.body); end > len(whole) || whole[at:end] != match {
			at, end = find(whole, []string{match})
		}
	}
	text := c.seen(m.body)
	edits, reason := c.bodies.edits(text, contentType)
	if reason != "" {
		c.miss(field, reason)
		return none
	}
	out := c.apply(text, edits, at, end)
	if out.gone {
		c.miss(field, ReasonMatchRemoved)
	}
	return out
}

// message writes one half of an exchange, or says why it cannot.
func (c *composer) message(field aipolicy.Field, first string, headers []evidencedom.Header, m message) {
	top, ok := c.head(first, headers)
	if !ok {
		c.miss(field, ReasonUnsafe)
		return
	}
	at, end, inHeader, inFirst := matched(m.item, m.location)
	if inHeader && top.login {
		c.miss(field, ReasonMatchRemoved)
	}
	body, cut := c.body(field, m, top.contentType, at, end), top.cut

	// The head gets at most six tenths when there is a body.
	room := m.limit - 1
	if body.text != "" {
		room = m.limit * 6 / 10
	}
	var b strings.Builder
	b.WriteString(top.lines[0])
	for _, l := range top.lines[1:] {
		if b.Len()+1+len(l) > room-len(cutMark)-1 {
			b.WriteString("\n" + cutMark)
			cut = true
			break
		}
		b.WriteString("\n" + l)
	}
	if body.text != "" {
		text, short := c.cut(body, m.limit-b.Len()-2, false)
		b.WriteString("\n\n" + text)
		cut = cut || short || strings.Contains(body.text, storeCut)
	}
	switch {
	case cut && inHeader: // the matched header may be behind the cut
		c.miss(field, ReasonTooLong)
	case cut && body.at < 0 && !inFirst:
		c.miss(field, ReasonCut)
	}
	c.add(field, b.String(), strings.Join(top.stable, "\n")+"\n\n"+body.text, cut)
}

// matched is the first place of the body the check matched, and whether it
// matched a header or the first line, which is never cut.
func matched(item *evidencedom.Item, location string) (at, end int, inHeader, inFirst bool) {
	at, end = -1, -1
	body := ""
	if q := item.HTTP.Request; location == "request" && q != nil {
		body = q.Body
	}
	if s := item.HTTP.Response; location == "response" && s != nil {
		body = s.Body
	}
	for _, m := range item.Match {
		if m.Location != location {
			continue
		}
		inHeader = inHeader || m.Part == "header"
		inFirst = inFirst || m.Part == "status" || m.Part == "url"
		if m.Part == "body" && m.Start != nil && m.End != nil && *m.Start >= 0 && *m.Start < *m.End && *m.End <= len(body) && (at < 0 || *m.Start < at) {
			at, end = *m.Start, *m.End
		}
	}
	return at, end, inHeader, inFirst
}

// isSignIn reports a request that carries a login: it sends something to a
// sign-in address, or a password anywhere.
func isSignIn(q *evidencedom.HTTPRequest) bool {
	address, _ := safetext.CleanForModel(q.URL)
	body, _ := safetext.CleanForModel(q.Body)
	switch q.Method {
	case "GET", "HEAD", "OPTIONS":
	default:
		if signInPath(address) {
			return true
		}
	}
	return holdsPassword(address) || holdsPassword(body)
}

func signInPath(address string) bool {
	if i := strings.Index(address, "://"); i >= 0 {
		address = address[i+3:]
		if j := strings.IndexByte(address, '/'); j >= 0 {
			address = address[j:]
		} else {
			return false
		}
	}
	if i := strings.IndexAny(address, "?#"); i >= 0 {
		address = address[:i]
	}
	for _, seg := range strings.Split(unpercent(address), "/") {
		if loginPath[squash(seg)] || slices.ContainsFunc(words(seg), func(w string) bool { return loginPath[w] }) {
			return true
		}
	}
	return false
}

var passwordKeyRE = regexp.MustCompile(`([A-Za-z0-9_.\-\[\]]{1,64})(?:\\*["'])?\s*(?:=|:|>)`)

func holdsPassword(s string) bool {
	for _, text := range []string{s, unescape(unpercent(s))} {
		for _, m := range passwordKeyRE.FindAllStringSubmatch(text, -1) {
			if passwordName(m[1]) {
				return true
			}
		}
	}
	return false
}

var requestLineRE = regexp.MustCompile(`\b([A-Z]{3,10})[ \t]+(\S+)[ \t]+HTTP/[0-9.]+`)

// output is what the tool itself wrote, with the expected and the actual
// value of a wrong setting on top.
func (c *composer) output(f *vulnerability.Finding, rec evidencedom.ForAI, exchange *evidencedom.Item) {
	const field = aipolicy.FieldFindingOutput
	if !c.allowed(field) {
		return
	}
	var top, shown []string
	c.short = false
	fact := func(label, value string) {
		if strings.TrimSpace(value) != "" {
			top = append(top, label+": "+c.line(value, maxFact))
		}
	}
	fact("Expected", f.MisconfigExpected())
	fact("Actual", f.MisconfigActual())
	fact("Cause", f.MisconfigCause())
	why := c.removed()
	if exchange != nil && len(exchange.Extracted) > 0 && why != "" {
		// Bare values of a text that is gone: nothing says what they are.
		c.miss(field, why)
	} else if exchange != nil {
		for i, x := range exchange.Extracted {
			if i < maxExtracted {
				fact("Extracted", x)
			}
			if c.line(x, maxFact) == x {
				shown = append(shown, x)
			}
		}
	}
	factsCut := c.short
	raw, file, anchors := toolText(c.code, rec, exchange != nil)
	if strings.TrimSpace(raw) == "" && len(top) == 0 {
		c.miss(field, ReasonNone)
		return
	}
	var list func(string) []edit // the bare values of a list go too
	if why != "" || c.hidden.any() && exchange != nil {
		list = func(text string) []edit { return bareEdits(text, shown) }
	}
	body, known := c.toolBody(raw, file, anchors, f.CVEID(), list)
	head := strings.Join(top, "\n")
	if head != "" && body.text != "" {
		head += "\n\n"
	}
	head, headCut := c.cut(cleaned{text: head, at: -1, end: -1}, maxOutput/2, false)
	text, cut := c.cut(body, maxOutput-len(head), true)
	if head+text == "" {
		return
	}
	if factsCut || headCut || !known && (cut || strings.Contains(body.text, storeCut)) {
		c.miss(field, ReasonCut)
	}
	c.add(field, head+text, strings.Join(top, "\n")+"\n\n"+body.text, cut || headCut || factsCut)
}

// toolText is what the tool wrote about a finding, else the first text recorded
// of it; file is set when that is lines of a file. anchors are what the records
// say was found.
func toolText(code codeview.Reader, rec evidencedom.ForAI, withExchange bool) (raw string, file *evidencedom.File, anchors []string) {
	raw = rec.Output
	for _, r := range rec.Items {
		if r == nil || r.Item.HTTP != nil || r.Role == evidencedom.RoleBaseline || r.Role == evidencedom.RoleVerification {
			continue
		}
		anchors = append(anchors, r.Item.Extracted...)
		if strings.TrimSpace(raw) == "" {
			raw = itemText(code, r.Item, withExchange)
			file = r.Item.File
		}
	}
	return raw, file, anchors
}

// toolBody cleans the text of a tool. known: the place the check matched is in it.
func (c *composer) toolBody(raw string, file *evidencedom.File, anchors []string, cve string, list func(string) []edit) (body cleaned, known bool) {
	const field = aipolicy.FieldFindingOutput
	body = cleaned{at: -1, end: -1}
	text := c.seen(raw)
	if file != nil { // a hidden character in a name must not keep its value
		text = codesecret.Mask(text, file.Path)
	}
	// Without lines of a file this is what a tool wrote, which can quote them.
	if file == nil || file.Snippet == "" {
		if c.finding.FilePath() != "" {
			text = c.code.Text("", 0, text)
		}
		if file != nil && file.Path != "" {
			text = c.code.Text(file.Path, 0, text)
		}
	}
	switch {
	case strings.TrimSpace(raw) == "":
		return body, false
	case unreadable(raw) || encoded(text):
		c.miss(field, ReasonUnsafe)
	case textSignIn(text):
		c.miss(field, ReasonLogin)
	default:
		at, end := find(text, anchors)
		if known = at >= 0; !known { // the number is a good place to cut around, and no proof
			at, end = find(text, []string{cve})
		}
		edits := append(textEdits(text), jsonPlaces(text)...)
		if list != nil {
			edits = append(edits, list(text)...)
		}
		body = c.apply(text, edits, at, end)
		if body.gone {
			c.miss(field, ReasonMatchRemoved)
		}
	}
	return body, known
}

// removed says why the body of the answer or of the request did not go, or lost
// the matched text; "" when both went.
func (c *composer) removed() Reason {
	for _, m := range c.e.Missing {
		switch m.Reason {
		case ReasonLogin, ReasonMatchRemoved, ReasonUnsafe:
			return m.Reason
		}
	}
	return ""
}

func itemText(code codeview.Reader, it evidencedom.Item, withExchange bool) string {
	switch {
	case it.Kind == evidencedom.KindScreenshot, it.Kind == evidencedom.KindCurl && withExchange:
		return ""
	case it.File != nil && it.File.Snippet != "":
		return code.Text(it.File.Path, it.File.StartLine, it.File.Snippet)
	case it.Command != "" && it.Text != "":
		return "$ " + it.Command + "\n" + it.Text
	case it.Command != "":
		return "$ " + it.Command
	}
	return it.Text
}

// jsonPlaces: a tool that prints JSON is read like a body.
func jsonPlaces(text string) []edit {
	if edits, ok := jsonEdits(text); ok {
		return edits
	}
	return nil
}

// textSignIn reports a request inside a text that signs in: the end of its
// body and of the answer cannot be told from the rest.
func textSignIn(text string) bool {
	for _, m := range requestLineRE.FindAllStringSubmatchIndex(text, -1) {
		q := evidencedom.HTTPRequest{Method: text[m[2]:m[3]], URL: text[m[4]:m[5]]}
		if isSignIn(&q) || holdsPassword(text[m[1]:]) {
			return true
		}
	}
	return false
}

func find(text string, wanted []string) (at, end int) {
	for _, w := range wanted {
		if w = strings.TrimSpace(w); len(w) < 4 {
			continue
		}
		if i := strings.Index(text, w); i >= 0 {
			return i, i + len(w)
		}
	}
	return -1, -1
}

// withoutHosts replaces the asset's own names, as whole names.
func withoutHosts(text string, hosts []string) string {
	hosts = slices.Clone(hosts)
	sort.SliceStable(hosts, func(i, j int) bool { return len(hosts[i]) > len(hosts[j]) })
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSpace(h)); len(h) < 4 {
			continue
		}
		lower := strings.ToLower(text)
		if len(lower) != len(text) { // a letter that changes its size
			lower = text
		}
		var b strings.Builder
		pos := 0
		for {
			i := strings.Index(lower[pos:], h)
			if i < 0 {
				break
			}
			i += pos
			to := i + len(h)
			b.WriteString(text[pos:i])
			if ownName(lower, i, to) {
				b.WriteString("[host]")
			} else {
				b.WriteString(text[i:to])
			}
			pos = to
		}
		b.WriteString(text[pos:])
		text = b.String()
	}
	return text
}

func ownName(s string, a, b int) bool {
	letter := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' }
	if a > 0 && (letter(s[a-1]) || s[a-1] == '.') {
		return false
	}
	return b >= len(s) || !letter(s[b]) && (s[b] != '.' || b+1 >= len(s) || !letter(s[b+1]))
}

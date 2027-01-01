package findingdetails

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// A leaked secret for an application: everything a person needs to judge it,
// and never the value (docs/specs/mcp-finding-details.md, R36 to R42).
//
// The platform does not have the value, so it cannot look for it. The scanner
// hid it while it had it. Here a text leaves only when that can be seen: a mask
// stands where the secret was reported, and the rules of ctis.SecretLines find
// nothing more to hide. When in doubt the text stays inside.

const (
	// ReasonNotLocated: nobody can tell that the value is hidden in the text.
	ReasonNotLocated Reason = "secret_not_located"
	// ReasonWordsHidden: words that could be the value are hidden in the text.
	ReasonWordsHidden Reason = "words_hidden"

	secretMatch = "secret_match"
	secretLines = "secret_lines"

	// hiddenWord stands in place of a word or a part of a path.
	hiddenWord = "[hidden]"

	whereInFiles = "in_files"
	whereHistory = "only_in_history"
	whereUnknown = "unknown"
)

const (
	secretNote = "The value is hidden on purpose and is not sent. Evidence is recorded. Judge by the rule, the names, the lines and the facts, " +
		"and do not report that evidence is missing because the value is hidden."
	nextScan       = "This finding is from a scan that did not read the lines around the secret; a new scan may bring the lines."
	nextOff        = "Reading code is switched off for this scan (OPENCTEM_CODE_SNIPPETS or SENSOR_CODE_SNIPPETS), so there are no lines."
	nextHistory    = "The secret is only in the history, not in the current files, so there are no lines around it. It can still work until it is revoked."
	nextUnreadable = "The scanner could not read the lines around the secret."
)

// Secret is what an application is told of a leaked secret. The kind, the
// rule, the names and the facts are what the scanner reported: whoever writes
// the scanned file controls them.
type Secret struct {
	Kind    string `json:"kind,omitempty"`
	Service string `json:"service,omitempty"`
	Rule    string `json:"rule,omitempty"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	// Where says whether the last scan found it in the files or only in the history.
	Where       string     `json:"where"`
	FirstSeenAt *time.Time `json:"first_seen_at,omitempty"`
	LastSeenAt  *time.Time `json:"last_seen_at,omitempty"`
	// Match and Lines have the value replaced; FirstLine is the number of the
	// first of Lines.
	Match     string `json:"match,omitempty"`
	Lines     string `json:"lines,omitempty"`
	FirstLine int    `json:"first_line,omitempty"`
	// Placeholder: the scanner says that the value cannot be a secret, or is an
	// example from a documentation.
	Placeholder *bool `json:"placeholder,omitempty"`
	Passphrase  *bool `json:"passphrase,omitempty"`
	// Works is the result of a check the platform ran itself.
	Works     *bool      `json:"works,omitempty"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	// ReportedRevoked is a claim of the report.
	ReportedRevoked bool   `json:"reported_revoked,omitempty"`
	Note            string `json:"note"`
	// Next says why there are no lines, and what would bring them.
	Next string `json:"next,omitempty"`
}

func (b *builder) secret(f *vulnerability.Finding) {
	facts := f.SecretFacts()
	s := &Secret{Kind: plainName(f.SecretType()), Service: plainName(f.SecretService()), Rule: b.ruleName(f), File: secretPath(f), Line: f.StartLine(),
		Where: whereUnknown, Placeholder: facts.Placeholder, Passphrase: facts.Passphrase, Note: secretNote}
	if at := f.FirstDetectedAt(); !at.IsZero() {
		s.FirstSeenAt = &at
	}
	if at := f.LastSeenAt(); !at.IsZero() {
		s.LastSeenAt = &at
	}
	if v := f.SecretValid(); v != nil {
		s.Works, s.CheckedAt = v, f.SecretVerifiedAt()
	}
	if v := f.SecretRevoked(); v != nil {
		s.ReportedRevoked = *v
	}
	switch {
	case f.SecretInHistoryOnly() || facts.Lines == ctis.SecretLinesNotInFiles:
		s.Where = whereHistory
	case facts.Lines == ctis.SecretLinesAround || facts.Lines == ctis.SecretLinesWholeFile:
		s.Where = whereInFiles
	}
	if s.Match = b.readableSecret(secretMatch, f.Snippet(), f.FilePath(), f.StartLine(), masked); s.Match == "" {
		b.leave(secretMatch, b.whyNoCode(f.Snippet()))
	}
	if s.Where == whereInFiles {
		at := place{first: f.ContextStartLine(), from: f.StartLine(), to: max(f.StartLine(), f.EndLine())}
		if s.Lines = b.readableSecret(secretLines, f.ContextSnippet(), f.FilePath(), f.ContextStartLine(), at.masked); s.Lines != "" {
			s.FirstLine = f.ContextStartLine()
		}
	}
	if s.Lines == "" {
		b.leave(secretLines, b.whyNoCode(f.ContextSnippet()))
		s.Next = whyNoLines(f, facts.Lines, s.Where)
	}
	b.d.Secret = s
}

// whyNoLines names a new scan only where one can bring the lines: the finding
// is open, from a scanner of secrets, at a line of a file, and the last scan
// did not say why it read none.
func whyNoLines(f *vulnerability.Finding, state, where string) string {
	switch {
	case where == whereHistory:
		return nextHistory
	case state == ctis.SecretLinesOff:
		return nextOff
	case state == ctis.SecretLinesUnreadable:
		return nextUnreadable
	case state == "" && f.IsOpen() && f.Source() == vulnerability.FindingSourceSecret && f.FilePath() != "" && f.StartLine() > 0 && !f.AssetOutOfScope():
		return nextScan
	}
	return ""
}

// whyNoCode is why stored code of a leaked secret is not in the answer.
func (b *builder) whyNoCode(stored string) Reason {
	if stored != "" && !b.read.Checked() {
		return ReasonNotChecked
	}
	return ReasonNotLocated
}

// readableSecret returns code around a secret, "" when it is not certain that the
// value is hidden in it.
func (b *builder) readableSecret(name, stored, file string, first int, hidden func(string) bool) string {
	if strings.TrimSpace(stored) == "" || ctis.SecretLines(stored) != stored || !hidden(stored) {
		return ""
	}
	// What a reader does not see goes first: a rule could miss a word it splits.
	seen, unseen := safetext.CleanForModel(stored)
	shown := codeview.OnlyMasks(codesecret.Mask(ctis.SecretLines(seen), file))
	// The lines of the other leaked secrets of the file are hidden as strictly.
	if shown = b.read.Stored(first, shown); shown == "" {
		return ""
	}
	shown = cleanAroundKeys(shown)
	b.suspect(name, unseen || aiprompt.CleanCode(seen).Suspicious)
	lines := strings.Split(strings.TrimRight(shown, "\n"), "\n")
	if len(lines) > MaxCodeLines {
		lines = lines[:MaxCodeLines]
		b.leave(name, ReasonCut)
	}
	return strings.Join(lines, "\n")
}

var (
	maskRE    = regexp.MustCompile(`[*•]{3,}`)
	keyLine   = regexp.MustCompile(`^\s*-----(?:BEGIN|END) (?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----\s*$`)
	hiddenKey = regexp.MustCompile(`^\s*\[hidden, ([0-9]{1,6}) lines\]\s*$`)
)

// cleanAroundKeys is clean for code that shows the first and last line of a
// private key: clean takes those for the key itself.
func cleanAroundKeys(s string) string {
	var out, part []string
	flush := func() {
		if len(part) > 0 {
			out, part = append(out, clean(strings.Join(part, "\n"))), nil
		}
	}
	for line := range strings.SplitSeq(s, "\n") {
		if keyLine.MatchString(line) || hiddenKey.MatchString(line) {
			flush()
			out = append(out, line)
			continue
		}
		part = append(part, line)
	}
	flush()
	return strings.Join(out, "\n")
}

// masked: something is hidden in a piece of code.
func masked(s string) bool {
	return maskRE.MatchString(s) || strings.Contains(s, ctis.HiddenLine) || slices.ContainsFunc(strings.Split(s, "\n"), hiddenKey.MatchString)
}

// place is where the secret was reported, and the number of the first line.
type place struct{ first, from, to int }

// masked: something is hidden on a reported line. The mark of a hidden key
// counts for the lines it stands for, and for the BEGIN line above it.
func (p place) masked(s string) bool {
	if p.first <= 0 || p.from < p.first {
		return false
	}
	at := p.first
	for line := range strings.SplitSeq(s, "\n") {
		from, last := at, at
		if m := hiddenKey.FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[1])
			from, last = at-1, at+max(n, 1)-1
		}
		if last >= p.from && from <= p.to && masked(line) {
			return true
		}
		at = last + 1
	}
	return false
}

var plainNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9 _.\-]{0,63}$`)

// plainName is a kind or a service, "" when it does not have the form of one.
func plainName(s string) string {
	s = strings.TrimSpace(s)
	if !plainNameRE.MatchString(strings.ToLower(s)) || hideParts(s, " ") != s {
		return ""
	}
	return s
}

func (b *builder) ruleName(f *vulnerability.Finding) string {
	name := f.RuleName()
	if strings.TrimSpace(name) == "" {
		name = f.RuleID()
	}
	seen, _ := safetext.CleanForModel(name)
	b.suspect("secret_rule", aiprompt.Clean(name).Suspicious)
	return safetext.SingleLine(clean(hideParts(seen, titleSeps)), safetext.MaxTitleRunes)
}

// The words of a name or a path that may be a secret: what ctis.SecretLines
// hides, and a little more, so that the same condition can be said in SQL
// (secretWordSQL in filter.go).
var (
	longWord = regexp.MustCompile(`[A-Za-z0-9+=_\-]{14,}`)
	digitRE  = regexp.MustCompile(`[0-9]`)
	letterRE = regexp.MustCompile(`[A-Za-z]`)
	mixedRE  = regexp.MustCompile(`[a-z][A-Z]`)
	veryLong = regexp.MustCompile(`[A-Za-z0-9+=_\-]{40,}`)
)

func mayBeSecret(word string) bool {
	if ctis.SecretLines(word) != word || veryLong.MatchString(word) {
		return true
	}
	for _, w := range longWord.FindAllString(word, -1) {
		if letterRE.MatchString(w) && len(digitRE.FindAllString(w, 3)) == 3 && !dated.MatchString(w) || len(mixedRE.FindAllString(w, 4)) == 4 {
			return true
		}
	}
	return false
}

// dated is a word with a date or a number of a migration and otherwise plain:
// "20261229190000_finding_checks", "report-2026-12-30".
var dated = regexp.MustCompile(`^(?:[a-z]+[_\-])*[0-9]{4}(?:[0-9]{4}|[0-9]{10}|-[0-9]{2}-[0-9]{2})(?:[_\-][a-z]+)*$`)

const titleSeps = " \t\n/\\:,;()<>[]{}'\"`|"

// hideParts replaces each part of s, between the characters of seps, that may
// be a secret.
func hideParts(s, seps string) string {
	var out strings.Builder
	for s != "" {
		end := strings.IndexAny(s, seps)
		if end < 0 {
			end = len(s)
		}
		if part := s[:end]; part != "" && mayBeSecret(part) {
			out.WriteString(hiddenWord)
		} else {
			out.WriteString(part)
		}
		if end < len(s) {
			out.WriteByte(s[end])
			end++
		}
		s = s[end:]
	}
	return out.String()
}

// secretPath is the place of a leaked secret without what may be the value.
func secretPath(f *vulnerability.Finding) string {
	seen, _ := safetext.CleanForModel(f.FilePath())
	seen = strings.TrimSpace(seen)
	if addressRE.MatchString(seen) {
		seen, _ = Address(seen, false)
	}
	return safetext.Truncate(clean(hideParts(seen, `/\`)), maxPlace)
}

// maxRowPlace bounds the place shown on one row of a list.
const maxRowPlace = 400

// RowPlace is a file path for one row of a list: one line without control
// characters, each part that may be a secret replaced, truncated.
func RowPlace(path string) string {
	seen := oneLine(path)
	if addressRE.MatchString(seen) {
		seen, _ = Address(seen, false)
	}
	return safetext.Truncate(clean(hideParts(seen, `/\ `)), maxRowPlace)
}

// RowName is a name for one row of a list.
func RowName(name string) string { return safetext.Truncate(oneLine(name), maxRowPlace) }

func oneLine(s string) string {
	s, _ = safetext.CleanForModel(s)
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s))
}

// Title is a title of f as an application is sent it, before the rules for
// every text of an answer. whole: see Address.
func Title(f *vulnerability.Finding, title string, whole bool) string {
	if leakedSecret(f) {
		seen, _ := safetext.CleanForModel(InText(title, false))
		return hideParts(seen, titleSeps)
	}
	return InText(title, whole)
}

// SecretTitle is Title for a text that is, or can be, about a leaked secret:
// the name of a task, or the title of a finding whose kind is not known.
func SecretTitle(title string) string {
	seen, _ := safetext.CleanForModel(InText(title, false))
	return hideParts(rotateHash.ReplaceAllString(seen, "$1"), titleSeps)
}

// rotateHash is the beginning of the keyed hash the platform puts at the end of
// the title of a group of one secret (remediation.secretTitle).
var rotateHash = regexp.MustCompile(`(?i)(\brotate the leaked (?:.* )?secret) [0-9a-f]{1,64}\b`)

// SecretTarget is the address a leaked secret was found at.
func SecretTarget(f *vulnerability.Finding, address string) (shown string, incomplete, ok bool) {
	if !leakedSecret(f) {
		return "", false, false
	}
	shown, incomplete = Address(address, false)
	hidden := hideParts(shown, "/?&;")
	return hidden, incomplete || hidden != shown, true
}

const (
	// minRecognized is the length from which a value cannot be overlooked in a
	// sentence. It is above maxWord, so no value of that length stays as a word.
	minRecognized = 16
	maxWord       = 13
)

// unsureKind are kinds whose value can be a plain word or a phrase, and those
// that say nothing about it.
var unsureKind = regexp.MustCompile(`pass|pwd|phrase|mnemonic|seed|credential|generic|keyword|basic|login|user|unknown|other|custom|connection|uri|url|entropy|^secret$`)

// recognizable: the value of f could not be overlooked in a sentence.
func recognizable(f *vulnerability.Finding) bool {
	kind, facts := strings.ToLower(f.SecretType()), f.SecretFacts()
	return kind != "" && !unsureKind.MatchString(kind) && (facts.Length >= minRecognized || facts.KeyLines > 1)
}

var (
	aWord     = regexp.MustCompile(`^(?:\p{Lu}?[\p{Ll}\p{M}]*|\p{Lu}{1,5}s?|[0-9]{1,4})$`)
	knownWord = regexp.MustCompile(`^(?:CVE-[0-9]{4}-[0-9]{4,7}|CWE-[0-9]{1,4}|[0-9]{4}-[0-9]{2}-[0-9]{2})$`)
	// matchName is the name in front of a hidden value.
	matchName = regexp.MustCompile("([A-Za-z_][A-Za-z0-9_.\\-]{0,63})[\"'`]?\\s*[:=]\\s*[\"'`]?[^\\s*]{0,12}\\*{3,}")
)

// secretWords hides in a text about a leaked secret every word that could be
// the value or a part of it: all but plain words, small numbers and what the
// application is told anyway. ok is false when nothing of the text may leave.
func secretWords(f *vulnerability.Finding, s string) (text string, hid, ok bool) {
	if !recognizable(f) {
		return "", false, false
	}
	path := secretPath(f)
	known := map[string]bool{path: true, path[strings.LastIndexAny(path, `/\`)+1:]: true, plainName(f.SecretType()): true, plainName(f.RuleID()): true}
	if m := matchName.FindStringSubmatch(codeview.OnlyMasks(codesecret.Mask(f.Snippet(), f.FilePath()))); len(m) > 1 && !mayBeSecret(m[1]) {
		known[m[1]] = true
	}
	seen, _ := safetext.CleanForModel(s)
	text = eachWord(seen, func(w string) string {
		if !plainWord(w, known) {
			hid = true
			return hiddenWord
		}
		return w
	})
	return text, hid, true
}

// plainWord: w, without the signs around it, is an ordinary word, two of them
// joined, a small number, or known.
func plainWord(w string, known map[string]bool) bool {
	bare := strings.TrimFunc(w, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	switch {
	case bare == "":
		return len(w) <= 3
	case len(w)-len(bare) > 6:
		return false
	case known[bare] || knownWord.MatchString(bare):
		return true
	case utf8.RuneCountInString(bare) > maxWord:
		return false
	}
	parts := strings.FieldsFunc(bare, func(r rune) bool { return r == '-' || r == '\'' || r == '/' })
	return !slices.ContainsFunc(parts, func(p string) bool { return !aWord.MatchString(p) })
}

// eachWord replaces what stands between white space.
func eachWord(s string, f func(string) string) string {
	var out strings.Builder
	from := -1
	for i, r := range s {
		switch space := unicode.IsSpace(r); {
		case space && from >= 0:
			out.WriteString(f(s[from:i]))
			from = -1
			out.WriteRune(r)
		case space:
			out.WriteRune(r)
		case from < 0:
			from = i
		}
	}
	if from >= 0 {
		out.WriteString(f(s[from:]))
	}
	return out.String()
}

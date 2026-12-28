package migrate

import (
	"errors"
	"slices"
	"strings"
)

// How a migration file ends decides what a failure leaves behind. PostgreSQL
// runs a whole file sent as one batch in one transaction, so a file without
// transaction control of its own is applied completely or not at all. This
// file reads the SQL the way PostgreSQL splits it into statements, so that the
// "END;" of a function body, a word in a comment or in a string is never taken
// for the end of a transaction.

// ownTransaction says why a file does not run as one transaction ("" when it
// does): the statement that ends or starts one. A file that cannot be read to
// its end is reported too: nothing may be claimed about it.
func ownTransaction(sqlText string) string {
	stmts, err := splitSQL(sqlText)
	if err != nil {
		return "unreadable: " + err.Error()
	}
	for _, s := range stmts {
		if why := s.ownTransaction(); why != "" {
			return why
		}
	}
	return ""
}

// ownTransaction is the reason for one statement, "" for none.
func (s sqlStatement) ownTransaction() string {
	if s.changesQuoting() {
		return "unreadable: it changes " + quotingSetting
	}
	first, second := s.word(0), s.word(1)
	switch first {
	case "begin", commitWord, "end", "abort":
		return strings.ToUpper(first)
	case "rollback":
		i := 1
		if second == "work" || second == "transaction" {
			i = 2
		}
		if s.word(i) == "to" {
			return "" // a savepoint: the transaction goes on
		}
		return "ROLLBACK"
	case "start", "prepare":
		if second == "transaction" {
			return strings.ToUpper(first) + " TRANSACTION"
		}
	case "call", "vacuum", "cluster", "reindex":
		// Alone in its file, each may commit in steps.
		return strings.ToUpper(first)
	case "do":
		// Alone in its file, a DO block may commit too.
		for _, body := range s.strings {
			if why := bodyCommits(body); why != "" {
				return why
			}
		}
	}
	return ""
}

// quotingSetting: with it off, a backslash escapes a quote in every string, and
// the rest of the file reads differently.
const quotingSetting = "standard_conforming_strings"

func (s sqlStatement) changesQuoting() bool {
	if s.word(0) == "set" && slices.Contains(s.words, quotingSetting) {
		return s.words[len(s.words)-1] != "on"
	}
	return slices.Contains(s.strings, quotingSetting)
}

// bodyCommits says how the body of a DO block may commit.
func bodyCommits(body string) string {
	stmts, err := splitSQL(body)
	if err != nil {
		return "unreadable: DO body: " + err.Error()
	}
	for _, s := range stmts {
		for i := range s.words {
			switch w := s.word(i); {
			case w == commitWord && i > 0 && s.word(i-1) == "on":
				// CREATE TEMP TABLE ... ON COMMIT DROP
			case w == commitWord || w == "rollback" || w == "call":
				return "DO with " + strings.ToUpper(w)
			case w == "do" && (s.word(i+1) == stringWord || s.word(i+1) == "language"):
				return "DO with DO"
			}
		}
	}
	return ""
}

// sqlStatement is one statement: its words in lower case, with punctuation
// left out and a mark for each quoted part.
type sqlStatement struct {
	words   []string
	strings []string // the contents of its string constants, in order
}

const (
	stringWord = "'" // a string constant, of any quoting
	nameWord   = `"` // a quoted name: never a keyword
	commitWord = "commit"
)

func (s sqlStatement) word(i int) string {
	if i < len(s.words) {
		return s.words[i]
	}
	return ""
}

// routine reports whether the statement creates a function or a procedure,
// whose body may be written without quotes: BEGIN ATOMIC ...; ...; END.
func (s sqlStatement) routine() bool {
	i := 1
	if s.word(1) == "or" && s.word(2) == "replace" {
		i = 3
	}
	return s.word(0) == "create" && (s.word(i) == "function" || s.word(i) == "procedure")
}

var (
	errOpenString  = errors.New("a string is not closed")
	errOpenName    = errors.New("a quoted name is not closed")
	errOpenComment = errors.New("a block comment is not closed")
	errOpenBody    = errors.New("a BEGIN ATOMIC body is not closed")
	errOpenParen   = errors.New("a parenthesis is not closed")
)

// sqlReader splits SQL into statements.
type sqlReader struct {
	src    string
	pos    int
	parens int
	depth  int // open BEGIN ATOMIC and CASE of an unquoted routine body
	cur    sqlStatement
	out    []sqlStatement
}

// splitSQL splits a batch at the semicolons that end a statement: not those in
// quotes, comments, parentheses (CREATE RULE) or a BEGIN ATOMIC body.
func splitSQL(src string) ([]sqlStatement, error) {
	r := &sqlReader{src: src}
	for r.pos < len(src) {
		if err := r.next(); err != nil {
			return nil, err
		}
	}
	switch {
	case r.depth > 0:
		return nil, errOpenBody
	case r.parens > 0:
		return nil, errOpenParen
	}
	r.endStatement()
	return r.out, nil
}

func (r *sqlReader) endStatement() {
	if len(r.cur.words) > 0 {
		r.out = append(r.out, r.cur)
	}
	r.cur = sqlStatement{}
}

func (r *sqlReader) rest() string { return r.src[r.pos:] }

// next reads one token.
func (r *sqlReader) next() error {
	rest := r.rest()
	c := rest[0]
	switch {
	case strings.HasPrefix(rest, "--"):
		r.skipLine()
	case strings.HasPrefix(rest, "/*"):
		return r.skipBlockComment()
	case c == '\'':
		return r.readString(false)
	case c == '"':
		return r.readName()
	case c == '$':
		return r.readDollar()
	case isWordStart(c) || isDigit(c):
		return r.readWord()
	case c == '(':
		r.parens++
		r.pos++
	case c == ')':
		r.parens = max(r.parens-1, 0)
		r.pos++
	case c == ';':
		r.pos++
		if r.parens == 0 && r.depth == 0 {
			r.endStatement()
		}
	default:
		r.pos++
	}
	return nil
}

func (r *sqlReader) skipLine() {
	if i := strings.IndexAny(r.rest(), "\r\n"); i >= 0 {
		r.pos += i
		return
	}
	r.pos = len(r.src)
}

// skipBlockComment skips a block comment; PostgreSQL nests them.
func (r *sqlReader) skipBlockComment() error {
	for open := 0; r.pos < len(r.src); {
		switch rest := r.rest(); {
		case strings.HasPrefix(rest, "/*"):
			open++
			r.pos += 2
		case strings.HasPrefix(rest, "*/"):
			open--
			r.pos += 2
			if open == 0 {
				return nil
			}
		default:
			r.pos++
		}
	}
	return errOpenComment
}

// readString reads '...' from its opening quote: a doubled quote is a quote inside it, and
// with escapes (E'...') so is a quote after a backslash.
func (r *sqlReader) readString(escapes bool) error {
	r.pos++
	var body strings.Builder
	for r.pos < len(r.src) {
		c := r.src[r.pos]
		switch {
		case escapes && c == '\\' && r.pos+1 < len(r.src):
			body.WriteByte(r.src[r.pos+1])
			r.pos += 2
		case c != '\'':
			body.WriteByte(c)
			r.pos++
		case strings.HasPrefix(r.rest(), "''"):
			body.WriteByte('\'')
			r.pos += 2
		default:
			r.pos++
			if r.continues() {
				continue // reading the next part of the same constant
			}
			r.addString(body.String())
			return nil
		}
	}
	return errOpenString
}

// continues moves past the opening quote of the next part of a constant: parts
// with a line break between them are one constant, with the first one's
// escapes.
func (r *sqlReader) continues() bool {
	start, lineBreak := r.pos, false
	for r.pos < len(r.src) {
		switch c := r.src[r.pos]; {
		case c == '\n' || c == '\r':
			lineBreak = true
			r.pos++
		case c == ' ' || c == '\t' || c == '\f' || c == '\v':
			r.pos++
		case strings.HasPrefix(r.rest(), "--"):
			r.skipLine()
		case c == '\'' && lineBreak:
			r.pos++
			return true
		default:
			r.pos = start
			return false
		}
	}
	r.pos = start
	return false
}

func (r *sqlReader) addString(body string) {
	r.cur.words = append(r.cur.words, stringWord)
	r.cur.strings = append(r.cur.strings, body)
}

func (r *sqlReader) readName() error {
	for r.pos++; r.pos < len(r.src); r.pos++ {
		if r.src[r.pos] != '"' {
			continue
		}
		if strings.HasPrefix(r.rest(), `""`) {
			r.pos++
			continue
		}
		r.pos++
		r.cur.words = append(r.cur.words, nameWord)
		return nil
	}
	return errOpenName
}

// readDollar reads $$...$$ or $tag$...$tag$; any other $ is a parameter ($1).
func (r *sqlReader) readDollar() error {
	rest := r.rest()
	end := 1
	for end < len(rest) && (isWordStart(rest[end]) || (end > 1 && isDigit(rest[end]))) {
		end++
	}
	if end == len(rest) || rest[end] != '$' {
		r.pos++
		return nil
	}
	tag, body := rest[:end+1], rest[end+1:]
	i := strings.Index(body, tag)
	if i < 0 {
		return errOpenString
	}
	r.addString(body[:i])
	r.pos += len(tag) + i + len(tag)
	return nil
}

func (r *sqlReader) readWord() error {
	rest := r.rest()
	end := 1
	for end < len(rest) && (isWordStart(rest[end]) || isDigit(rest[end]) || rest[end] == '$') {
		end++
	}
	w := strings.ToLower(rest[:end])
	r.pos += end
	if w == "e" && strings.HasPrefix(r.rest(), "'") {
		return r.readString(true)
	}
	if r.parens == 0 && r.cur.routine() {
		switch {
		case w == "atomic" && r.depth == 0 && len(r.cur.words) > 0 && r.cur.words[len(r.cur.words)-1] == "begin":
			r.depth = 1
		case w == "case" && r.depth > 0:
			r.depth++
		case w == "end" && r.depth > 0:
			r.depth--
		}
	}
	r.cur.words = append(r.cur.words, w)
	return nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isWordStart(c byte) bool {
	return c == '_' || c >= 0x80 || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

package main

import (
	"regexp"
	"strings"
)

// statements splits a migration file into its top-level statements,
// normalised for matching: comments removed, the body of every
// dollar-quoted string (function and DO bodies) and every quoted literal
// replaced by a placeholder, whitespace collapsed to one space, lowercase.
// Double-quoted identifiers keep their text without the quotes.
//
// Function bodies are dropped on purpose: a statement there runs when the
// function is called, not when the migration runs, and a DO block that loops
// over batches is the batching pattern itself.
//
// The body of a DO block runs with the migration, so its statements are
// returned too, marked inDo and cut to start at their first keyword the
// rules match on (a body piece begins with BEGIN or a label).
func statements(src string) []stmt {
	var out, inner []stmt
	var b strings.Builder
	flush := func() {
		s := normalise(b.String())
		if s != "" {
			out = append(out, stmt{text: s})
		}
		out = append(out, inner...)
		inner = nil
		b.Reset()
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '-' && strings.HasPrefix(src[i:], "--"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
			} else {
				i += 2 + end + 2
			}
			b.WriteByte(' ')
		case c == '\'':
			// A literal ('' is an escaped quote inside it).
			i++
			for i < len(src) {
				if src[i] == '\'' {
					if i+1 < len(src) && src[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteString("'?'")
		case c == '"':
			end := strings.IndexByte(src[i+1:], '"')
			if end < 0 {
				i = len(src)
				break
			}
			b.WriteString(src[i+1 : i+1+end])
			i += 1 + end + 1
		case c == '$':
			if tag := dollarTag(src[i:]); tag != "" {
				end := strings.Index(src[i+len(tag):], tag)
				body := ""
				if end < 0 {
					body, i = src[i+len(tag):], len(src)
				} else {
					body = src[i+len(tag) : i+len(tag)+end]
					i += len(tag) + end + len(tag)
				}
				if head := normalise(b.String()); head == "do" || strings.HasPrefix(head, "do ") {
					for _, s := range statements(body) {
						if t := doStatement(s.text); t != "" {
							inner = append(inner, stmt{text: t, inDo: true})
						}
					}
				}
				b.WriteString(" $body$ ")
				break
			}
			b.WriteByte(c)
			i++
		case c == ';':
			flush()
			i++
		default:
			b.WriteByte(c)
			i++
		}
	}
	flush()
	return out
}

// stmt is one normalised statement; inDo: it is in the body of a DO block.
type stmt struct {
	text string
	inDo bool
}

func normalise(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

var doKeywordRe = regexp.MustCompile(`\b(alter table|create (?:unique )?index|update|delete from) `)

// doStatement is a piece of a DO body from its first statement keyword the
// rules know, or "" when it has none.
func doStatement(s string) string {
	loc := doKeywordRe.FindStringIndex(s)
	if loc == nil {
		return ""
	}
	return s[loc[0]:]
}

var dollarTagRe = regexp.MustCompile(`^\$[A-Za-z_]?[A-Za-z0-9_]*\$`)

// dollarTag is the opening tag ($$ or $name$) at the start of s, or "".
func dollarTag(s string) string {
	return dollarTagRe.FindString(s)
}

// ident is one possibly schema-qualified name in a normalised statement.
const ident = `([a-z0-9_]+(?:\.[a-z0-9_]+)?)`

// tableName drops the public schema, so public.findings and findings match.
func tableName(s string) string {
	return strings.TrimPrefix(s, "public.")
}

var (
	createTableRe = regexp.MustCompile(`^create (?:(?:global |local )?(?:temp|temporary|unlogged) )?(?:table|materialized view) (?:if not exists )?` + ident)
	createIndexRe = regexp.MustCompile(`^create (unique )?index (concurrently )?(?:(?:if not exists )?[a-z0-9_]+ )?on (only )?` + ident)
	alterTableRe  = regexp.MustCompile(`^alter table (?:if exists )?(?:only )?` + ident + ` (.*)$`)
	updateRe      = regexp.MustCompile(`^(?:with .*\) ?)?update (?:only )?` + ident)
	deleteRe      = regexp.MustCompile(`^(?:with .*\) ?)?delete from (?:only )?` + ident)

	// Inside the ALTER TABLE action list.
	addFKOrCheckRe  = regexp.MustCompile(`\badd (?:constraint ([a-z0-9_]+) )?(foreign key|check)\b`)
	addUniqueOrPKRe = regexp.MustCompile(`\badd (?:constraint [a-z0-9_]+ )?(unique|primary key)\b`)
	addNotNullCheck = regexp.MustCompile(`\badd constraint ([a-z0-9_]+) check \( ?\(? ?([a-z0-9_]+) is not null ?\)? ?\)`)
	validateRe      = regexp.MustCompile(`\bvalidate constraint ([a-z0-9_]+)`)
	setNotNullRe    = regexp.MustCompile(`\balter (?:column )?([a-z0-9_]+) set not null\b`)
	alterTypeRe     = regexp.MustCompile(`\balter (?:column )?([a-z0-9_]+) (?:set data )?type\b`)
	notValidRe      = regexp.MustCompile(`\bnot valid\b`)
	usingIndexRe    = regexp.MustCompile(`\busing index\b`)
	addConstraintRe = regexp.MustCompile(`\badd constraint ([a-z0-9_]+)`)
)

// actions splits the action list of an ALTER TABLE into its actions. A comma
// inside parentheses (a column list, a type modifier) does not split.
func actions(list string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(list); i++ {
		switch list[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(list[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(list[start:]))
}

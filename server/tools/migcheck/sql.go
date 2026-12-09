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
		if s := normalise(b.String()); s != "" {
			out = append(out, stmt{text: s})
		}
		out = append(out, inner...)
		inner = nil
		b.Reset()
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case strings.HasPrefix(src[i:], "--"):
			i = skipTo(src, i, "\n", 0)
		case strings.HasPrefix(src[i:], "/*"):
			i = skipTo(src, i+2, "*/", len("*/"))
			b.WriteByte(' ')
		case c == '\'':
			i = skipLiteral(src, i)
			b.WriteString("'?'")
		case c == '"':
			end := skipTo(src, i+1, `"`, 1)
			b.WriteString(strings.TrimSuffix(src[i+1:end], `"`))
			i = end
		case c == '$' && dollarTag(src[i:]) != "":
			tag := dollarTag(src[i:])
			end := skipTo(src, i+len(tag), tag, len(tag))
			body := strings.TrimSuffix(src[i+len(tag):end], tag)
			i = end
			if head := normalise(b.String()); head == "do" || strings.HasPrefix(head, "do ") {
				inner = append(inner, doStatements(body)...)
			}
			b.WriteString(" $body$ ")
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

// skipTo is the index after the next sep at or after from (keep: how much of
// sep to step over), or len(s) when there is none.
func skipTo(s string, from int, sep string, keep int) int {
	end := strings.Index(s[from:], sep)
	if end < 0 {
		return len(s)
	}
	return from + end + keep
}

// skipLiteral is the index after the quoted literal that starts at i (” is
// an escaped quote inside it).
func skipLiteral(s string, i int) int {
	for i++; i < len(s); i++ {
		if s[i] != '\'' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '\'' {
			i++
			continue
		}
		return i + 1
	}
	return len(s)
}

// doStatements are the statements of a DO body, each cut to start at its
// first keyword the rules know.
func doStatements(body string) []stmt {
	var out []stmt
	for _, s := range statements(body) {
		if t := doStatement(s.text); t != "" {
			out = append(out, stmt{text: t, inDo: true})
		}
	}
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

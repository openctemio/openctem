package aisecond

import (
	"path"
	"regexp"
	"strings"
)

// codeFile are the extensions of files that hold code. Any other file is free
// text and its content is never part of the second question.
var codeFile = map[string]bool{}

func init() {
	for _, e := range strings.Fields(".c .cc .cpp .cs .css .go .groovy .h .hpp .java .js .jsx .kt .kts .lua .m .mm .php .pl .ps1 .py .rb .rs .scala .scss .sh .sql .swift .tf .ts .tsx .vb .vue .yaml .yml .json .xml .toml .ini .conf .properties .gradle .dockerfile") {
		codeFile[e] = true
	}
}

func isCode(file string) bool {
	base := strings.ToLower(path.Base(file))
	return base == "dockerfile" || base == "makefile" || base == "jenkinsfile" || codeFile[path.Ext(base)]
}

var (
	blockComment = regexp.MustCompile(`(?s)/\*.*?(?:\*/|\z)|<!--.*?(?:-->|\z)|"""[\s\S]*?(?:"""|\z)|'''[\s\S]*?(?:'''|\z)|\(\*.*?(?:\*\)|\z)`)
	// openedAbove is the end of a comment that began before the excerpt.
	openedAbove = regexp.MustCompile(`(?s)\A.*?(?:\*/|-->)`)
	// lineComment runs to the end of its line. It takes too much rather than
	// too little: code lost here only makes the model less sure.
	lineComment = regexp.MustCompile(`(?m)//.*$|(?:^|\s)#.*$|(?:^|\s)--\s.*$|^\s*(?:;|%|\*|'|::).*$|(?i:^\s*rem\s.*$)`)
	stringLit   = regexp.MustCompile("\"(?:[^\"\\\\\n]|\\\\.)*\"|'(?:[^'\\\\\n]|\\\\.)*'|`[^`]*`")
	blankLines  = regexp.MustCompile(`\n\s*\n+`)
)

// withoutWords is the code of an excerpt without what a person wrote for
// people: comments, and strings that hold a sentence.
func withoutWords(code string) string {
	code = strings.ReplaceAll(code, "\r\n", "\n")
	// Strings first, so that "http://" in one does not read as a comment and
	// a sentence in one is gone.
	code = blockComment.ReplaceAllString(code, " ")
	if loc := openedAbove.FindStringIndex(code); loc != nil {
		code = code[loc[1]:]
	}
	code = stringLit.ReplaceAllStringFunc(code, func(s string) string {
		if len(strings.Fields(s)) > 2 {
			return `"..."`
		}
		return s
	})
	code = lineComment.ReplaceAllString(code, "")
	return strings.TrimSpace(blankLines.ReplaceAllString(code, "\n"))
}

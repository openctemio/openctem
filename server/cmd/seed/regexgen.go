package main

import (
	"regexp"
	"regexp/syntax"
	"strings"
)

// GenFromRegex returns a short string that matches pattern (a POSIX regex as
// written in a CHECK constraint), or "" when it cannot build one. The
// variant picks among alternatives and character-class members so different
// rows get different values.
func GenFromRegex(pattern string, variant int) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return ""
	}
	var b strings.Builder
	genNode(&b, re.Simplify(), variant, 0)
	out := b.String()
	if ok, _ := regexp.MatchString(pattern, out); !ok {
		return ""
	}
	return out
}

func genNode(b *strings.Builder, re *syntax.Regexp, v, depth int) {
	if depth > 40 {
		return
	}
	switch re.Op {
	case syntax.OpLiteral:
		b.WriteString(string(re.Rune))
	case syntax.OpCharClass:
		b.WriteRune(pickClass(re.Rune, v))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte('a')
	case syntax.OpCapture:
		for _, s := range re.Sub {
			genNode(b, s, v, depth+1)
		}
	case syntax.OpConcat:
		for i, s := range re.Sub {
			genNode(b, s, v+i, depth+1)
		}
	case syntax.OpAlternate:
		if len(re.Sub) > 0 {
			genNode(b, re.Sub[v%len(re.Sub)], v, depth+1)
		}
	case syntax.OpStar, syntax.OpQuest:
		// zero repetitions is always valid; one for odd variants adds variety
		if v%2 == 1 && re.Op == syntax.OpStar {
			genNode(b, re.Sub[0], v, depth+1)
		}
	case syntax.OpPlus:
		genNode(b, re.Sub[0], v, depth+1)
	case syntax.OpRepeat:
		n := re.Min
		if n < 1 && re.Max != 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			genNode(b, re.Sub[0], v+i, depth+1)
		}
	default:
		// anchors, word boundaries, empty match: nothing to emit
	}
}

func pickClass(ranges []rune, v int) rune {
	// prefer lowercase letters, then digits, then anything in the class
	prefs := []rune{'a', 'b', 'c', '1', '2', 'A', 'B', '_', '-', '.'}
	cands := []rune{}
	for _, p := range prefs {
		for i := 0; i+1 < len(ranges); i += 2 {
			if p >= ranges[i] && p <= ranges[i+1] {
				cands = append(cands, p)
				break
			}
		}
	}
	if len(cands) > 0 {
		if v < 0 {
			v = -v
		}
		return cands[v%len(cands)]
	}
	if len(ranges) > 0 {
		return ranges[0]
	}
	return 'a'
}

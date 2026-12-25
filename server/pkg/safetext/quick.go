package safetext

import "strings"

// secretWords are in every key and header name the rules of find know, by their
// first letter in lower case. A name behind one of them only counts with a ":"
// or "=" in the text.
var secretWords = map[byte][]string{
	'a': {"auth"},
	'c': {"cookie"},
	'k': {"key"},
	'p': {"passw", "pwd"},
	's': {"secret"},
	't': {"token"},
}

// secretStarts are the beginnings of what the rules find without a name.
var secretStarts = map[byte][]string{
	'-': {"-----BEGIN "},
	'A': {"AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "AIza"},
	'e': {"eyJ"},
	'g': {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
	'x': {"xox", "xapp-"},
	'y': {"ya29."},
}

// firstLetters has a mark for every byte mayHoldSecret has to look at.
var firstLetters = func() (t [256]bool) {
	for b := range secretWords {
		t[b], t[b-'a'+'A'] = true, true
	}
	for b := range secretStarts {
		t[b] = true
	}
	for _, b := range []byte("bB:=@\x7f") {
		t[b] = true
	}
	for b := range t {
		if b >= 0x80 || b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			t[b] = true
		}
	}
	return t
}()

// mayHoldSecret reports whether find can find anything in text. It reads the
// text once and is much cheaper than the rules, for the many texts without a
// secret (every log line passes here). It may say yes for nothing; it must never
// say no to a text with a secret: a new rule in find needs its word or start in
// the lists above (TestMayHoldSecret). A text with a character outside ASCII
// always counts, for the characters nobody sees.
func mayHoldSecret(text string) bool {
	var word, sep, scheme bool
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !firstLetters[c] {
			continue
		}
		switch {
		case c >= 0x7f || c < 0x20:
			return true
		case c == ':':
			sep = true
			scheme = scheme || strings.HasPrefix(text[i:], ":/") || strings.HasPrefix(text[i:], `:\/`)
		case c == '=':
			sep = true
		case c == '@':
			if scheme {
				return true
			}
		default:
			for _, s := range secretStarts[c] {
				if strings.HasPrefix(text[i:], s) {
					return true
				}
			}
			if hasWord(text[i:], "bearer") {
				return true
			}
			if !word {
				for _, w := range secretWords[c|0x20] {
					word = word || hasWord(text[i:], w)
				}
			}
		}
		if word && sep {
			return true
		}
	}
	return false
}

// hasWord reports whether text begins with the word, in any case.
func hasWord(text, word string) bool {
	return len(text) >= len(word) && strings.EqualFold(text[:len(word)], word)
}

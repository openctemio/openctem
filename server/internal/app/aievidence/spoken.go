package aievidence

import (
	"regexp"
	"strings"
	"unicode"
)

// Login data in the words of a person: a comment, a description, advice. It
// uses the rules that evidence uses (spokenRE, spoken2RE) and adds what only
// prose needs: ordinary advice about passwords has to stay.
var (
	// shortRE is "mk:", "pass:" and "pwd:".
	shortRE = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}_])(?:mk|pass|pwd)[ \t]*[:=]\s*(\S+)`)
	// bareRE is "pass X" and "pwd X" on one line.
	bareRE = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}_./-])(?:pass|pwd)[ \t]+(\S+)`)
	// statedRE: what stands before the value says that the value follows.
	statedRE = regexp.MustCompile(`(?i)(?:[:="']|(?:^|\s)(?:is|was|là|es|est|ist)\s)\s*$`)
	nextRE   = regexp.MustCompile(`^\s*(\S+)`)
)

// ordinaryWords follow "is" or ":" in advice and are no password.
var ordinaryWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`a an the this that these those its their your one same
		not no never now also still always only too very more less and or
		of to in on at from with by for when if what be being been
		required optional mandatory needed recommended possible unknown
		weak strong short long easy easily simple insufficient vulnerable
		secure insecure unsafe safe plain plaintext cleartext clear
		stored saved kept written logged sent transmitted passed returned displayed disclosed
		exposed visible leaked obtained provided included accepted rejected
		set unset empty blank missing default hashed encrypted encoded protected
		used reused known predictable hardcoded hard-coded compared checked validated
		changed unchanged reset expired correct incorrect wrong invalid valid enabled disabled
		bắt yếu mạnh mặc trống rỗng sai đúng không được bị quá một cái thông dữ chuỗi
		điều yêu cần phải đã chưa gì`) {
		m[w] = true
	}
	return m
}()

// MaskSpoken takes out a password that a text states in words.
func MaskSpoken(s string) string {
	var edits []edit
	find := func(re *regexp.Regexp, accept func(before, value string) bool) {
		for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
			if strings.HasSuffix(s[:m[0]], "/etc/") {
				continue // "/etc/passwd was found"
			}
			start, end := m[2], m[3]
			// "Password is: X": the colon is not the value. In "est X",
			// spoken2RE reads "es" and takes the "t" for the value.
			if v := s[start:end]; v == ":" || v == "=" || v == "t" && strings.HasSuffix(strings.ToLower(s[m[0]:start]), "es") {
				n := nextRE.FindStringSubmatchIndex(s[end:])
				if n == nil {
					continue
				}
				start, end = end+n[2], end+n[3]
			}
			value := s[start:end]
			// What is masked already stays as it is.
			if strings.HasPrefix(strings.TrimLeft(value, "\"'*`_("), "[") {
				continue
			}
			word := strings.TrimFunc(value, func(r rune) bool { return unicode.IsPunct(r) || unicode.IsSymbol(r) })
			if word != "" && accept(s[m[0]:start], value) {
				edits = append(edits, edit{start: start, end: end, mark: loginMark})
			}
		}
	}
	said := func(before, value string) bool {
		if !statedRE.MatchString(before) {
			return looksSecret(value)
		}
		word := strings.ToLower(strings.TrimFunc(value, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }))
		return !ordinaryWords[word] && !isFlag(word)
	}
	short := func(before, value string) bool {
		return len(value) >= 4 && !strings.Contains(value, "()") && said(before, value)
	}
	find(spokenRE, said)
	find(spoken2RE, said)
	find(shortRE, short)
	find(bareRE, func(_, value string) bool { return looksSecret(value) })
	if len(edits) == 0 {
		return s
	}
	return apply(s, edits, -1, -1).text
}

// looksSecret: a value that no sentence would have at this place.
func looksSecret(v string) bool {
	v = strings.Trim(v, "\"'*`_().,;:!?")
	if len(v) < 6 || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "-") || strings.Contains(v, "://") {
		return false
	}
	return strings.ContainsFunc(v, unicode.IsLetter) && strings.ContainsAny(v, "0123456789!@#$%^&*")
}

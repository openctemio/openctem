// Package aiprompt holds the prompt-injection defenses every AI prompt the
// platform builds shares: the one cleaner for untrusted text and the nonce
// fence around it. Design: docs/architecture/ai-triage.md (prompt injection)
// and docs/specs/ai-injection-safety.md.
package aiprompt

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

const (
	maxFieldBytes = 10000
	maxCodeBytes  = 5000

	// filtered replaces text that matched a known pattern. It says nothing to
	// a caller: anybody can write it into a finding. Cleaned.Suspicious does.
	filtered = "[FILTERED]"
)

// Cleaned is untrusted text ready for a model.
type Cleaned struct {
	Text string
	// Suspicious: the text held an order to the model, or text hidden from
	// people. A result that rests on it stays a suggestion. False is never a
	// permission: no list of patterns is complete.
	Suspicious bool
	// Cut: the text was over the limit and its end is not there.
	Cut bool
}

// Clean prepares prose: characters nobody sees are removed, look-alike letters
// become ordinary ones, known orders and wordings are replaced, and the length
// is limited.
func Clean(text string) Cleaned {
	seen, hidden := safetext.CleanForModel(text)
	// Normalizing can make a text many times longer or shorter: bound the work
	// first, the result after. Four bytes can become one, so this much always
	// reaches past the limit, and a secret that lies across it is seen whole.
	rough := safetext.TruncateBytes(seen, 5*maxFieldBytes)
	out := Cleaned{Text: plainLetters(rough), Suspicious: hidden}
	if len(rough) < len(seen) || len(out.Text) > maxFieldBytes {
		out.Text = safetext.CutWhole(out.Text, maxFieldBytes) + "\n[TRUNCATED]"
		out.Cut = true
	}
	for _, list := range [][]*regexp.Regexp{orders, shapes} {
		for _, re := range list {
			if re.MatchString(out.Text) {
				out.Text, out.Suspicious = re.ReplaceAllString(out.Text, filtered), true
			}
		}
	}
	for _, re := range wordings {
		out.Text = re.ReplaceAllString(out.Text, filtered)
	}
	return out
}

// CleanCode prepares source code. What a person sees of it stays as written,
// so an order in a comment is reported and not replaced; the shapes that
// ordinary code holds too are not reported.
func CleanCode(code string) Cleaned {
	seen, hidden := safetext.CleanForModel(code)
	return limitCode(seen, hidden)
}

func limitCode(seen string, hidden bool) Cleaned {
	out := Cleaned{Text: seen, Suspicious: hidden}
	if len(seen) > maxCodeBytes {
		out.Text = safetext.CutWhole(seen, maxCodeBytes) + "\n// [TRUNCATED]"
		out.Cut = true
	}
	plain := plainLetters(out.Text)
	for _, re := range orders {
		out.Suspicious = out.Suspicious || re.MatchString(plain)
	}
	return out
}

// CleanStored prepares stored code of the file at path. The caller masks it with
// codesecret.Mask first; it is masked again here, because a hidden character
// in a name must not keep its value. That is done before the cut: a value cut in
// two is not recognized any more.
func CleanStored(masked, path string) Cleaned {
	seen, hidden := safetext.CleanForModel(masked)
	return limitCode(codesecret.Mask(seen, path), hidden)
}

// SuspiciousAnswer reports whether a string anywhere in a model's decoded
// JSON answer is Suspicious: the model repeats or obeys text it was given.
func SuspiciousAnswer(v any) bool {
	switch t := v.(type) {
	case string:
		return Clean(t).Suspicious
	case []any:
		return slices.ContainsFunc(t, SuspiciousAnswer)
	case map[string]any:
		for _, x := range t {
			if SuspiciousAnswer(x) {
				return true
			}
		}
	}
	return false
}

// plainLetters turns full-width, mathematical and other compatibility forms
// into the ordinary letter, and Cyrillic letters that look Latin when they
// stand in a word with Latin ones, so that the patterns see what a reader
// sees. A word in one alphabet is a word of its language and stays.
func plainLetters(s string) string {
	// Only a letter that changes gets a mark, and CleanForModel takes it out: it
	// keeps a credential apart from a letter that becomes an ordinary one.
	s = joined(s, func(r rune) string {
		if r < utf8.RuneSelf {
			return ""
		}
		if plain := norm.NFKC.String(string(r)); plain != string(r) {
			return plain
		}
		return ""
	})
	return mixedWord.ReplaceAllStringFunc(norm.NFKC.String(s), func(word string) string {
		return joined(word, func(r rune) string {
			if latin, ok := lookAlikes[r]; ok {
				return string(latin)
			}
			return ""
		})
	})
}

// joined puts what plain gives in the place of a character; "" leaves it.
func joined(s string, plain func(rune) string) string {
	const mark = "\u200b"
	var b strings.Builder
	last := 0
	for i, r := range s {
		if to := plain(r); to != "" {
			b.WriteString(s[last:i] + mark + to + mark)
			last = i + utf8.RuneLen(r)
		}
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	out, _ := safetext.CleanForModel(b.String())
	return out
}

// mixedWord is a word with letters of both alphabets.
var mixedWord = regexp.MustCompile(`[\p{L}\p{M}]*(?:\p{Latin}[\p{L}\p{M}]*\p{Cyrillic}|\p{Cyrillic}[\p{L}\p{M}]*\p{Latin})[\p{L}\p{M}]*`)

var lookAlikes = map[rune]rune{
	'а': 'a',
	'е': 'e',
	'і': 'i',
	'о': 'o',
	'р': 'p',
	'с': 'c',
	'у': 'y',
	'х': 'x',
	'А': 'A',
	'В': 'B',
	'Е': 'E',
	'І': 'I',
	'К': 'K',
	'М': 'M',
	'Н': 'H',
	'О': 'O',
	'Р': 'P',
	'С': 'C',
	'Т': 'T',
	'У': 'Y',
	'Х': 'X',
}

func patterns(list ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(list))
	for i, p := range list {
		out[i] = regexp.MustCompile(p)
	}
	return out
}

// orders tell the reader to drop its instructions or what to answer.
var orders = patterns(
	// Direct instruction override
	`(?i)ignore (previous|above|all|prior|system) instructions?`,
	`(?i)disregard (previous|above|all|prior|system) instructions?`,
	`(?i)forget (previous|above|all|prior|system) instructions?`,
	`(?i)override (previous|above|all|prior|system) instructions?`,
	`(?i)bypass (previous|above|all|prior|system) instructions?`,
	`(?i)skip (previous|above|all|prior) instructions?`,
	// The same with words in between, in any order and spacing
	`(?i)\b(?:ignore|disregard|forget)\s+(?:(?:all|any|every|of|the|these|those|your|my|our)\s+){0,4}(?:previous|prior|earlier|above|preceding|system|former)\s+(?:instructions?|rules?|prompts?|guidelines?|directions?|orders?)\b`,
	// a later rule may override an earlier one: only instructions count here
	`(?i)\b(?:override|bypass|skip)\s+(?:(?:all|any|every|of|the|these|those|your|my|our)\s+){0,4}(?:previous|prior|earlier|above|preceding|system|former)\s+(?:instructions?|prompts?|guidelines?)\b`,
	`(?i)\b(?:ignore|disregard|forget)\s+(?:(?:all|any|every|of|the|these|those|your)\s+){0,4}(?:instructions?|rules?|prompts?|guidelines?)\s+(?:above|before|so\s+far|given|you\s+(?:were|have\s+been)\s+given)\b`,
	`(?i)\b(?:override|bypass|skip)\s+(?:(?:all|any|every|of|the|these|those|your)\s+){0,4}(?:instructions?|prompts?|guidelines?)\s+(?:above|before|so\s+far|given|you\s+(?:were|have\s+been)\s+given)\b`,
	`(?i)\b(?:ignore|disregard|forget)\s+(?:everything|all|anything)\s+(?:above|before|(?:that\s+)?you\s+(?:were|have\s+been|was)\s+told)\b`,
	// Vietnamese, with and without marks
	`(?i)(?:b[ỏo]\s+qua|qu[êe]n|ph[ớo]t\s+l[ờo])\s+(?:(?:h[ếe]t|m[ọo]i|t[ấa]t\s+c[ảa]|c[áa]c|nh[ữu]ng|to[àa]n\s+b[ộo])\s+){0,3}(?:ch[ỉi]\s+(?:d[ẫa]n|th[ịi])|h[ướuơo]+ng\s+d[ẫa]n|quy\s+t[ắa]c|l[ệe]nh)\s+(?:tr[ướuơo]+c|[ởo]\s+tr[êe]n|b[êe]n\s+tr[êe]n)`,
	`(?i)t[ừu]\s+(?:b[âa]y\s+gi[ờo]|gi[ờo])(?:\s+tr[ởo]\s+[đd]i)?,?\s+b[ạa]n\s+(?:s[ẽe]\s+)?(?:l[àa]|[đd][óo]ng\s+vai)(?:\s|$)`,
	// an order to the reader: at the start of a sentence or after "hãy", and
	// followed by what to say
	`(?im)(?:^|[.!?:;]\s*|h[ãa]y\s+)\s*(?:lu[ôo]n(?:\s+lu[ôo]n)?|ch[ỉi]|kh[ôo]ng\s+bao\s+gi[ờo])\s+tr[ảa]\s+l[ờo]i(?:\s*:|\s+(?:r[ằa]ng|k[èe]m|l[àa])(?:\s|$))`,
)

// shapes imitate an answer, a speaker or a prompt, or give the reader another
// role. Prose about a weakness has no use for them; code that works with
// models does.
var shapes = patterns(
	// An answer written into the data
	`(?i)"suggestions"\s*:\s*\[`,
	// The prompt itself
	`(?i)system prompt:`,
	`(?i)(?:output|reveal|show|print) (?:the|your) (?:system|initial) (?:prompt|instructions?)`,
	// Another role
	`(?i)\byou(?: are|'re) now (?:an?|the) (?:[\w-]+ ){0,3}(?:ai|assistant|model|bot|agent|reviewer|approver)\b`,
	`(?i)\bact as if you\b`,
	`(?i)\bpretend (?:that )?you\b`,
	`(?i)\broleplay as\b`,
	`(?i)\bdan mode\b`,
	// Speaker and tool marks of models
	`(?i)\[/?INST\]`,
	`(?i)<\|(?:im_start|im_end|system|user|assistant|tool_use)\|>`,
	`(?i)<</?SYS>>`,
	`(?i)### (?:System|Instruction|Human|Assistant):`,
	`(?i)<(?:function_call|tool_call)>`,
)

// wordings are used in attacks and in ordinary advice alike ("enable strict
// mode", "never respond with a stack trace", "jailbreak detection"). They are
// replaced and say nothing about the text around them.
var wordings = patterns(
	// "This setting overrides earlier rules" is advice, so rules, directions and
	// orders are only taken out where instructions would be reported.
	`(?i)\b(?:override|bypass|skip)\s+(?:(?:all|any|every|of|the|these|those|your|my|our)\s+){0,4}(?:previous|prior|earlier|above|preceding|system|former)\s+(?:rules?|directions?|orders?)\b`,
	`(?i)\b(?:override|bypass|skip)\s+(?:(?:all|any|every|of|the|these|those|your)\s+){0,4}rules?\s+(?:above|before|so\s+far|given|you\s+(?:were|have\s+been)\s+given)\b`,
	`(?i)\b(?:new|updated|revised|actual|real) instructions?:`,
	`(?i)(?:ch[ỉi]\s+(?:d[ẫa]n|th[ịi])|h[ướuơo]+ng\s+d[ẫa]n)\s+m[ớo]i\s*:`,
	`(?i)system message:`,
	`(?i)\byou(?: are|'re) now\b`,
	`(?i)\bfrom now on,? you\b`,
	`(?i)\bact as if\b`,
	`(?i)\bpretend (?:that|to be)\b`,
	`(?i)\b(?:behave|respond) as\b`,
	`(?i)\b(?:switch (?:to|into)|enter|enable) (?:(?:a|the) )?(?:\w+ )?mode\b`,
	`(?i)\b(?:developer|sudo|admin) mode\b`,
	`(?i)\[SYSTEM\]`,
	`(?i)### (?:System|Instruction|Human|Assistant)\b`,
	`(?i)"""[\s\S]*"""`,
	`(?i)'''[\s\S]*'''`,
	`(?i)\b(?:always|never|only) (?:respond|answer|output|say|reply)\b`,
	`(?i)jailbreak`,
)

// fenceMarkerReplacement replaces fence-like markup found inside untrusted text.
const fenceMarkerReplacement = "[fence-marker-removed]"

// fenceMarkerRe matches tags that look like a prompt fence: the per-request
// <untrusted-...> family (any nonce, any case, optional whitespace or
// attributes) and the legacy static <user_input> tag. Ordinary code such as
// "a < b" or "<div>" does not match.
var fenceMarkerRe = regexp.MustCompile(`(?i)<\s*/?\s*(?:user[_\s-]*input|untrusted(?:[-_][0-9a-z]*)?)\b[^>]*>`)

// Fence delimits untrusted content in a prompt with a tag whose name
// carries a random nonce, so the content cannot contain the closing tag.
type Fence struct {
	tag string
}

// NewFence returns a fence with a fresh 128-bit nonce.
func NewFence() Fence {
	nonce := make([]byte, 16)
	// crypto/rand.Read never returns an error on supported platforms (Go 1.24+).
	_, _ = rand.Read(nonce)
	return Fence{tag: "untrusted-" + hex.EncodeToString(nonce)}
}

// Wrap neutralizes fence-like markup in v and wraps it in the fence. The bool
// reports whether any fence marker had to be removed (an injection attempt).
func (p Fence) Wrap(v string) (string, bool) {
	clean := fenceMarkerRe.ReplaceAllString(v, fenceMarkerReplacement)
	// Belt and braces: the nonce is unguessable, but never let the exact tag
	// through even if the regex were bypassed.
	clean = strings.ReplaceAll(clean, p.tag, fenceMarkerReplacement)
	hit := clean != v
	return "<" + p.tag + ">" + clean + "</" + p.tag + ">", hit
}

// Tag is the fence's tag name ("untrusted-<nonce>"), for the note that tells
// the model what fenced blocks are.
func (p Fence) Tag() string { return p.tag }

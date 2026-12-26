package aicheck

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The place of a quote is counted in characters, and white space may differ.
func TestFind(t *testing.T) {
	for name, tc := range map[string]struct{ text, quote, marked string }{
		"plain":              {"one two three", "two", "two"},
		"after an emoji":     {"é😀 HTTP/1.1 404", "HTTP/1.1 404", "HTTP/1.1 404"},
		"other line breaks":  {"a 404\r\n  Not Found b", "404 Not Found", "404\r\n  Not Found"},
		"from the start":     {"  404 Not", "404", "404"},
		"to the end":         {"x 404\n", "404 ", "404"},
		"the first of two":   {"ab ab", "ab", "ab"},
		"starts again early": {"aaab", "aab", "aab"},
	} {
		from, to, ok := Find(tc.text, tc.quote)
		require.True(t, ok, name)
		require.Equal(t, tc.marked, string([]rune(tc.text)[from:to]), name)
	}
	for _, no := range []string{"four", "", "  ", "onetwo"} {
		_, _, ok := Find("one two three", no)
		require.False(t, ok, no)
	}
}

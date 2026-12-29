package safetext

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
)

// A new version of Unicode can bring characters nobody sees; then the text
// below is the new constant. No text of a database holds the character 0.
func TestHiddenClassSQL(t *testing.T) {
	var b strings.Builder
	char := func(r rune) string {
		if r > 0xffff {
			return fmt.Sprintf(`\U%08X`, r)
		}
		return fmt.Sprintf(`\u%04X`, r)
	}
	for r := rune(1); r <= unicode.MaxRune; r++ {
		if !isHidden(r) {
			continue
		}
		from := r
		for r < unicode.MaxRune && isHidden(r+1) {
			r++
		}
		b.WriteString(char(from))
		if r > from {
			b.WriteString("-" + char(r))
		}
	}
	if b.String() != HiddenClassSQL {
		t.Errorf("the class is\n%s", b.String())
	}
}

package codesecret

import (
	"strings"
	"testing"
	"time"
)

// Hiding takes time in proportion to the text, whatever the text is made of.
// The start has a credential name without a value: with "password = " before
// it, the first literal would take the rest and end the reading.
func TestMask_TimeGrowsWithLength(t *testing.T) {
	if testing.Short() {
		t.Skip("measures time")
	}
	nested := "x"
	for depth := maxNested; depth >= 0; depth-- {
		quote := strings.Repeat(`\`, 1<<depth-1) + `"`
		nested = quote + "password=x " + nested + quote
	}
	for name, part := range map[string]string{
		"escaped backticks":          "\\`",
		"backticks":                  "`\n",
		"three backticks":            "```\n",
		"escaped quotes":             `\"`,
		"escaped quotes, lines":      "\\\"\n",
		"escaped single quotes":      `\'`,
		"escaped single, lines":      "\\'\n",
		"both escaped quotes":        "\\\"\\'\n",
		"two backslashes":            `\\"`,
		"open quotes, lines":         "\"\n",
		"quotes, lines go on":        "\"\\\n",
		"three quotes":               `""" `,
		"three single quotes, lines": "'''\n",
		"quotes of two kinds":        `"'`,
		"round brackets":             "f(",
		"square brackets":            "a[",
		"braces":                     "a{",
		"brackets with a name":       "login(",
		"long path":                  "a.b.c.",
		"name":                       "value",
		"prefixes":                   "b'",
		"apostrophes":                "a'a",
		"words in quotes":            `"x" `,
		"joined":                     `"x" + `,
		"arguments":                  "1,",
		"arguments in quotes":        `"x", `,
		"conditions":                 "a?b:",
		"fallbacks":                  "a || ",
		"templates":                  "${a",
		"elements":                   "<a",
		"statement":                  "identified by '",
		"statement with password":    "set password '",
		"password for":               "password for a",
		"text in text":               nested,
		"settings in text":           `"a=b;c=d" `,
		"lines":                      "x = 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			for what, hide := range map[string]func(string){
				"Values": func(s string) { Values(s) },
				"Mask":   func(s string) { Mask(s, "a.go") },
			} {
				took := func(size int) time.Duration {
					text := "password ; x ; " + strings.Repeat(part, size/len(part))
					best := time.Hour
					for range 3 {
						start := time.Now()
						hide(text)
						best = min(best, time.Since(start))
					}
					return best
				}
				slow := func(small, large time.Duration) bool {
					return large > 24*small && large > 50*time.Millisecond // 8 times the text; its square is 64
				}
				small, large := took(16<<10), took(128<<10)
				// A busy machine can slow one size and not the other. Time that
				// grows too fast stays too long however often it is measured.
				for again := 0; again < 5 && slow(small, large); again++ {
					small, large = took(16<<10), min(large, took(128<<10))
				}
				t.Logf("TIME %-28s %-6s 16 KB %v, 128 KB %v, times %.1f", name, what, small, large, float64(large)/float64(small))
				if slow(small, large) {
					t.Errorf("%s: 16 KB took %v, 128 KB %v", what, small, large)
				}
			}
		})
	}
}

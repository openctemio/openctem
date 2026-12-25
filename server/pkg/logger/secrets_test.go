package logger

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// logged writes one line with write and returns it.
func logged(format string, write func(l *Logger)) string {
	var buf bytes.Buffer
	write(New(Config{Level: "debug", Format: format, Output: &buf}))
	return buf.String()
}

// SECURITY: the log uses the same finder of secrets as every other place that
// hides them, whichever way a text gets into a line.
func TestLog_HidesSecretsAsEverywhere(t *testing.T) {
	ways := map[string]func(l *Logger, s string){
		"message":       func(l *Logger, s string) { l.Info(s) },
		"text field":    func(l *Logger, s string) { l.Info("x", "reason", s) },
		"error field":   func(l *Logger, s string) { l.Error("x", "error", errors.New(s)) },
		"list field":    func(l *Logger, s string) { l.Info("x", "reasons", []string{"a", s}) },
		"group":         func(l *Logger, s string) { l.Info("x", slog.Group("g", slog.String("reason", s))) },
		"kept field":    func(l *Logger, s string) { l.With("reason", s).Info("x") },
		"SanitizeError": func(l *Logger, s string) { l.Error("x", "error", SanitizeError(errors.New(s))) },
		"SanitizeText":  func(l *Logger, s string) { l.Info("x", "reason", SanitizeText(s)) },
		"SanitizeValue": func(l *Logger, s string) { l.Info("x", "reason", SanitizeValue(s)) },
		"RedactedText":  func(l *Logger, s string) { l.Info("x", "reason", RedactedText(s)) },
		"slog handler":  func(l *Logger, s string) { slog.New(l.Handler()).Warn(s) },
	}
	for _, format := range []string{"json", "text"} {
		for name, write := range ways {
			t.Run(format+"/"+name, func(t *testing.T) {
				linksample.Check(t, func(s string) string {
					return logged(format, func(l *Logger) { write(l, s) })
				})
			})
		}
	}
}

func TestRedactText_LinkBesideASecret(t *testing.T) { linksample.Check(t, RedactText) }

// SECURITY: a text is cut after its secrets are hidden: what a cut leaves of a
// secret has no shape any more.
func TestSanitize_CutsNoSecretInTwo(t *testing.T) {
	secrets := map[string]string{
		"quoted password": `password="alpha bravo charlie delta"`,
		"token":           "Authorization: Bearer alphabravocharliedelta",
		"cookie":          "\nCookie: sid=alphabravocharlie; b=delta",
		"link":            "https://user:alphabravocharliedelta@portal.example.com/x",
		"key block":       "-----BEGIN PRIVATE KEY-----\nalpha\nbravo\ncharlie\ndelta\n-----END PRIVATE KEY-----",
	}
	cuts := map[string]struct {
		max int
		do  func(string) string
	}{
		"SanitizeValue": {128, SanitizeValue},
		"SanitizeText":  {1024, SanitizeText},
		"SanitizeError": {1024, func(s string) string { return SanitizeError(errors.New(s)) }},
		"RedactedText":  {1024, RedactedText},
	}
	for cut, c := range cuts {
		for name, secret := range secrets {
			t.Run(cut+"/"+name, func(t *testing.T) {
				for pad := c.max - len(secret) - 2; pad <= c.max; pad++ {
					out := c.do(strings.Repeat("x ", pad/2) + strings.Repeat(" ", pad%2) + secret + " tail")
					for _, part := range []string{"alph", "brav", "charl", "delt"} {
						if strings.Contains(out, part) {
							t.Fatalf("pad %d: %q is left: ...%q", pad, part, out[max(0, len(out)-80):])
						}
					}
					if len(out) > c.max {
						t.Fatalf("pad %d: %d bytes, want at most %d", pad, len(out), c.max)
					}
				}
			})
		}
	}
}

// Lines the platform writes every day stay as they are.
func TestLog_OrdinaryLinesStay(t *testing.T) {
	for _, s := range []string{
		"scan 7c0e3a52-4f0b-4a53-9d5e-0d6f3c1b2a11 finished: 14 findings",
		"sensor edge-01 connected from 192.0.2.10:44312",
		`pq: duplicate key value violates unique constraint "findings_pkey"`,
		"dial tcp 192.0.2.10:5432: connect: connection refused",
		"commit 3f2a9c417be1d05577aa0e9d1c2b3a4f5e6d7c8b checked",
		"the token expired", "no password set", "2 secrets found", "basic configuration loaded",
		"get https://portal.example.com/api/v1/items: 502 Bad Gateway",
	} {
		if out := logged("text", func(l *Logger) { l.Info("x", "reason", s) }); !strings.Contains(strings.ReplaceAll(out, `\"`, `"`), s) {
			t.Errorf("changed: %q -> %s", s, out)
		}
	}
}

var benchLines = map[string]string{
	"plain":  "scan 7c0e3a52-4f0b-4a53-9d5e-0d6f3c1b2a11 finished with 14 findings",
	"error":  `read findings: pq: duplicate key value violates unique constraint "findings_pkey" (SQLSTATE 23505)`,
	"long":   strings.Repeat("upstream answered 502: temporary failure in name resolution, trying again; ", 13),
	"secret": "connect: Authorization: Bearer alphabravocharliedelta refused by https://portal.example.com/x?sig=abc",
}

func BenchmarkLogLine(b *testing.B) {
	for _, name := range []string{"plain", "error", "long", "secret"} {
		err := errors.New(benchLines[name])
		for way, write := range map[string]func(l *Logger){
			"error": func(l *Logger) { l.Error("request failed", "request_id", "r-1", "status", 502, "error", err) },
			"SanitizeError": func(l *Logger) {
				l.Error("request failed", "request_id", "r-1", "status", 502, "error", SanitizeError(err))
			},
		} {
			b.Run(name+"/"+way, func(b *testing.B) {
				l := New(Config{Level: "info", Format: "json", Output: io.Discard})
				b.ReportAllocs()
				for b.Loop() {
					write(l)
				}
			})
		}
	}
}

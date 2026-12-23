package email

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fakeUser = "relay-user@tenant.example"
	fakePass = "s3cret pass=word"
)

// fakeSMTP is a mail server that offers one list of sign-in mechanisms
// before TLS and another after it, and records what the client did.
type fakeSMTP struct {
	addr      string
	cert      tls.Certificate
	plainAuth string // the AUTH line before TLS, "" for none
	tlsAuth   string // the AUTH line after STARTTLS, "" for none
	refuse    bool   // refuse the credentials
	endless   bool   // LOGIN keeps asking after the password

	mu        sync.Mutex
	used      []string // mechanism of every AUTH command
	early     []string // AUTH commands before TLS
	user      string
	pass      string
	delivered bool
	seen      []string // every line the client sent
}

func startFakeSMTP(t *testing.T, f *fakeSMTP) *fakeSMTP {
	t.Helper()
	cert, err := selfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	f.cert = cert
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	stubNetwork(t,
		func(context.Context, string) (net.IP, error) { return net.ParseIP("203.0.113.9"), nil },
		func(ctx context.Context, _ time.Duration, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", f.addr)
		})
	return f
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	r, secure := bufio.NewReader(c), false
	say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	read := func() (string, bool) {
		l, err := r.ReadString('\n')
		l = strings.TrimRight(l, "\r\n")
		f.mu.Lock()
		f.seen = append(f.seen, l)
		f.mu.Unlock()
		return l, err == nil
	}
	ask := func(prompt string) string {
		say("334 " + base64.StdEncoding.EncodeToString([]byte(prompt)))
		l, _ := read()
		b, _ := base64.StdEncoding.DecodeString(l)
		return string(b)
	}
	say("220 mail.tenant.example ESMTP")
	for {
		line, ok := read()
		if !ok {
			return
		}
		verb, rest, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			say("250-mail.tenant.example")
			offer := f.plainAuth
			if secure {
				offer = f.tlsAuth
			} else {
				say("250-STARTTLS")
			}
			if offer != "" {
				say("250-AUTH " + offer)
			}
			say("250 8BITMIME")
		case "STARTTLS":
			say("220 go")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}, MinVersion: tls.VersionTLS12})
			if tc.HandshakeContext(context.Background()) != nil {
				return
			}
			c, r, secure = tc, bufio.NewReader(tc), true
		case "AUTH":
			mech, initial, _ := strings.Cut(rest, " ")
			f.mu.Lock()
			f.used = append(f.used, mech)
			if !secure {
				f.early = append(f.early, line)
			}
			f.mu.Unlock()
			var user, pass string
			switch mech {
			case "PLAIN":
				b, _ := base64.StdEncoding.DecodeString(initial)
				if p := strings.Split(string(b), "\x00"); len(p) == 3 {
					user, pass = p[1], p[2]
				}
			case "LOGIN":
				user, pass = ask("Username:"), ask("Password:")
				if f.endless {
					_ = ask("Password:")
				}
			}
			f.mu.Lock()
			f.user, f.pass = user, pass
			f.mu.Unlock()
			if f.refuse {
				say("535 5.7.8 refused")
			} else {
				say("235 ok")
			}
		case "DATA":
			say("354 go")
			for {
				if l, ok := read(); !ok || l == "." {
					break
				}
			}
			f.mu.Lock()
			f.delivered = true
			f.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func signInSender(host string, startTLS bool) *SMTPSender {
	return NewSMTPSender(Config{Host: host, Port: 587, From: "a@tenant.example", TLS: startTLS, SkipVerify: true,
		User: fakeUser, Password: fakePass, Timeout: 2 * time.Second})
}

// The mechanism is chosen from what the server offers after TLS.
func TestSMTPSender_ChoosesSignInMethod(t *testing.T) {
	for _, tc := range []struct{ name, offer, want string }{
		{"plain only", "PLAIN", "PLAIN"},
		{"plain is preferred", "LOGIN PLAIN XOAUTH2", "PLAIN"},
		{"login only", "LOGIN", "LOGIN"},
		{"login beside token sign-in", "LOGIN XOAUTH2", "LOGIN"},
		{"login beside Windows sign-in", "GSSAPI NTLM LOGIN", "LOGIN"},
		{"lower case", "login", "LOGIN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFakeSMTP(t, &fakeSMTP{plainAuth: "CRAM-MD5", tlsAuth: tc.offer})
			if err := signInSender("mail.tenant.example", true).Send(context.Background(), testMessage()); err != nil {
				t.Fatalf("send: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.used) != 1 || f.used[0] != tc.want {
				t.Fatalf("signed in with %v, want %s once", f.used, tc.want)
			}
			if f.user != fakeUser || f.pass != fakePass || !f.delivered {
				t.Fatalf("user ok %v, password ok %v, delivered %v", f.user == fakeUser, f.pass == fakePass, f.delivered)
			}
		})
	}
}

// Neither PLAIN nor LOGIN: nothing is sent, and the error says what the
// server offers. PLAIN offered only before TLS does not count.
func TestSMTPSender_NoUsableSignInMethod(t *testing.T) {
	for _, tc := range []struct{ name, before, after, reason, text string }{
		{"token sign-in only", "", "XOAUTH2", "auth_method_unsupported", "offers only XOAUTH2 sign-in"},
		{"several", "", "GSSAPI NTLM", "auth_method_unsupported", "offers only GSSAPI, NTLM sign-in"},
		{"plain only before TLS", "PLAIN LOGIN", "XOAUTH2", "auth_method_unsupported", "offers only XOAUTH2 sign-in"},
		{"plain before TLS, nothing after", "PLAIN LOGIN", "", "auth_not_offered", "does not offer sign-in"},
		{"nothing", "", "", "auth_not_offered", "does not offer sign-in"},
		// Only known names are repeated: the list is the server's text.
		{"unknown names", "", "<b>call-555</b> NTLM", "auth_method_unsupported", "offers only NTLM sign-in"},
		{"only unknown names", "", "visit-evil.example", "auth_not_offered", "does not offer sign-in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFakeSMTP(t, &fakeSMTP{plainAuth: tc.before, tlsAuth: tc.after})
			err := signInSender("mail.tenant.example", true).Send(context.Background(), testMessage())
			if err == nil {
				t.Fatal("sent without a usable sign-in method")
			}
			if got := ClassifySendError(err); got != tc.reason {
				t.Errorf("reason = %q, want %q", got, tc.reason)
			}
			if !strings.Contains(err.Error(), tc.text) || strings.Contains(err.Error(), "555") || strings.Contains(err.Error(), "evil") {
				t.Errorf("error = %q, want it to say %q", err, tc.text)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.used) != 0 || f.delivered {
				t.Fatalf("tried %v, delivered %v; want no attempt", f.used, f.delivered)
			}
		})
	}
}

// Without TLS the credentials stay here, whatever the server offers. The one
// exception is a relay on this machine.
func TestSMTPSender_NoSignInWithoutTLS(t *testing.T) {
	for _, offer := range []string{"PLAIN", "LOGIN", "PLAIN LOGIN", ""} {
		f := startFakeSMTP(t, &fakeSMTP{plainAuth: offer})
		err := signInSender("mail.tenant.example", false).Send(context.Background(), testMessage())
		if got := ClassifySendError(err); got != "auth_needs_tls" {
			t.Errorf("offer %q: reason = %q (%v), want auth_needs_tls", offer, got, err)
		}
		f.mu.Lock()
		if len(f.used) != 0 || f.delivered {
			t.Errorf("offer %q: tried %v, delivered %v; want no attempt", offer, f.used, f.delivered)
		}
		for _, l := range f.seen {
			if strings.Contains(l, base64.StdEncoding.EncodeToString([]byte(fakePass))) {
				t.Errorf("offer %q: the password was sent in clear text", offer)
			}
		}
		f.mu.Unlock()
	}
	for _, offer := range []string{"PLAIN", "LOGIN"} {
		f := startFakeSMTP(t, &fakeSMTP{plainAuth: offer})
		if err := signInSender("localhost", false).Send(context.Background(), testMessage()); err != nil {
			t.Errorf("loopback, %s: %v", offer, err)
		}
		f.mu.Lock()
		if len(f.used) != 1 || f.used[0] != offer || f.pass != fakePass {
			t.Errorf("loopback: used %v, want %s", f.used, offer)
		}
		f.mu.Unlock()
	}
}

// Refused credentials are tried once: a second mechanism would count as
// another failed sign-in and could lock the mailbox.
func TestSMTPSender_RefusedSignInIsNotRepeated(t *testing.T) {
	for offer, want := range map[string]string{"PLAIN LOGIN": "PLAIN", "LOGIN": "LOGIN"} {
		f := startFakeSMTP(t, &fakeSMTP{tlsAuth: offer, refuse: true})
		err := signInSender("mail.tenant.example", true).Send(context.Background(), testMessage())
		if got := ClassifySendError(err); got != ReasonAuthFailed {
			t.Errorf("%s: reason = %q (%v), want %q", offer, got, err, ReasonAuthFailed)
		}
		if err != nil && strings.Contains(err.Error(), fakePass) {
			t.Errorf("%s: the error holds the password", offer)
		}
		f.mu.Lock()
		if len(f.used) != 1 || f.used[0] != want {
			t.Errorf("%s: tried %v, want %s once", offer, f.used, want)
		}
		f.mu.Unlock()
	}
}

// A server that keeps asking after the password gets nothing more.
func TestSMTPSender_LoginStopsAfterThePassword(t *testing.T) {
	f := startFakeSMTP(t, &fakeSMTP{tlsAuth: "LOGIN", endless: true})
	if err := signInSender("mail.tenant.example", true).Send(context.Background(), testMessage()); err == nil {
		t.Fatal("a third question was answered")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	secret := base64.StdEncoding.EncodeToString([]byte(fakePass))
	n := 0
	for _, l := range f.seen {
		if l == secret {
			n++
		}
	}
	if n != 1 || f.delivered {
		t.Fatalf("password sent %d times, delivered %v; want once and not delivered", n, f.delivered)
	}
}

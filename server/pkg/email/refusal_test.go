package email

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// scriptedServer answers one SMTP session: the replies by command, 250 for
// the others.
func scriptedServer(t *testing.T, replies map[string]string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		say := func(command, usual string) {
			if r := replies[command]; r != "" {
				usual = r
			}
			_, _ = fmt.Fprintf(conn, "%s\r\n", usual)
		}
		say("CONNECT", "220 mail.tenant.example")
		in := bufio.NewScanner(conn)
		body := false
		for in.Scan() {
			line := in.Text()
			switch {
			case body:
				if line == "." {
					body = false
					say("BODY", "250 queued")
				}
			case strings.HasPrefix(line, "QUIT"):
				say("QUIT", "221 bye")
			case strings.HasPrefix(line, "DATA"):
				say("DATA", "354 go on")
				body = replies["DATA"] == ""
			default:
				say(strings.ToUpper(strings.SplitN(line, " ", 2)[0]), "250 ok")
			}
		}
	}()
	stubNetwork(t,
		func(context.Context, string) (net.IP, error) { return net.ParseIP("203.0.113.7"), nil },
		func(ctx context.Context, timeout time.Duration, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", ln.Addr().String())
		})
}

// A refused address is told apart from a server that fails for everyone.
func TestSend_RecipientRefusedOrServerFailed(t *testing.T) {
	for _, c := range []struct {
		name, command, reply string
		recipient            bool
	}{
		{"unknown mailbox", "RCPT", "550 5.1.1 <user@tenant.example>: no such user", true},
		{"unknown mailbox, no enhanced status", "RCPT", "550 no such user", true},
		{"full mailbox", "RCPT", "452 4.2.2 mailbox full", true},
		{"full mailbox, told after the body", "BODY", "552 5.2.2 mailbox full", true},
		{"mailbox busy", "RCPT", "450 try again later", true},
		{"relaying denied", "RCPT", "554 5.7.1 relay access denied", false},
		{"relaying denied with a mailbox code", "RCPT", "550 5.7.1 relaying denied", false},
		{"relaying denied, no enhanced status", "RCPT", "554 relay access denied", false},
		{"sender refused at the recipient", "RCPT", "550 5.1.8 sender domain not found", false},
		{"sender address refused at the recipient", "RCPT", "553 5.1.7 bad sender address", false},
		{"sender refused", "MAIL", "550 sender not allowed", false},
		{"closing", "RCPT", "421 4.3.2 shutting down", false},
		{"too busy for anyone", "CONNECT", "421 try later", false},
		{"content refused", "BODY", "550 message refused", false},
		{"content refused by policy", "BODY", "554 5.7.1 spam", false},
		{"no data accepted", "DATA", "451 local error", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			scriptedServer(t, map[string]string{c.command: c.reply})
			err := testSender(5*time.Second).Send(context.Background(), testMessage())
			if err == nil {
				t.Fatal("sent")
			}
			if got := errors.Is(err, ErrRecipientRefused); got != c.recipient {
				t.Errorf("about the recipient: %v, want %v (%v)", got, c.recipient, err)
			}
			// What an administrator is told about a failed test mail is as before.
			if want := map[string]string{"RCPT": ReasonRelayDenied, "MAIL": ReasonSenderRejected}[c.command]; want != "" && ClassifySendError(err) != want {
				t.Errorf("reason %q, want %q", ClassifySendError(err), want)
			}
		})
	}
	// Once the server took the message it is sent, however the session ends:
	// an error would have it sent again.
	for name, bye := range map[string]string{"accepted": "", "accepted, then a bad goodbye": "421 closing"} {
		t.Run(name, func(t *testing.T) {
			scriptedServer(t, map[string]string{"QUIT": bye})
			if err := testSender(5*time.Second).Send(context.Background(), testMessage()); err != nil {
				t.Error(err)
			}
		})
	}
}

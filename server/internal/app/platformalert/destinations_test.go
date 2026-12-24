package platformalert

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fakeChannel is a destination the test controls.
type fakeChannel struct {
	id     string
	status ChannelStatus
	err    error
	sent   []string
}

func (c *fakeChannel) ID() string { return c.id }

func (c *fakeChannel) Status(context.Context) (ChannelStatus, error) { return c.status, nil }

func (c *fakeChannel) Send(_ context.Context, subject, body string) error {
	if c.err != nil {
		return c.err
	}
	c.sent = append(c.sent, subject+"\n"+body)
	return nil
}

type destBench struct {
	t     *testing.T
	now   time.Time
	mail  *fakeChannel
	hook  *fakeChannel
	repo  *cst.Repo
	audit *cst.Audit
	d     *Destinations
}

func newDestBench(t *testing.T) *destBench {
	b := &destBench{t: t, now: time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC), repo: cst.NewRepo(), audit: &cst.Audit{},
		mail: &fakeChannel{id: DestinationEmail, status: ChannelStatus{On: true, Address: "m1", Recipients: 3}},
		hook: &fakeChannel{id: DestinationWebhook, status: ChannelStatus{On: true, Address: "w1", Host: "hooks.example.com"}}}
	b.start()
	return b
}

func (b *destBench) start() {
	b.d = NewDestinations(b.repo, cst.Recorder(b.audit, &cst.Notifier{}), logger.NewNop(), b.mail, b.hook)
	b.d.now = func() time.Time { return b.now }
}

func (b *destBench) view() (List, Destination, Destination) {
	b.t.Helper()
	l, err := b.d.List(context.Background())
	if err != nil || len(l.Destinations) != 2 {
		b.t.Fatalf("list = %+v, %v", l, err)
	}
	return l, l.Destinations[0], l.Destinations[1]
}

func (b *destBench) state(want string, why string) {
	b.t.Helper()
	if _, _, w := b.view(); w.State != want {
		b.t.Fatalf("%s: state = %q, want %q (%+v)", why, w.State, want, w)
	}
}

func (b *destBench) test() Destination {
	b.t.Helper()
	d, err := b.d.Test(context.Background(), cst.SuperAdmin(b.t), DestinationWebhook, "", "")
	if err != nil {
		b.t.Fatal(err)
	}
	return d
}

func (b *destBench) answer(seen bool) error {
	_, _, w := b.view()
	at := b.now
	if w.LastTest != nil {
		at = w.LastTest.At
	}
	_, err := b.d.Seen(context.Background(), cst.SuperAdmin(b.t), DestinationWebhook, seen, at, "", "")
	return err
}

// R1: each destination has its state, the last real message and the last
// test, also after a restart.
func TestDelivery_StateAndLastResult(t *testing.T) {
	b := newDestBench(t)
	ctx := context.Background()
	l, m, w := b.view()
	if !l.Reached || m.ID != DestinationEmail || m.State != StateUnconfirmed || m.Recipients != 3 || m.LastMessage != nil ||
		w.Host != "hooks.example.com" || w.State != StateUnconfirmed {
		t.Fatalf("new: %+v", l)
	}

	b.hook.err = &adminnotice.DeliveryError{Code: adminnotice.CodeRejected, Status: 404}
	if err := b.d.DeliverAdmins(ctx, "Disk", "<p>8%</p>"); err != nil {
		t.Fatalf("one destination accepted it: %v", err)
	}
	b.start() // a restart
	_, m, w = b.view()
	if m.LastMessage == nil || m.LastMessage.Code != adminnotice.CodeAccepted || !m.LastMessage.At.Equal(b.now) || m.LastTest != nil {
		t.Fatalf("mail = %+v", m)
	}
	if w.LastMessage == nil || w.LastMessage.Code != adminnotice.CodeRejected || w.LastMessage.Status != 404 || w.State != StateBroken {
		t.Fatalf("a destination that never accepted anything is broken: %+v", w)
	}

	b.hook.err = nil
	_ = b.d.DeliverAdmins(ctx, "Disk", "x")
	b.state(StateUnconfirmed, "it accepts messages again")
	b.hook.err = errors.New("reset")
	_ = b.d.DeliverAdmins(ctx, "Disk", "x")
	_ = b.d.DeliverAdmins(ctx, "Disk", "x")
	b.state(StateUnconfirmed, "two failures")
	_ = b.d.DeliverAdmins(ctx, "Disk", "x")
	b.state(StateBroken, "three failures in a row")
	if _, _, w := b.view(); w.LastMessage.Code != adminnotice.CodeFailed || w.BrokenSince == nil {
		t.Fatalf("an unknown error has a fixed word: %+v", w)
	}
}

func TestDelivery_BrokenAfterAnHour(t *testing.T) {
	b := newDestBench(t)
	_ = b.d.DeliverAdmins(context.Background(), "a", "b")
	b.hook.err = errors.New("reset")
	_ = b.d.DeliverAdmins(context.Background(), "a", "b")
	b.state(StateUnconfirmed, "one failure")
	b.now = b.now.Add(time.Hour)
	b.state(StateBroken, "an hour without success")
}

// Scenario 1: with neither mail nor webhook alerts reach nobody.
func TestDestinations_ReachNobody(t *testing.T) {
	b := newDestBench(t)
	b.mail.status, b.hook.status = ChannelStatus{}, ChannelStatus{}
	l, m, w := b.view()
	if l.Reached || m.State != StateOff || w.State != StateOff {
		t.Fatalf("%+v", l)
	}
	if err := b.d.DeliverAdmins(context.Background(), "a", "b"); !errors.Is(err, adminnotice.ErrNoChannel) || len(b.hook.sent) != 0 {
		t.Fatalf("err = %v", err)
	}
	b.hook.status = ChannelStatus{On: true, Address: "w1"}
	b.hook.err = errors.New("x")
	_ = b.d.DeliverAdmins(context.Background(), "a", "b")
	if l, _, _ := b.view(); l.Reached {
		t.Fatal("the only destination is broken")
	}
}

// R3: the question comes with an answered test; no counts as broken.
func TestSeen_NoMeansBroken(t *testing.T) {
	b := newDestBench(t)
	if err := b.answer(true); !errors.Is(err, ErrNoOpenTest) {
		t.Fatalf("no test was sent: %v", err)
	}
	if d := b.test(); !d.AskSeen || d.State != StateUnconfirmed || d.LastTest.Code != adminnotice.CodeAccepted || d.LastMessage != nil {
		t.Fatalf("answered test: %+v", d)
	}
	if err := b.answer(false); err != nil {
		t.Fatal(err)
	}
	b.state(StateBroken, "nobody saw it")
	_ = b.d.DeliverAdmins(context.Background(), "a", "b")
	b.state(StateBroken, "a receiver that drops messages still answers")
	if err := b.answer(true); !errors.Is(err, ErrNoOpenTest) {
		t.Fatalf("a test is answered once: %v", err)
	}
	b.now = b.now.Add(time.Minute)
	b.test()
	b.state(StateUnconfirmed, "a new test asks again")
	if err := b.answer(true); err != nil {
		t.Fatal(err)
	}
	b.state(StateWorking, "seen")
	b.hook.err = errors.New("x")
	b.now = b.now.Add(time.Minute)
	if d := b.test(); d.AskSeen {
		t.Fatalf("a refused test has no question: %+v", d)
	}
	if log := b.audit.JSON(t); strings.Count(log, ActionSeen) != 2 {
		t.Fatalf("each answer is audited: %s", log)
	}
}

func TestSeen_NewAddressAsksAgain(t *testing.T) {
	b := newDestBench(t)
	b.test()
	old := b.now
	if err := b.answer(true); err != nil {
		t.Fatal(err)
	}
	b.hook.status.Address = "w2"
	b.state(StateUnconfirmed, "another address")
	if _, _, w := b.view(); w.LastTest != nil || w.LastMessage != nil {
		t.Fatalf("results of the old address: %+v", w)
	}
	if _, err := b.d.Seen(context.Background(), cst.SuperAdmin(t), DestinationWebhook, true, old, "", ""); !errors.Is(err, ErrNoOpenTest) {
		t.Fatalf("the old test does not confirm the new address: %v", err)
	}
}

// A result that arrives after the address changed says nothing about the new
// one.
func TestDelivery_LateResultOfTheOldAddress(t *testing.T) {
	b := newDestBench(t)
	slow := &changingChannel{fakeChannel: b.hook}
	b.d = NewDestinations(b.repo, cst.Recorder(b.audit, &cst.Notifier{}), logger.NewNop(), b.mail, slow)
	_ = b.d.DeliverAdmins(context.Background(), "a", "b")
	if _, _, w := b.view(); w.LastMessage != nil {
		t.Fatalf("%+v", w)
	}
}

type changingChannel struct{ *fakeChannel }

func (c *changingChannel) Send(ctx context.Context, s, b string) error {
	c.status.Address = "w2"
	return c.fakeChannel.Send(ctx, s, b)
}

// Notices in the background are recorded too.
func TestDelivery_NotifyRecords(t *testing.T) {
	b := newDestBench(t)
	if err := b.d.NotifyAdmins(context.Background(), "a", "b"); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		_, m, w := b.view()
		if m.LastMessage != nil && w.LastMessage != nil {
			return
		}
		if i > 200 {
			t.Fatalf("not recorded: %+v %+v", m, w)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDestinations_OnlyOne(t *testing.T) {
	b := newDestBench(t)
	if err := b.d.Only(DestinationEmail).DeliverAdmins(context.Background(), "a", "b"); err != nil || len(b.mail.sent) != 1 || len(b.hook.sent) != 0 {
		t.Fatalf("%v %v %v", err, b.mail.sent, b.hook.sent)
	}
	if _, m, _ := b.view(); m.LastMessage == nil {
		t.Fatal("recorded in the shared state")
	}
}

func TestTest_UnknownOrNotSet(t *testing.T) {
	b := newDestBench(t)
	ctx := context.Background()
	if _, err := b.d.Test(ctx, cst.SuperAdmin(t), "pager", "", ""); !errors.Is(err, ErrUnknownDestination) {
		t.Fatalf("err = %v", err)
	}
	b.hook.status = ChannelStatus{}
	if _, err := b.d.Test(ctx, cst.SuperAdmin(t), DestinationWebhook, "", ""); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v", err)
	}
	b.hook.status = ChannelStatus{Address: "w1"}
	if d := b.test(); d.LastTest == nil || d.State != StateOff {
		t.Fatalf("a stored address is tested before it is turned on: %+v", d)
	}
	if _, err := b.d.Test(ctx, nil, DestinationWebhook, "", ""); !errors.Is(err, ErrNoActor) {
		t.Fatalf("err = %v", err)
	}
}

// webhookBench is the real webhook channel against a local receiver.
func webhookBench(t *testing.T, client *http.Client, target string) (*Destinations, *Service, *cst.Repo) {
	t.Helper()
	repo := cst.NewRepo()
	rec := cst.Recorder(&cst.Audit{}, &cst.Notifier{})
	svc := NewService(repo, cst.Cipher(t), rec, nil)
	svc.SetHTTPClient(client, func(string) error { return nil })
	if _, err := svc.Update(context.Background(), cst.SuperAdmin(t), Input{Enabled: true, URL: &target, Secret: cst.Strp(signing), Reason: "x"}, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	return NewDestinations(repo, rec, logger.NewNop(), svc), svc, repo
}

// R2: the result is one of a few words; the receiver's own text never shows.
func TestSendTest_OutcomeInWords(t *testing.T) {
	answer := func(code int) func(t *testing.T) (*http.Client, string) {
		return func(t *testing.T) (*http.Client, string) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(code)
				_, _ = w.Write([]byte("receiver-own-text"))
			}))
			t.Cleanup(srv.Close)
			return srv.Client(), srv.URL + "/token-in-path"
		}
	}
	dial := func(err error) func(t *testing.T) (*http.Client, string) {
		return func(*testing.T) (*http.Client, string) {
			return &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, err }}},
				"https://hooks.example.com/token-in-path"
		}
	}
	cases := map[string]struct {
		setup  func(t *testing.T) (*http.Client, string)
		code   string
		status int
	}{
		"answered":         {answer(200), adminnotice.CodeAccepted, 0},
		"limited":          {answer(429), adminnotice.CodeLimited, 429},
		"channel gone":     {answer(404), adminnotice.CodeRejected, 404},
		"name not found":   {dial(&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "hooks.example.com", IsNotFound: true}}), adminnotice.CodeNameNotFound, 0},
		"does not resolve": {dial(httpsec.ErrUnresolvable), adminnotice.CodeNameNotFound, 0},
		"internal":         {dial(httpsec.ErrBlockedDestination), adminnotice.CodeNotAllowed, 0},
		"refused":          {dial(&net.OpError{Op: "dial", Err: errors.New("connection refused")}), adminnotice.CodeRefused, 0},
		"too slow":         {dial(context.DeadlineExceeded), adminnotice.CodeTooSlow, 0},
		"certificate": {func(t *testing.T) (*http.Client, string) {
			_, url := answer(200)(t)
			return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}, url
		}, adminnotice.CodeCertificate, 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			client, target := c.setup(t)
			d, _, repo := webhookBench(t, client, target)
			got, err := d.Test(context.Background(), cst.SuperAdmin(t), DestinationWebhook, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if got.LastTest.Code != c.code || got.LastTest.Status != c.status || got.AskSeen != (c.code == adminnotice.CodeAccepted) {
				t.Fatalf("result = %+v ask=%v", got.LastTest, got.AskSeen)
			}
			raw, _ := json.Marshal(got)
			all := string(raw) + string(repo.Rows[DestinationsKey].Value)
			if strings.Contains(all, "receiver-own-text") || strings.Contains(all, "token-in-path") {
				t.Fatalf("leaked: %s", all)
			}
		})
	}
}

// R2: a test takes the way of a real alert: same type, same signature.
func TestSendTest_SameWayAsARealAlert(t *testing.T) {
	r := newReceiver(t)
	d, _, _ := webhookBench(t, r.srv.Client(), r.srv.URL+"/hook")
	ctx := context.Background()
	if err := d.DeliverAdmins(ctx, "[CRITICAL] Free space on data: 8% free", "<p>x</p>"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Test(ctx, cst.SuperAdmin(t), DestinationWebhook, "", ""); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.got) != 2 || r.got[0].Type != r.got[1].Type {
		t.Fatalf("got %+v", r.got)
	}
	for i, s := range r.sigs {
		sig, body, _ := strings.Cut(s, "|")
		if sig != "sha256="+Sign(signing, r.ts[i], []byte(body)) {
			t.Fatalf("message %d is not signed like the others", i)
		}
	}
	if strings.Contains(r.got[1].Text, "@") || len(r.got[1].Text) < 100 {
		t.Fatalf("a test names nobody and has the length of an alert: %q", r.got[1].Text)
	}
}

// A saved webhook keeps its confirmation until its address changes.
func TestWebhook_AddressChangeAsksAgain(t *testing.T) {
	r := newReceiver(t)
	d, svc, _ := webhookBench(t, r.srv.Client(), r.srv.URL+"/hook")
	ctx, who := context.Background(), cst.SuperAdmin(t)
	got, err := d.Test(ctx, who, DestinationWebhook, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err = d.Seen(ctx, who, DestinationWebhook, true, got.LastTest.At, "", ""); err != nil || got.State != StateWorking {
		t.Fatalf("%+v %v", got, err)
	}
	state := func() string {
		l, err := d.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return l.Destinations[0].State
	}
	if _, err := svc.Update(ctx, who, Input{Enabled: true, Secret: cst.Strp(signing + "2"), Reason: "rotate"}, 1, "", ""); err != nil {
		t.Fatal(err)
	}
	if s := state(); s != StateWorking {
		t.Fatalf("a new secret keeps the address: %s", s)
	}
	other := r.srv.URL + "/other"
	if _, err := svc.Update(ctx, who, Input{Enabled: true, URL: &other, Reason: "move"}, 2, "", ""); err != nil {
		t.Fatal(err)
	}
	if s := state(); s != StateUnconfirmed {
		t.Fatalf("a new address: %s", s)
	}
}

// brokenChannel panics where a library could.
type brokenChannel struct {
	*fakeChannel
	inStatus bool
}

func (c *brokenChannel) Status(ctx context.Context) (ChannelStatus, error) {
	if c.inStatus {
		panic("status of https://hooks.example.com/token")
	}
	return c.fakeChannel.Status(ctx)
}

func (c *brokenChannel) Send(context.Context, string, string) error {
	panic("post https://hooks.example.com/token")
}

// A panic in a mail or HTTP library is a failed delivery: it neither takes the
// API down nor writes what the library said to the log.
func TestDelivery_PanicIsAFailure(t *testing.T) {
	b := newDestBench(t)
	var out bytes.Buffer
	log := logger.New(logger.Config{Level: "debug", Format: "json", Output: &out})
	broken := &brokenChannel{fakeChannel: b.hook}
	b.d = NewDestinations(b.repo, nil, log, b.mail, broken)
	ctx := context.Background()
	if err := b.d.NotifyAdmins(ctx, "a", "b"); err != nil {
		t.Fatal(err)
	}
	b.d.wait()
	if _, m, w := b.view(); w.LastMessage == nil || w.LastMessage.Code != adminnotice.CodeFailed || m.LastMessage == nil || m.LastMessage.Code != adminnotice.CodeAccepted {
		t.Fatalf("mail %+v, webhook %+v", m.LastMessage, w.LastMessage)
	}
	if err := b.d.DeliverAdmins(ctx, "a", "b"); err != nil {
		t.Fatalf("the e-mail was accepted: %v", err)
	}
	if err := b.d.Only(DestinationWebhook).DeliverAdmins(ctx, "a", "b"); err == nil {
		t.Fatal("a watch must learn that nothing was sent")
	}
	broken.inStatus = true
	_ = b.d.NotifyAdmins(ctx, "a", "b")
	b.d.wait()
	if !strings.Contains(out.String(), "alert_sender_panic") || strings.Contains(out.String(), "token") {
		t.Fatalf("log: %s", out.String())
	}
}

// Who sent a test is in the audit log, not in the message.
func TestSendTest_IsAudited(t *testing.T) {
	b := newDestBench(t)
	b.test()
	b.hook.err = &adminnotice.DeliveryError{Code: adminnotice.CodeRejected, Status: 404}
	b.test()
	if len(b.audit.Entries) != 2 {
		t.Fatalf("entries = %d", len(b.audit.Entries))
	}
	for i, want := range []string{adminnotice.CodeAccepted, adminnotice.CodeRejected} {
		e := b.audit.Entries[i]
		if e.Action != ActionTested || e.RequestBody["destination"] != DestinationWebhook || e.RequestBody["result"] != want {
			t.Fatalf("entry %d = %s %v", i, e.Action, e.RequestBody)
		}
	}
	if log := b.audit.JSON(t); strings.Contains(log, "hooks.example.com") {
		t.Fatalf("no address in the audit log: %s", log)
	}
}

// The server clock ran 60 days ahead and was set back: what was stored
// meanwhile neither hides a broken destination nor the question.
func TestDestinations_AfterTheClockWasSetBack(t *testing.T) {
	const lead = 60 * 24 * time.Hour
	ctx := context.Background()
	t.Run("failing since a time in the future", func(t *testing.T) {
		b := newDestBench(t)
		_ = b.d.DeliverAdmins(ctx, "a", "b")
		b.hook.err = errors.New("reset")
		b.now = b.now.Add(lead)
		_ = b.d.DeliverAdmins(ctx, "a", "b")
		b.now = b.now.Add(-lead)
		b.state(StateBroken, "nobody knows for how long it fails")
		if _, _, w := b.view(); w.BrokenSince == nil || w.BrokenSince.After(b.now) {
			t.Fatalf("broken since %v, which is in the future", w.BrokenSince)
		}
		_ = b.d.DeliverAdmins(ctx, "a", "b")
		b.state(StateUnconfirmed, "the hour is counted from the next failure")
		b.now = b.now.Add(time.Hour)
		b.state(StateBroken, "an hour without success")
	})
	t.Run("answered in the future", func(t *testing.T) {
		b := newDestBench(t)
		b.now = b.now.Add(lead)
		b.test()
		if err := b.answer(true); err != nil {
			t.Fatal(err)
		}
		b.now = b.now.Add(-lead)
		if d := b.test(); !d.AskSeen {
			t.Fatalf("a new test asks again: %+v", d)
		}
		if err := b.answer(false); err != nil {
			t.Fatal(err)
		}
		b.state(StateBroken, "nobody saw it")
		if _, _, w := b.view(); w.BrokenSince == nil || w.BrokenSince.After(b.now) {
			t.Fatalf("broken since %v", w.BrokenSince)
		}
	})
}

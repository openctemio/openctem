package platformalert

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// DestinationsKey is the platform_settings key of the last results.
const DestinationsKey = "alerts.destinations"

// ActionSeen is the admin audit action of the answer to "Did you see the test
// message?".
const ActionSeen = "platform.alert_destination_answered"

// ActionTested is the admin audit action of a test message.
const ActionTested = "platform.alert_destination_tested"

// The destinations of an installation.
const (
	DestinationEmail   = "email"
	DestinationWebhook = "webhook"
)

// States of a destination.
const (
	StateOff = "off"
	// StateUnconfirmed: messages are accepted, but nobody said that they saw
	// one.
	StateUnconfirmed = "not_confirmed"
	StateWorking     = "working"
	StateBroken      = "broken"
)

// A destination is broken after this many failures in a row, or this long
// without success.
const (
	brokenFailures = 3
	brokenAfter    = time.Hour
)

const (
	recordTimeout = 5 * time.Second
	recordTries   = 5
)

// Errors of the destinations.
var (
	ErrUnknownDestination = errors.New("no such alert destination")
	// ErrNoOpenTest: the answer is not for the last accepted test.
	ErrNoOpenTest = errors.New("there is no test message to answer for")
)

// ChannelStatus is what a channel is set to now.
type ChannelStatus struct {
	// On: alerts are sent to it.
	On bool
	// Address changes when the messages go somewhere else; empty when none is
	// set. It is not the address itself, which can be a credential.
	Address string
	// Host is the receiver's host name (webhook).
	Host string
	// Recipients is the number of people (e-mail).
	Recipients int
}

// Channel is one way to send an alert.
type Channel interface {
	ID() string
	Status(ctx context.Context) (ChannelStatus, error)
	// Send delivers to the stored address, also while the channel is off, and
	// waits for the outcome (*adminnotice.DeliveryError).
	Send(ctx context.Context, subject, htmlBody string) error
}

// Result is the outcome of one message.
type Result struct {
	At     time.Time `json:"at"`
	Code   string    `json:"code"`
	Status int       `json:"status,omitempty"`
}

// record is what is stored of one destination.
type record struct {
	Address     string  `json:"address"`
	LastMessage *Result `json:"last_message,omitempty"`
	LastTest    *Result `json:"last_test,omitempty"`
	// Accepted: this address accepted a message at least once.
	Accepted     bool       `json:"accepted,omitempty"`
	Failures     int        `json:"failures,omitempty"`
	FailingSince *time.Time `json:"failing_since,omitempty"`
	// Seen is the last answer; nil until there is one.
	Seen   *bool      `json:"seen,omitempty"`
	SeenAt *time.Time `json:"seen_at,omitempty"`
}

// apply keeps the outcome of a message. Times stored while the server clock ran
// ahead (later than this message) are dropped: they would hide a broken
// destination, and the question for this test, until the clock reaches them.
func (r record) apply(res Result, test bool) record {
	if r.FailingSince != nil && shared.StampedInFuture(*r.FailingSince, res.At) {
		r.FailingSince = nil
	}
	if test {
		r.LastTest = &res
		if r.SeenAt != nil && !r.SeenAt.Before(res.At) {
			r.SeenAt = nil
		}
	} else {
		r.LastMessage = &res
	}
	if res.Code != adminnotice.CodeAccepted {
		r.Failures++
		if r.FailingSince == nil {
			r.FailingSince = &res.At
		}
		return r
	}
	r.Accepted, r.Failures, r.FailingSince = true, 0, nil
	if test && r.Seen != nil && !*r.Seen {
		r.Seen = nil // asked again
	}
	return r
}

func (r record) state(on bool, now time.Time) string {
	switch {
	case !on:
		return StateOff
	case r.Seen != nil && !*r.Seen, r.Failures >= brokenFailures, r.Failures > 0 && !r.Accepted,
		r.FailingSince != nil && (now.Sub(*r.FailingSince) >= brokenAfter || shared.StampedInFuture(*r.FailingSince, now)):
		return StateBroken
	case r.Seen != nil:
		return StateWorking
	}
	return StateUnconfirmed
}

// openTest is the accepted test that nobody answered yet.
func (r record) openTest() *Result {
	if r.LastTest == nil || r.LastTest.Code != adminnotice.CodeAccepted || (r.SeenAt != nil && !r.SeenAt.Before(r.LastTest.At)) {
		return nil
	}
	return r.LastTest
}

// Destination is one destination as an administrator sees it.
type Destination struct {
	ID          string
	State       string
	Set         bool
	Host        string
	Recipients  int
	LastMessage *Result
	LastTest    *Result
	BrokenSince *time.Time
	// AskSeen: the last test was accepted and nobody answered yet.
	AskSeen bool
}

// List is every destination, and whether alerts reach anybody.
type List struct {
	Reached      bool
	Destinations []Destination
}

// Destinations sends to the administrators through every channel and keeps
// the last results of each.
type Destinations struct {
	channels []Channel
	store    *consolesetting.Store[map[string]record]
	recorder *consolesetting.Recorder
	now      func() time.Time
	log      *logger.Logger
	// pending are the deliveries in the background.
	pending *sync.WaitGroup
}

// NewDestinations creates the destinations, in the order they are shown.
func NewDestinations(repo platformsetting.Repository, recorder *consolesetting.Recorder, log *logger.Logger, channels ...Channel) *Destinations {
	return &Destinations{channels: channels, store: consolesetting.NewStore[map[string]record](repo, DestinationsKey),
		recorder: recorder, now: time.Now, log: log.With("service", "alert_destinations"),
		pending: &sync.WaitGroup{}}
}

// Only is the destinations with one of these ids, with the same results.
func (d *Destinations) Only(ids ...string) *Destinations {
	out := *d
	out.channels = nil
	for _, id := range ids {
		if c := d.channel(id); c != nil {
			out.channels = append(out.channels, c)
		}
	}
	return &out
}

func (d *Destinations) channel(id string) Channel {
	for _, c := range d.channels {
		if c.ID() == id {
			return c
		}
	}
	return nil
}

// List returns the state of every destination.
func (d *Destinations) List(ctx context.Context) (List, error) {
	recs, _, err := d.store.Fresh(ctx)
	if err != nil {
		return List{}, fmt.Errorf("read alert destinations: %w", err)
	}
	out := List{Destinations: make([]Destination, 0, len(d.channels))}
	for _, c := range d.channels {
		st, err := c.Status(ctx)
		if err != nil {
			return List{}, fmt.Errorf("read alert destination %s: %w", c.ID(), err)
		}
		v := d.view(c.ID(), st, recs[c.ID()])
		if v.State == StateWorking || v.State == StateUnconfirmed {
			out.Reached = true
		}
		out.Destinations = append(out.Destinations, v)
	}
	return out, nil
}

func (d *Destinations) view(id string, st ChannelStatus, r record) Destination {
	if r.Address != st.Address {
		r = record{}
	}
	v := Destination{ID: id, State: r.state(st.On, d.now()), Set: st.Address != "", Host: st.Host, Recipients: st.Recipients,
		LastMessage: r.LastMessage, LastTest: r.LastTest, AskSeen: r.openTest() != nil}
	if v.State == StateBroken {
		v.BrokenSince = r.FailingSince
		if v.BrokenSince == nil {
			v.BrokenSince = r.SeenAt
		}
		if now := d.now().UTC(); v.BrokenSince != nil && shared.StampedInFuture(*v.BrokenSince, now) {
			v.BrokenSince = &now
		}
	}
	return v
}

// DeliverAdmins implements adminnotice.Deliverer: through every destination
// that is on, waiting for the outcome.
func (d *Destinations) DeliverAdmins(ctx context.Context, subject, htmlBody string) error {
	out := make(adminnotice.Channels, 0, len(d.channels))
	for _, c := range d.channels {
		out = append(out, recorded{d, c})
	}
	return out.DeliverAdmins(ctx, subject, htmlBody)
}

// NotifyAdmins implements consolesetting.Notifier: it returns at once and
// delivers in the background.
func (d *Destinations) NotifyAdmins(ctx context.Context, subject, htmlBody string) error {
	for _, c := range d.channels {
		d.pending.Go(func() {
			defer func() {
				if recover() != nil {
					d.logPanic(c.ID())
				}
			}()
			_ = recorded{d, c}.DeliverAdmins(context.WithoutCancel(ctx), subject, htmlBody)
		})
	}
	return nil
}

// wait returns when no delivery runs in the background any more.
func (d *Destinations) wait() { d.pending.Wait() }

// logPanic writes where a sender failed. What it said stays out: it can hold
// the address.
func (d *Destinations) logPanic(id string) {
	d.log.Error("alert sender failed", "alert", "alert_sender_panic", "destination", id, "stack", string(debug.Stack()))
}

// trySend is c.Send; a panic in a mail or HTTP library is a failed delivery.
func (d *Destinations) trySend(ctx context.Context, c Channel, subject, htmlBody string) (err error) {
	defer func() {
		if recover() != nil {
			d.logPanic(c.ID())
			err = &adminnotice.DeliveryError{Code: adminnotice.CodeFailed}
		}
	}()
	return c.Send(ctx, subject, htmlBody)
}

// recorded is a channel whose outcomes are kept.
type recorded struct {
	d *Destinations
	c Channel
}

func (r recorded) DeliverAdmins(ctx context.Context, subject, htmlBody string) error {
	st, err := r.c.Status(ctx)
	if err != nil {
		return fmt.Errorf("read alert destination %s: %w", r.c.ID(), err)
	}
	if !st.On {
		return adminnotice.ErrNoChannel
	}
	return r.d.send(ctx, r.c, st.Address, subject, htmlBody, false)
}

// send delivers and keeps the outcome.
func (d *Destinations) send(ctx context.Context, c Channel, address, subject, htmlBody string, test bool) error {
	sendErr := d.trySend(ctx, c, subject, htmlBody)
	code, status := adminnotice.Outcome(sendErr)
	if sendErr != nil {
		d.log.Warn("alert not delivered", "alert", "alert_not_delivered", "destination", c.ID(), "reason", code, "status", status)
	}
	res := Result{At: d.now().UTC(), Code: code, Status: status}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	// The address may have changed meanwhile: the outcome says nothing about
	// the new one.
	if st, err := c.Status(ctx); err != nil || st.Address != address {
		return sendErr
	}
	_, err := d.update(ctx, c.ID(), address, shared.ID{}, func(r record) (record, error) { return r.apply(res, test), nil })
	if err != nil {
		d.log.Warn("result of an alert not stored", "destination", c.ID(), "error", err)
	}
	return sendErr
}

// update changes the record of one destination; a change by another replica
// is read again.
func (d *Destinations) update(ctx context.Context, id, address string, by shared.ID, change func(record) (record, error)) (record, error) {
	for try := 1; ; try++ {
		recs, meta, err := d.store.Fresh(ctx)
		if err != nil {
			return record{}, err
		}
		r := recs[id]
		if r.Address != address {
			r = record{Address: address}
		}
		if r, err = change(r); err != nil {
			return record{}, err
		}
		next := map[string]record{id: r}
		for k, v := range recs {
			if k != id {
				next[k] = v
			}
		}
		_, err = d.store.Put(ctx, next, meta.Version, by)
		if err == nil || !errors.Is(err, platformsetting.ErrVersionConflict) || try == recordTries {
			return r, err
		}
	}
}

// The test message has the length and the form of a real alert.
const (
	testSubject = "Test alert"
	testBody    = "<p>This is a <strong>test</strong> of this platform's alerts. Nothing is wrong.</p>" +
		"<p>A real alert comes the same way. Answer in the platform console, Settings &gt; Alerts, whether you see this message.</p>"
)

// Test sends a test message the way a real alert goes and returns the
// destination with the result. The audit log says who sent it.
func (d *Destinations) Test(ctx context.Context, actor *admin.AdminUser, id, ip, userAgent string) (Destination, error) {
	c, st, err := d.pick(ctx, actor, id)
	if err != nil {
		return Destination{}, err
	}
	code, status := adminnotice.Outcome(d.send(ctx, c, st.Address, testSubject, testBody, true))
	details := map[string]any{"destination": id, "result": code}
	if status != 0 {
		details["status"] = status
	}
	d.recorder.RecordUse(ctx, actor, consolesetting.Change{
		Action: ActionTested, Key: DestinationsKey, Title: "Alert destination",
		Method: "POST", Path: "/api/v1/admin/alert-destinations/" + id + "/test", Details: details,
	}, ip, userAgent)
	return d.one(ctx, c)
}

// Seen keeps the answer to "Did you see the test message?" for the test that
// was sent at testedAt.
func (d *Destinations) Seen(ctx context.Context, actor *admin.AdminUser, id string, seen bool, testedAt time.Time, ip, userAgent string) (Destination, error) {
	c, st, err := d.pick(ctx, actor, id)
	if err != nil {
		return Destination{}, err
	}
	at := d.now().UTC()
	_, err = d.update(ctx, id, st.Address, actor.ID(), func(r record) (record, error) {
		open := r.openTest()
		if open == nil || !open.At.Equal(testedAt) {
			return r, ErrNoOpenTest
		}
		if at.Before(open.At) {
			at = open.At
		}
		r.Seen, r.SeenAt = &seen, &at
		return r, nil
	})
	if err != nil {
		return Destination{}, err
	}
	d.recorder.Record(ctx, actor, consolesetting.Change{
		Action: ActionSeen, Key: DestinationsKey, Title: "Alert destination",
		Method: "POST", Path: "/api/v1/admin/alert-destinations/" + id + "/seen",
		Details: map[string]any{"destination": id, "seen": seen},
	}, ip, userAgent)
	return d.one(ctx, c)
}

func (d *Destinations) pick(ctx context.Context, actor *admin.AdminUser, id string) (Channel, ChannelStatus, error) {
	if actor == nil {
		return nil, ChannelStatus{}, ErrNoActor
	}
	c := d.channel(id)
	if c == nil {
		return nil, ChannelStatus{}, ErrUnknownDestination
	}
	st, err := c.Status(ctx)
	if err == nil && st.Address == "" {
		err = ErrNotConfigured
	}
	return c, st, err
}

func (d *Destinations) one(ctx context.Context, c Channel) (Destination, error) {
	l, err := d.Only(c.ID()).List(ctx)
	if err != nil {
		return Destination{}, err
	}
	return l.Destinations[0], nil
}

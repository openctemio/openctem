package sensorpairing_test

// A sensor whose first pairing step was answered but whose answer got lost
// may repeat that step with the same enrollment token
// (docs/rfcs/RFC-052-sensor-pairing-and-authorization.md §4.4): same token,
// same key, no sensor created yet, while the first request is still open.
// The repeat replaces the request; everything else is refused as before.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
)

const (
	replacedSays        = "The sensor asked again. Check the new code."
	actionRefused       = "sensor.enrollment_refused"
	actionSuperseded    = "sensor.pairing_superseded"
	actionTokenRepeated = "sensor.instance_enrollment_token.repeat"
	actionTokenRefused  = "sensor.instance_enrollment_token.refused"
	maxRepeats          = 10
)

// again is the same sensor (same key) starting over: a new nonce, no
// memory of the first answer.
func again(s *sensor) *sensor {
	n := make([]byte, 32)
	_, _ = rand.Read(n)
	return &sensor{key: s.key, nonce: n, commitment: pairing.Commit(n)}
}

// tokenKind runs the cases both kinds of enrollment token share.
type tokenKind struct {
	name   string
	f      *fixture
	sink   *auditSink
	token  string
	start  func(s *sensor) error
	column string // of sensor_pairings, naming the token
}

func bothKinds(t *testing.T, run func(t *testing.T, k *tokenKind)) {
	t.Run("instance token", func(t *testing.T) {
		f := newFixture(t)
		f.now = time.Now().UTC()
		k := &tokenKind{name: "instance", f: f, sink: &auditSink{}, column: "instance_token_id"}
		k.token = f.issue(k.sink, time.Hour)
		k.start = func(s *sensor) error { return f.startWithToken(s, k.token) }
		run(t, k)
	})
	t.Run("organization token", func(t *testing.T) {
		f, a := enrollmentFixture(t)
		f.now = time.Now().UTC()
		k := &tokenKind{name: "organization", f: f, sink: &auditSink{}, column: "enrollment_token_id"}
		k.token = f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "repeat", MaxUses: 1}).Token
		k.start = func(s *sensor) error { return f.enroll(s, k.token, "203.0.113.80") }
		run(t, k)
	})
}

func (f *fixture) countRows(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return n
}

func (f *fixture) openRequests(s *sensor) int {
	return f.countRows(`SELECT count(*) FROM sensor_pairings WHERE thumbprint = $1 AND status = 'pending'`, s.thumb())
}

func (f *fixture) sensorsOfKey(s *sensor) int {
	return f.countRows(`SELECT count(*) FROM sensor_keys WHERE thumbprint = $1`, s.thumb())
}

func mustStart(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func mustRefuse(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, sensorpairing.ErrEnrollmentRefused) {
		t.Fatalf("%s: %v, want the uniform refusal", what, err)
	}
}

// The first answer is lost; the second start gets a fresh answer and ends
// with one sensor, and the token counts one use.
func TestRepeatedStart_LostAnswer_DB(t *testing.T) {
	bothKinds(t, func(t *testing.T, k *tokenKind) {
		first := newSensor(1)
		mustStart(t, "first start", k.start(first))
		second := again(first)
		mustStart(t, "second start after a lost answer", k.start(second))
		if second.resp.PairingID == first.resp.PairingID {
			t.Fatal("the repeat kept the id of the request it replaces")
		}
		if n := k.f.openRequests(second); n != 1 {
			t.Fatalf("open requests of the key = %d, want 1", n)
		}
		// The replaced request accepts neither its own nonce nor the new one.
		for _, nonce := range [][]byte{first.nonce, second.nonce} {
			id := mustID(t, first.resp.PairingID)
			if err := k.f.svc.Reveal(context.Background(), id, first.thumb(), pairing.RevealRequest{SensorNonce: pairing.Encode(nonce)}); err == nil {
				t.Fatal("the replaced request accepted a nonce")
			}
		}
		// The new request does not accept the old nonce.
		old := &sensor{key: first.key, nonce: first.nonce, resp: second.resp}
		if err := k.f.revealErr(old); err == nil {
			t.Fatal("the new request accepted the nonce of the replaced one")
		}
		k.f.reveal(second)
		st := k.f.status(second)
		if st.Status != pairing.StatusApproved || st.Identity == nil {
			t.Fatalf("status after the repeat: %+v", st)
		}
		if _, err := k.f.confirm(second, st.Identity); err != nil {
			t.Fatalf("confirm: %v", err)
		}
		if n := k.f.sensorsOfKey(second); n != 1 {
			t.Fatalf("sensors of the key = %d, want 1", n)
		}
		if k.name == "organization" {
			if n := k.f.countRows(`SELECT use_count FROM sensor_enrollment_tokens t JOIN sensor_pairings p ON p.enrollment_token_id = t.id
				WHERE p.id = $1`, second.resp.PairingID); n != 1 {
				t.Fatalf("uses = %d, want 1", n)
			}
		}
		// Once a sensor exists the same key never starts again.
		mustRefuse(t, "start after the sensor was created", k.start(again(first)))
		if n := k.f.openRequests(first); n != 0 {
			t.Fatalf("a refused start left %d open requests", n)
		}
	})
}

// Another key is refused with the same answer and changes nothing.
func TestRepeatedStart_OtherKeyRefused_DB(t *testing.T) {
	bothKinds(t, func(t *testing.T, k *tokenKind) {
		first := newSensor(1)
		mustStart(t, "first start", k.start(first))
		mustRefuse(t, "another key", k.start(newSensor(2)))
		k.f.reveal(first)
		if st := k.f.status(first); st.Status != pairing.StatusApproved {
			t.Fatalf("the first request did not survive another key's try: %+v", st)
		}
	})
}

// Repeating never moves the end, and stops at ten.
func TestRepeatedStart_EndNeverMovesAndRepeatsAreLimited_DB(t *testing.T) {
	bothKinds(t, func(t *testing.T, k *tokenKind) {
		first := newSensor(1)
		mustStart(t, "first start", k.start(first))
		end := first.resp.ExpiresAt
		for i := 1; i <= maxRepeats; i++ {
			k.f.now = k.f.now.Add(5 * time.Second)
			s := again(first)
			mustStart(t, "repeat", k.start(s))
			if !s.resp.ExpiresAt.Equal(end) {
				t.Fatalf("repeat %d moved the end from %s to %s", i, end, s.resp.ExpiresAt)
			}
		}
		mustRefuse(t, "repeat after the limit", k.start(again(first)))
		if n := k.f.openRequests(first); n != 1 {
			t.Fatalf("open requests = %d, want the last accepted one", n)
		}
	})
}

// After the first request's ten minutes an instance token is dead. An
// organization token opens a new request, as before.
func TestRepeatedStart_AfterTheRequestEnded_DB(t *testing.T) {
	bothKinds(t, func(t *testing.T, k *tokenKind) {
		first := newSensor(1)
		mustStart(t, "first start", k.start(first))
		k.f.now = first.resp.ExpiresAt.Add(time.Second)
		err := k.start(again(first))
		if k.name == "instance" {
			mustRefuse(t, "after the window", err)
			return
		}
		mustStart(t, "a new request after the first expired", err)
	})
}

// The token's own expiry ends the repeats too.
func TestRepeatedStart_ExpiredToken_DB(t *testing.T) {
	bothKinds(t, func(t *testing.T, k *tokenKind) {
		table := map[string]string{"instance": "instance_enrollment_tokens", "organization": "sensor_enrollment_tokens"}[k.name]
		first := newSensor(1)
		mustStart(t, "first start", k.start(first))
		k.f.exec(`UPDATE `+table+` SET expires_at = $2 WHERE id = (SELECT `+k.column+` FROM sensor_pairings WHERE id = $1)`,
			first.resp.PairingID, k.f.now.Add(time.Minute))
		mustStart(t, "repeat before the token expires", k.start(again(first)))
		k.f.now = k.f.now.Add(2 * time.Minute)
		mustRefuse(t, "repeat after the token expired", k.start(again(first)))
	})
}

// Two starts of one key at the same moment leave one open request.
func TestRepeatedStart_TwoAtOnce_DB(t *testing.T) {
	bothKinds(t, func(t *testing.T, k *tokenKind) {
		first := newSensor(1)
		mustStart(t, "first start", k.start(first))
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			wg.Add(1)
			go func() { defer wg.Done(); errs[i] = k.start(again(first)) }()
		}
		wg.Wait()
		accepted := 0
		for _, err := range errs {
			if err == nil {
				accepted++
			} else if !errors.Is(err, sensorpairing.ErrEnrollmentRefused) {
				t.Fatalf("a start at the same moment: %v", err)
			}
		}
		if accepted == 0 {
			t.Fatal("no repeat was accepted")
		}
		if n := k.f.openRequests(first); n != 1 {
			t.Fatalf("open requests = %d, want 1", n)
		}
	})
}

// A repeat never waits for, nor deadlocks with, an approval that holds the
// request: the approval locks the request first and the token second.
func TestRepeatedStart_WhileAnApprovalRuns_DB(t *testing.T) {
	bothKinds(t, func(t *testing.T, k *tokenKind) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		first := newSensor(1)
		mustStart(t, "first start", k.start(first))
		mustStart(t, "repeat with nothing in its way", k.start(again(first)))
		tx, err := k.f.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM sensor_pairings WHERE thumbprint = $1 AND status = 'pending' FOR UPDATE`,
			first.thumb()).Scan(&id); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- k.start(again(first)) }()
		select {
		case err := <-done:
			mustRefuse(t, "repeat during an approval", err)
		case <-time.After(10 * time.Second):
			t.Fatal("the repeat waits for the approval")
		}
	})
}

// The person who looks at the old code: one row in the list, and approving
// the replaced request says why, without closing the new one.
func TestRepeatedStart_ApprovingTheReplacedRequest_DB(t *testing.T) {
	f, a := enrollmentFixture(t)
	f.withTenantsAndAudit()
	f.cleanAudit(a.TenantID)
	ctx := context.Background()
	v := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "by-hand", RequireApproval: true})
	first := newSensor(1)
	mustStart(t, "first start", f.enroll(first, v.Token, "203.0.113.81"))
	f.reveal(first)
	in := approve(a, "")
	in.Fingerprint = first.sas()

	second := again(first)
	mustStart(t, "second start", f.enroll(second, v.Token, "203.0.113.81"))
	for _, revealed := range []bool{false, true} {
		if revealed {
			f.reveal(second)
		}
		_, err := f.svc.Approve(ctx, a, mustID(t, first.resp.PairingID), in)
		if err == nil || errors.Is(err, sensorpairing.ErrNotFound) || !strings.Contains(err.Error(), replacedSays) {
			t.Fatalf("approving the replaced request (new one revealed: %v): %v, want %q", revealed, err, replacedSays)
		}
	}
	pend, err := f.svc.ListPending(ctx, a)
	if err != nil || len(pend) != 1 || pend[0].ID != second.resp.PairingID || pend[0].SAS != second.sas() {
		t.Fatalf("open list after the repeat: %+v (%v), want only the new request", pend, err)
	}
	// Another organization still learns nothing about it.
	other := f.org("org-other-" + shared.NewID().String()[:8])
	if _, err := f.svc.Approve(ctx, other, mustID(t, first.resp.PairingID), sensorpairing.ApproveInput{
		Fingerprint: first.sas(), OrganizationID: other.TenantID.String()}); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("another organization approving it: %v", err)
	}
	if _, err := f.approveP(ctx, a, mustID(t, second.resp.PairingID), approve(a, "")); err != nil {
		t.Fatalf("approve the new request: %v", err)
	}
	if n := f.auditCount(a.TenantID, actionSuperseded); n != 1 {
		t.Fatalf("audit entries for the accepted repeat = %d, want 1", n)
	}
}

// Revoking the token closes the request it opened, and the repeat is
// refused.
func TestRepeatedStart_RevokedToken_DB(t *testing.T) {
	f, a := enrollmentFixture(t)
	ctx := context.Background()
	v := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "revoke-repeat", RequireApproval: true})
	first := newSensor(1)
	mustStart(t, "first start", f.enroll(first, v.Token, "203.0.113.82"))
	f.reveal(first)
	if _, err := f.svc.RevokeEnrollmentToken(ctx, a, mustID(t, v.ID)); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	mustRefuse(t, "repeat after the revocation", f.enroll(again(first), v.Token, "203.0.113.82"))
	if st := f.status(first); st.Status != pairing.StatusExpired {
		t.Fatalf("the sensor still sees its request as %q after the token was revoked", st.Status)
	}
	if n := f.openRequests(first); n != 0 {
		t.Fatalf("open requests of a revoked token = %d", n)
	}
}

// Revoking does not wait for an approval that holds the request; that
// approval then finds the token revoked.
func TestRepeatedStart_RevokedDuringAnApproval_DB(t *testing.T) {
	f, a := enrollmentFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	v := f.createToken(a, sensorpairing.CreateEnrollmentTokenInput{Name: "revoke-race", RequireApproval: true})
	s := newSensor(1)
	mustStart(t, "start", f.enroll(s, v.Token, "203.0.113.83"))
	f.reveal(s)
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM sensor_pairings WHERE id = $1 FOR UPDATE`, s.resp.PairingID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := f.svc.RevokeEnrollmentToken(ctx, a, mustID(t, v.ID)); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("revoke: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the revocation waits for the approval")
	}
	_ = tx.Rollback()
	if _, err := f.approveP(ctx, a, mustID(t, s.resp.PairingID), approve(a, "")); !errors.Is(err, sensorpairing.ErrNotFound) {
		t.Fatalf("approve after the revocation: %v", err)
	}
}

// A used token in the wrong hands cannot fill the audit log: one entry per
// key, at most ten keys with an entry of their own, and the others counted.
func TestRefusedStart_AuditIsBounded_DB(t *testing.T) {
	bothKinds(t, func(t *testing.T, k *tokenKind) {
		ctx := context.Background()
		var tenant shared.ID
		if k.name == "organization" {
			k.f.withTenantsAndAudit()
			var id string
			if err := k.f.db.QueryRowContext(ctx, `SELECT tenant_id FROM sensor_enrollment_tokens WHERE name = 'repeat' ORDER BY created_at DESC LIMIT 1`).Scan(&id); err != nil {
				t.Fatal(err)
			}
			tenant = mustID(t, id)
			k.f.cleanAudit(tenant)
		}
		entries := func() int {
			if k.name == "organization" {
				return k.f.auditCount(tenant, actionRefused)
			}
			n := 0
			for _, a := range k.sink.actions() {
				if a == actionTokenRefused {
					n++
				}
			}
			return n
		}
		mustStart(t, "first start", k.start(newSensor(1)))
		thief := newSensor(2)
		for range 50 {
			mustRefuse(t, "a used token", k.start(again(thief)))
		}
		if n := entries(); n != 1 {
			t.Fatalf("entries after 50 tries of one key = %d, want 1", n)
		}
		k.f.now = k.f.now.Add(11 * time.Minute)
		mustRefuse(t, "a used token", k.start(newSensor(3)))
		if n := entries(); n != 3 {
			t.Fatalf("entries after the window = %d, want 3 (first try, the count of the rest, the new key)", n)
		}
		if k.name == "instance" {
			found := false
			for _, r := range k.sink.rows {
				found = found || (r.Action == actionTokenRefused && strings.Contains(fmt.Sprint(r.RequestBody), `49`))
			}
			if !found {
				t.Fatal("no entry carries the count of the 49 further tries")
			}
		}
		k.f.now = k.f.now.Add(11 * time.Minute)
		before := entries()
		for range 50 {
			mustRefuse(t, "a used token, a new key each time", k.start(newSensor(4)))
		}
		if n := entries() - before; n > 11 {
			t.Fatalf("entries for 50 different keys = %d, want at most 11", n)
		}
	})
}

// An accepted repeat with an instance token is in the console's log, once
// per repeat, and never carries the token.
func TestRepeatedStart_InstanceTokenAudited_DB(t *testing.T) {
	f := newFixture(t)
	sink := &auditSink{}
	token := f.issue(sink, time.Hour)
	first := newSensor(1)
	mustStart(t, "first start", f.startWithToken(first, token))
	mustStart(t, "second start", f.startWithToken(again(first), token))
	want := []string{admin.AuditActionInstanceTokenCreate, admin.AuditActionInstanceTokenRedeem, actionTokenRepeated}
	if got := sink.actions(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("console log = %v, want %v", got, want)
	}
	for _, r := range sink.rows {
		if strings.Contains(fmt.Sprint(r.RequestBody), token) {
			t.Fatalf("the entry %s carries the token", r.Action)
		}
	}
}

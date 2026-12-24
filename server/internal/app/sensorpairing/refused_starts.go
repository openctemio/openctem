package sensorpairing

// Audit of refused starts that carried a known enrollment token. Whoever
// holds a used token can send it again and again, with a new key each time,
// so what reaches the audit log is bounded: within a window a token gets one
// entry per key for its first maxRefusedKeys keys and one for all others
// together. When the window ends, each of them that saw more tries gets one
// entry with the count. The bookkeeping is per API process.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
)

const (
	refusedWindow  = 10 * time.Minute
	maxRefusedKeys = 10
	// otherKeys stands for every key past maxRefusedKeys (a thumbprint is
	// never empty).
	otherKeys = ""
)

// Audit fields more than one entry carries.
const (
	// metaKeyFingerprint names a sensor key.
	metaKeyFingerprint = "key_fingerprint"
	// metaPairingID names a pairing request.
	metaPairingID = "pairing_id"
)

// refusedStart is one line of the audit: who was refused with which token.
type refusedStart struct {
	tokenID   shared.ID
	tokenName string
	// tenantID is the organization of the token; zero for an instance token
	// (console log).
	tenantID shared.ID

	thumbprint string // otherKeys: more keys than get an entry of their own
	reason     sensordom.EnrollmentRefusal
	sourceIP   string
	hostFacts  map[string]string
	further    int // tries after the first one in the window
}

type refusedTokenWindow struct {
	since time.Time
	keys  map[string]*refusedStart
}

type refusedStarts struct {
	mu     sync.Mutex
	tokens map[shared.ID]*refusedTokenWindow
}

// note counts r and returns the entries to write now: what an ended window
// of this token left, and r itself when it is the first of its key.
func (l *refusedStarts) note(r refusedStart, now time.Time) []refusedStart {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []refusedStart
	w := l.tokens[r.tokenID]
	if w != nil && now.Sub(w.since) >= refusedWindow {
		out, w = w.rest(), nil
	}
	if w == nil {
		w = &refusedTokenWindow{since: now, keys: map[string]*refusedStart{}}
		if l.tokens == nil {
			l.tokens = map[shared.ID]*refusedTokenWindow{}
		}
		l.tokens[r.tokenID] = w
	}
	if w.keys[r.thumbprint] == nil && len(w.keys) >= maxRefusedKeys {
		r.thumbprint, r.hostFacts = otherKeys, nil
	}
	if seen := w.keys[r.thumbprint]; seen != nil {
		seen.further++
		seen.reason, seen.sourceIP = r.reason, r.sourceIP
		return out
	}
	w.keys[r.thumbprint] = &r
	return append(out, r)
}

// ended removes the windows that are over and returns their counts.
func (l *refusedStarts) ended(now time.Time) []refusedStart {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []refusedStart
	for id, w := range l.tokens {
		if now.Sub(w.since) >= refusedWindow {
			out = append(out, w.rest()...)
			delete(l.tokens, id)
		}
	}
	return out
}

func (w *refusedTokenWindow) rest() []refusedStart {
	var out []refusedStart
	for _, r := range w.keys {
		if r.further > 0 {
			out = append(out, *r)
		}
	}
	return out
}

// auditRefusedStart records that the token of r (known, unusable for p) was
// refused.
func (s *Service) auditRefusedStart(ctx context.Context, r refusedStart, reason sensordom.EnrollmentRefusal, p *sensordom.Pairing) {
	r.thumbprint, r.reason, r.sourceIP, r.hostFacts = p.Thumbprint, reason, ipString(p), auditHostFacts(p.HostFacts)
	for _, e := range s.refused.note(r, s.now()) {
		s.writeRefusedStart(ctx, e)
	}
}

// flushRefusedStarts writes the counts of the windows that are over.
func (s *Service) flushRefusedStarts(ctx context.Context, now time.Time) {
	for _, e := range s.refused.ended(now) {
		s.writeRefusedStart(ctx, e)
	}
}

func (s *Service) writeRefusedStart(ctx context.Context, r refusedStart) {
	who, meta := "A sensor", map[string]any{"reason": string(r.reason)}
	if r.thumbprint == otherKeys {
		who, meta["other_keys"] = "Sensors with other keys", true
	} else {
		meta[metaKeyFingerprint] = pairing.KeyFingerprint(r.thumbprint)
	}
	msg := fmt.Sprintf("%s: refused enrollment with token %q (%s)", who, r.tokenName, r.reason)
	if r.further > 0 {
		meta["further_tries"] = r.further
		msg = fmt.Sprintf("%s: refused enrollment with token %q %d more times (%s)", who, r.tokenName, r.further, r.reason)
	}
	if len(r.hostFacts) > 0 {
		meta["host_facts"] = r.hostFacts
	}
	if r.tenantID.IsZero() {
		s.writeAdminAuditStatus(ctx, nil, actorSensor, admin.AuditActionInstanceTokenRefused,
			admin.ResourceTypeInstanceEnrollmentToken, &r.tokenID, r.tokenName, r.sourceIP, "", meta, http.StatusUnauthorized)
		return
	}
	ev := auditapp.NewFailureEvent(auditdom.ActionSensorEnrollmentRefused, auditdom.ResourceTypeSensor, r.tokenID.String(),
		errors.New(string(r.reason))).WithResourceName(r.tokenName).WithMessage(msg).WithSeverity(auditdom.SeverityMedium)
	for k, v := range meta {
		ev = ev.WithMetadata(k, v)
	}
	s.logAudit(ctx, auditapp.AuditContext{TenantID: r.tenantID.String(), ActorEmail: actorEnrollment, ActorIP: r.sourceIP}, ev)
}

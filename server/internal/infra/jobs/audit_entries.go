package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AuditEntryWriter stores an entry once (postgres.AuditRepository).
type AuditEntryWriter interface {
	CreateOnce(ctx context.Context, log *audit.AuditLog) error
}

// auditEntryLateAfter is the try from which a waiting entry is an error: the
// fifth, about eight minutes after the first.
const auditEntryLateAfter = 5

// waitingError keeps a job on the queue however often it failed.
type waitingError struct{ err error }

func (e waitingError) Error() string { return e.err.Error() }
func (e waitingError) Unwrap() error { return e.err }

// Waiting tells the worker never to give the job up.
func (waitingError) Waiting() bool { return true }

// AuditEntryHandler writes an audit_entry job. The organization is the job
// row's, never the payload's. The job is never given up: a content the
// database refuses ends as a short entry, anything else is tried again.
func AuditEntryHandler(w AuditEntryWriter, log *logger.Logger) func(context.Context, durablejob.Claimed) error {
	return func(ctx context.Context, j durablejob.Claimed) error {
		entry, label, err := audit.DecodeEntry(j.Payload, j.TenantID)
		if err == nil {
			// The job's subject is the entry's identity.
			entry.WithID(j.SubjectID)
			err = w.CreateOnce(withLabel(ctx, label), entry)
			if err == nil {
				return nil
			}
		}
		if entry == nil || errors.Is(err, audit.ErrEntryRefused) {
			log.Error("audit entry could not be stored as it is; storing it shortened",
				"entry_id", j.SubjectID.String(), "tenant_id", j.TenantID.String(), "error", logger.SanitizeError(err))
			if err = w.CreateOnce(ctx, audit.ShortEntry(entry, j.SubjectID, j.TenantID, time.Now().UTC(), label)); err == nil {
				return nil
			}
		}
		if j.Attempts >= auditEntryLateAfter {
			metrics.AuditEntriesLate.Inc()
			log.Error("audit entry still waits to be written", "entry_id", j.SubjectID.String(),
				"tenant_id", j.TenantID.String(), "attempt", j.Attempts, "error", logger.SanitizeError(err))
		}
		return waitingError{err}
	}
}

func withLabel(ctx context.Context, l *vialabel.Label) context.Context {
	if l == nil || !l.Valid() {
		return ctx
	}
	return vialabel.With(ctx, *l)
}

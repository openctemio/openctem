// Package platformchange writes what a platform administrator changes for an
// organization to that organization's own audit log
// (docs/specs/platform-changes-in-organization-log.md).
package platformchange

import (
	"context"
	"errors"
	"strings"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// NotRecordedMessage is the fixed sentence a person reads for ErrNotRecorded.
const NotRecordedMessage = "the change was not made: it could not be written to the organization's audit log"

// ErrNotRecorded: the organization's audit log could not be written, so the
// change was not made.
var ErrNotRecorded = errors.New(NotRecordedMessage)

// AuditLogger writes the organization's audit log (*audit.AuditService).
type AuditLogger interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Values are what a setting is before or after a change, by name.
type Values map[string]any

// Change is one change of one setting of one organization. It has no field for
// the administrator, who stays in the platform's log.
type Change struct {
	TenantID shared.ID
	// Item is the stable key of the setting, e.g. "limit.assets".
	Item string
	// Name is what people read, e.g. "Limit: assets".
	Name string
	// Before never holds a reason: one from before this log was kept was
	// written for administrators only.
	Before, After Values
	// Reason of this change, "" when none was given.
	Reason string
}

// Recorder writes the changes.
type Recorder struct {
	audit AuditLogger
	log   *logger.Logger
}

// NewRecorder creates the recorder.
func NewRecorder(audit AuditLogger, log *logger.Logger) *Recorder {
	return &Recorder{audit: audit, log: log.With("service", "platformchange")}
}

// Apply records the change and then saves it. Without the record the change is
// not made (ErrNotRecorded). A save that fails after the record gets a second
// entry saying so. A nil Recorder only saves.
func (r *Recorder) Apply(ctx context.Context, c Change, save func() error) error {
	if r == nil {
		return save()
	}
	if err := r.write(ctx, c, auditdom.ResultSuccess, "A platform administrator changed this setting"); err != nil {
		r.log.Error("platform change not recorded, so not made", "tenant_id", c.TenantID.String(), "item", c.Item, "error", err)
		return ErrNotRecorded
	}
	err := save()
	if err != nil {
		if werr := r.write(ctx, c, auditdom.ResultFailure, "The change of the entry before this one was not saved"); werr != nil {
			r.log.Error("record that a platform change failed", "tenant_id", c.TenantID.String(), "item", c.Item, "error", werr)
		}
	}
	return err
}

func (r *Recorder) write(ctx context.Context, c Change, result auditdom.Result, message string) error {
	after := Values{}
	for k, v := range c.After {
		after[k] = v
	}
	if reason := strings.TrimSpace(c.Reason); reason != "" {
		after["reason"] = reason
	}
	ev := auditapp.NewSuccessEvent(auditdom.ActionPlatformSettingChanged, auditdom.ResourceTypeSettings, c.Item).
		WithResourceName(c.Name).
		WithMessage(message).
		WithChanges(&auditdom.Changes{Before: c.Before, After: after}).
		WithMetadata("setting", c.Item)
	ev.Result = result
	return r.audit.LogEvent(ctx, auditapp.AuditContext{TenantID: c.TenantID.String(), ActorEmail: auditapp.PlatformActor}, ev)
}

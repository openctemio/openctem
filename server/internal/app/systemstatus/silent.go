package systemstatus

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	covdom "github.com/openctemio/openctem/server/pkg/domain/coverage"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A sensor that has sent nothing for SilentAfter is gone, not restarting
// (docs/specs/silent-sensor-notices.md). Each audience is told once when it
// begins and once when the sensor is heard again.

// SilentAfter is how long a sensor must be silent before people are told.
const SilentAfter = 24 * time.Hour

// silentNamesShown is how many sensor names a notice lists.
const silentNamesShown = 3

const silentURL = "/sensors"

// SilentSensor is one sensor a notice is about. TenantID is zero for a shared
// sensor.
type SilentSensor struct {
	ID, TenantID shared.ID
	Name         string
}

// SilentSensorStore reads the silent sensors and remembers who was told. Only
// active, long-running sensors count: a disabled, revoked or one-shot sensor
// raises nothing.
type SilentSensorStore interface {
	// ForgetInactiveSilentForPlatform drops the marks of sensors that were
	// disabled or revoked: they are no longer expected, so nothing is told.
	ForgetInactiveSilentForPlatform(ctx context.Context) error
	// ClaimSilentForPlatform marks and returns the organizations' sensors
	// silent for longer than after that their organization was not told of.
	ClaimSilentForPlatform(ctx context.Context, after time.Duration) ([]SilentSensor, error)
	// ClaimHeardAgainForPlatform unmarks and returns the sensors heard from
	// since their organization was told.
	ClaimHeardAgainForPlatform(ctx context.Context) ([]SilentSensor, error)
	// ListSilentToAlarmForPlatform returns every silent sensor, shared ones
	// too, the platform administrators were not told of.
	ListSilentToAlarmForPlatform(ctx context.Context, after time.Duration) ([]SilentSensor, error)
	// ListHeardAgainAfterAlarmForPlatform returns the sensors heard from since
	// the platform administrators were told.
	ListHeardAgainAfterAlarmForPlatform(ctx context.Context) ([]SilentSensor, error)
	// SetAlarmedForPlatform records (or clears) that the platform
	// administrators were told.
	SetAlarmedForPlatform(ctx context.Context, ids []shared.ID, alarmed bool) error
	// PausedChecks lists the capabilities of one organization that are paused
	// because no sensor takes their work, so the notice names them.
	PausedChecks(ctx context.Context, tenantID shared.ID) ([]string, error)
}

// OrgAdmins lists the people who run an organization.
type OrgAdmins interface {
	ActiveAdminIDs(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// InApp writes an in-app notification.
type InApp interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

type silentWatch struct {
	store  SilentSensorStore
	admins OrgAdmins
	inApp  InApp
}

// SetSilentSensors makes the watcher tell about sensors that are gone: each
// organization's owners and administrators (the only people who may manage
// sensors) in the app, with or without a channel, and the platform
// administrators as counts.
func (w *Watcher) SetSilentSensors(store SilentSensorStore, admins OrgAdmins, inApp InApp) {
	w.silent = &silentWatch{store: store, admins: admins, inApp: inApp}
}

// tellSilent runs one pass over the silent sensors.
func (w *Watcher) tellSilent(ctx context.Context) error {
	s := w.silent
	if s == nil {
		return nil
	}
	if err := s.store.ForgetInactiveSilentForPlatform(ctx); err != nil {
		return fmt.Errorf("forget inactive silent sensors: %w", err)
	}
	return errors.Join(w.tellOrganizations(ctx), w.tellPlatform(ctx))
}

func (w *Watcher) tellOrganizations(ctx context.Context) error {
	s := w.silent
	gone, err := s.store.ClaimSilentForPlatform(ctx, SilentAfter)
	if err != nil {
		return fmt.Errorf("claim silent sensors: %w", err)
	}
	for tenantID, names := range namesByTenant(gone) {
		paused, err := s.store.PausedChecks(ctx, tenantID)
		if err != nil {
			// The notice still goes out, without the list.
			w.log.Warn("silent sensor notice: paused checks", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
		w.notifyAdmins(ctx, tenantID, silentNotice(names, paused))
	}
	back, err := s.store.ClaimHeardAgainForPlatform(ctx)
	if err != nil {
		return fmt.Errorf("claim sensors heard again: %w", err)
	}
	for tenantID, names := range namesByTenant(back) {
		w.notifyAdmins(ctx, tenantID, heardAgainNotice(names))
	}
	return nil
}

func namesByTenant(sensors []SilentSensor) map[shared.ID][]string {
	out := map[shared.ID][]string{}
	for _, s := range sensors {
		out[s.TenantID] = append(out[s.TenantID], s.Name)
	}
	return out
}

// listNames is the first names of a notice and how many are left out.
func listNames(names []string) (string, int) {
	if len(names) <= silentNamesShown {
		return strings.Join(names, ", "), 0
	}
	return strings.Join(names[:silentNamesShown], ", "), len(names) - silentNamesShown
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func silentNotice(names, paused []string) notificationdom.NotificationParams {
	n := len(names)
	shown, more := listNames(names)
	code, body := "sensor.silent", fmt.Sprintf("Nothing heard for over 24 hours from: %s.", shown)
	if more > 0 {
		code = "sensor.silent_more"
		body = fmt.Sprintf("Nothing heard for over 24 hours from: %s and %d more.", shown, more)
	}
	params := []any{"count", n, "names", shown, "more", more}
	if len(paused) > 0 {
		code += "_paused"
		words := make([]string, len(paused))
		checks := make([]*notificationdom.Message, len(paused))
		for i, c := range paused {
			words[i] = covdom.CapabilityName(c)
			checks[i] = notificationdom.Msg("sensor.paused_check", "capability", c)
		}
		body += " Paused checks: " + strings.Join(words, ", ") + "."
		params = append(params, "checks", checks)
	}
	return notificationdom.NotificationParams{
		Severity: notificationdom.SeverityHigh,
		Title:    fmt.Sprintf("%d %s silent", n, plural(n, "sensor is", "sensors are")),
		Body:     body,
		Message:  notificationdom.Msg(code, params...),
	}
}

func heardAgainNotice(names []string) notificationdom.NotificationParams {
	n := len(names)
	shown, more := listNames(names)
	code, body := "sensor.heard_again", fmt.Sprintf("Heard from again: %s.", shown)
	if more > 0 {
		code = "sensor.heard_again_more"
		body = fmt.Sprintf("Heard from again: %s and %d more.", shown, more)
	}
	return notificationdom.NotificationParams{
		Severity: notificationdom.SeverityInfo,
		Title:    fmt.Sprintf("%d %s back", n, plural(n, "sensor is", "sensors are")),
		Body:     body,
		Message:  notificationdom.Msg(code, "count", n, "names", shown, "more", more),
	}
}

// notifyAdmins sends p to the owners and administrators of one organization.
func (w *Watcher) notifyAdmins(ctx context.Context, tenantID shared.ID, p notificationdom.NotificationParams) {
	s := w.silent
	if s.admins == nil || s.inApp == nil {
		return
	}
	ids, err := s.admins.ActiveAdminIDs(ctx, tenantID)
	if err != nil {
		w.log.Warn("silent sensor notice: list administrators", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return
	}
	p.TenantID, p.Audience = tenantID, notificationdom.AudienceUser
	p.NotificationType, p.ResourceType, p.URL = notificationdom.TypeSystemAlert, "sensor", silentURL
	for _, id := range ids {
		uid := id
		p.AudienceID = &uid
		if err := s.inApp.Notify(ctx, p); err != nil {
			w.log.Warn("silent sensor notice not written", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
}

// tellPlatform tells the platform administrators counts only: no organization
// or sensor name leaves the organization. A message no channel accepted is
// sent again on the next pass.
func (w *Watcher) tellPlatform(ctx context.Context) error {
	s := w.silent
	gone, err := s.store.ListSilentToAlarmForPlatform(ctx, SilentAfter)
	if err != nil {
		return fmt.Errorf("list silent sensors: %w", err)
	}
	back, err := s.store.ListHeardAgainAfterAlarmForPlatform(ctx)
	if err != nil {
		return fmt.Errorf("list sensors heard again: %w", err)
	}
	if n := len(gone); n > 0 {
		subject := fmt.Sprintf("[WARNING] Sensors: %d silent for more than 24 hours", n)
		text := fmt.Sprintf("%d %s sent nothing for more than 24 hours, in %d organizations.",
			n, plural(n, "sensor has", "sensors have"), organizations(gone))
		if err := w.alarm(ctx, subject, text, gone, true); err != nil {
			return err
		}
	}
	if n := len(back); n > 0 {
		subject := fmt.Sprintf("[OK] Sensors: %d heard from again", n)
		text := fmt.Sprintf("%d %s heard from again.", n, plural(n, "silent sensor was", "silent sensors were"))
		return w.alarm(ctx, subject, text, back, false)
	}
	return nil
}

func organizations(sensors []SilentSensor) int {
	seen := map[shared.ID]bool{}
	for _, s := range sensors {
		if !s.TenantID.IsZero() {
			seen[s.TenantID] = true
		}
	}
	return len(seen)
}

func (w *Watcher) alarm(ctx context.Context, subject, text string, sensors []SilentSensor, alarmed bool) error {
	w.log.Warn("silent sensors", "alert", "system_sensors_silent", "detail", text)
	if w.n == nil {
		return nil
	}
	if err := w.n.DeliverAdmins(ctx, subject, "<p>"+htmlEscape(text)+"</p>"); err != nil {
		if errors.Is(err, adminnotice.ErrNoChannel) {
			return nil
		}
		return fmt.Errorf("tell the administrators about silent sensors: %w", err)
	}
	ids := make([]shared.ID, len(sensors))
	for i, s := range sensors {
		ids[i] = s.ID
	}
	return w.silent.store.SetAlarmedForPlatform(ctx, ids, alarmed)
}

// Package entitlement is the one place that answers what an organization may
// add and use (docs/architecture/limits.md): its effective limits and their
// usage, the check every creation path calls, the feature denies every
// module gate and named-feature seam reads, and the grace a lost feature
// keeps.
//
// Limits and denies come from the instance operator's own rows plus the
// configured sources (limits.Source): none on a self-hosted install, the
// control plane on a hosted service. No row anywhere means unlimited and
// allowed.
//
// Check is fail-closed: when a limit or usage cannot be read, the addition is
// refused. A limit never removes anything that exists.
package entitlement

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/platformchange"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Admin audit actions.
const (
	ActionSelfServiceDefaultsChanged = "platform.self_service_limits_changed"
	ActionLimitSet                   = "organization.limit_set"
	ActionLimitRemoved               = "organization.limit_removed"
	ActionControlPlaneApplied        = "organization.control_plane_entitlements_applied"
	defaultsCacheTTL                 = 15 * time.Second
	maxReasonRunes                   = 500
)

// ControlPlaneActor is the audit actor of writes made by the control plane.
const ControlPlaneActor = "control-plane"

// AuditWriter writes one admin audit row.
type AuditWriter interface {
	Create(ctx context.Context, log *admin.AuditLog) error
}

// Service serves limits, feature denies and checks.
type Service struct {
	repo    limits.Repository
	sources []limits.Source
	grants  limits.GrantProvider
	audit   AuditWriter
	log     *logger.Logger
	now     func() time.Time

	mu       sync.Mutex
	cached   limits.Limits
	version  int
	cachedAt time.Time

	modulesChanged ModulesChangeNotifier

	// changes writes an administrator's change to the organization's own log.
	changes *platformchange.Recorder

	// envStart are the starting limits of self-service organizations from
	// the environment (SELF_SERVICE_START_LIMITS); nil when not set.
	envStart limits.Limits
}

// ErrStartLimitsRequired refuses self-service sign-up while no starting
// limits are configured.
var ErrStartLimitsRequired = errors.New("self-service sign-up needs starting limits: set SELF_SERVICE_START_LIMITS " +
	"(a JSON object of limits, or \"unlimited\" to choose none), save them in Console > Settings > Limits, " +
	"or turn on the internal entitlements API")

// SetStartLimits reads SELF_SERVICE_START_LIMITS: empty (not configured),
// "unlimited" (configured, no limits) or a JSON object of limit keys.
func (s *Service) SetStartLimits(raw string) error {
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "":
		s.envStart = nil
	case strings.EqualFold(raw, "unlimited"):
		s.envStart = limits.Limits{}
	default:
		l, err := limits.DecodeLimits([]byte(raw))
		if err != nil {
			return fmt.Errorf("SELF_SERVICE_START_LIMITS: %w", err)
		}
		s.envStart = l
	}
	return nil
}

// StartLimitsConfigured reports whether the starting limits of self-service
// organizations are configured: a source (the internal API), the
// environment, or a console setting. Self-service sign-up requires it, so a
// public sign-up can never hand out unlimited organizations by accident.
func (s *Service) StartLimitsConfigured(ctx context.Context) (bool, error) {
	if len(s.sources) > 0 || s.envStart != nil {
		return true, nil
	}
	_, _, err := s.repo.GetSelfServiceDefaults(ctx)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, shared.ErrNotFound) {
		return false, nil
	}
	return false, err
}

// NewService creates the service with no source beyond the operator's own
// rows (the self-hosted default). audit may be nil.
func NewService(repo limits.Repository, audit AuditWriter, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{repo: repo, audit: audit, log: log.With("service", "entitlement"), now: time.Now}
}

// SetPlatformChanges writes what an administrator changes to the organization's
// own audit log, before the change is made.
func (s *Service) SetPlatformChanges(r *platformchange.Recorder) { s.changes = r }

// SetSources replaces the configured sources (limits.NoneSource when none).
func (s *Service) SetSources(src ...limits.Source) { s.sources = src }

// SourceNames lists the configured sources (the system page shows them).
func (s *Service) SourceNames() []string {
	if len(s.sources) == 0 {
		return []string{limits.NoneSource{}.Name()}
	}
	out := make([]string, 0, len(s.sources))
	for _, src := range s.sources {
		out = append(out, src.Name())
	}
	return out
}

// SelfServiceDefaults returns the limits a new self-service organization
// starts with (empty until an administrator saves some) and their version
// (0: not stored).
func (s *Service) SelfServiceDefaults(ctx context.Context) (limits.Limits, int, error) {
	s.mu.Lock()
	if s.cached != nil && s.now().Sub(s.cachedAt) < defaultsCacheTTL {
		d, v := s.cached, s.version
		s.mu.Unlock()
		return d, v, nil
	}
	s.mu.Unlock()
	d, v, err := s.repo.GetSelfServiceDefaults(ctx)
	if err != nil {
		if !errors.Is(err, shared.ErrNotFound) {
			return nil, 0, err
		}
		d, v = limits.Limits{}, 0
		if s.envStart != nil {
			d = s.envStart
		}
	}
	s.mu.Lock()
	s.cached, s.version, s.cachedAt = d, v, s.now()
	s.mu.Unlock()
	return d, v, nil
}

// Summary is an organization's effective limits, denied features and usage.
type Summary struct {
	Limits    []limits.Effective `json:"limits"`
	Denied    []DeniedFeature    `json:"denied_features"`
	OverLimit bool               `json:"over_limit"`
	// Applies: at least one limit or deny applies. "Usage & limits" is shown
	// only then.
	Applies bool `json:"applies"`
}

// DeniedFeature is one feature the organization may not use.
type DeniedFeature struct {
	Feature string        `json:"feature"`
	Origin  limits.Origin `json:"origin"`
	// ReadOnlyUntil: the organization keeps read access until then.
	ReadOnlyUntil *time.Time `json:"read_only_until,omitempty"`
}

// limitRows are the organization's limits in the order they win: the
// configured sources', then the operator's.
type limitRows []limits.Limit

// at returns the limit of each key that applies at t. The one place that
// decides it (docs/specs/temporary-limits.md).
func (rows limitRows) at(t time.Time) map[limits.Key]limits.Limit {
	out := map[limits.Key]limits.Limit{}
	for _, r := range rows {
		if l, ok := r.At(t); ok {
			out[l.Key] = l
		}
	}
	return out
}

// stored returns the limits that apply to the organization now.
func (s *Service) stored(ctx context.Context, tenantID shared.ID) (map[limits.Key]limits.Limit, error) {
	rows, err := s.rows(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return rows.at(s.now()), nil
}

// rows reads every limit of the organization, ended ones too.
func (s *Service) rows(ctx context.Context, tenantID shared.ID) (limitRows, error) {
	var out limitRows
	for _, src := range s.sources {
		list, err := src.Limits(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		for _, l := range list {
			if l.TenantID == tenantID && l.Key.PerOrganization() {
				out = append(out, l)
			}
		}
	}
	ops, err := s.repo.ListLimits(ctx, tenantID, limits.OriginOperator)
	if err != nil {
		return nil, err
	}
	for _, l := range ops {
		if l.Key.PerOrganization() {
			out = append(out, l)
		}
	}
	return out, nil
}

// limitsOf returns the organization's effective limits, without usage.
func (s *Service) limitsOf(ctx context.Context, tenantID shared.ID) ([]limits.Effective, error) {
	rows, err := s.rows(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	byKey := rows.at(s.now())
	unknown := map[limits.Key]bool{}
	for _, l := range rows {
		unknown[l.Key] = unknown[l.Key] || l.PreviousUnknown
	}
	out := make([]limits.Effective, 0, len(limits.Keys))
	for _, k := range limits.Keys {
		if !k.PerOrganization() {
			continue
		}
		e := limits.Effective{Key: k, Limit: limits.Unlimited}
		if l, ok := byKey[k]; ok {
			e.Limit, e.Origin, e.ExpiresAt, e.Reason = l.Value, l.Origin, l.ExpiresAt, l.Reason
			if l.ExpiresAt != nil && !unknown[k] {
				after := limits.Unlimited
				if next, ok := rows.at(*l.ExpiresAt)[k]; ok {
					after = next.Value
				}
				e.LimitAfter = &after
			}
		}
		e.LimitAfterUnknown = unknown[k]
		out = append(out, e)
	}
	return out, nil
}

// Effective returns the organization's limits with their usage and its
// denied features. Findings are counted (a count over the largest table)
// only while a findings limit applies; otherwise that row is Uncounted.
func (s *Service) Effective(ctx context.Context, tenantID shared.ID) (*Summary, error) {
	lims, err := s.limitsOf(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	countFindings := false
	for _, e := range lims {
		if e.Key == limits.Findings {
			countFindings = e.Limit != limits.Unlimited
		}
	}
	usage, err := s.repo.Usage(ctx, tenantID, countFindings)
	if err != nil {
		return nil, err
	}
	denied, err := s.DeniedFeatures(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	sum := &Summary{Limits: lims, Denied: denied, Applies: len(denied) > 0}
	for i := range sum.Limits {
		e := &sum.Limits[i]
		e.Used = usage[e.Key]
		e.Uncounted = (e.Key == limits.Findings && !countFindings) || e.Key.IsUncounted()
		e.OverLimit = !e.Key.IsUncounted() && e.Limit != limits.Unlimited && e.Used > e.Limit
		sum.OverLimit = sum.OverLimit || e.OverLimit
		sum.Applies = sum.Applies || e.Limit != limits.Unlimited
	}
	return sum, nil
}

// Applies reports whether a limit or a deny applies to the organization, without
// counting usage (the session bootstrap asks on every page load).
func (s *Service) Applies(ctx context.Context, tenantID shared.ID) (bool, error) {
	byKey, err := s.stored(ctx, tenantID)
	if err != nil {
		return false, err
	}
	for _, l := range byKey {
		if l.Value != limits.Unlimited {
			return true, nil
		}
	}
	denies, err := s.activeDenies(ctx, tenantID)
	if err != nil {
		return false, err
	}
	return len(denies) > 0, nil
}

// limitAndUsage returns the organization's limit of key and, when it is not
// Unlimited, its usage. An unlimited key costs no usage query.
func (s *Service) limitAndUsage(ctx context.Context, tenantID shared.ID, key limits.Key) (limit, used int, err error) {
	byKey, err := s.stored(ctx, tenantID)
	if err != nil {
		return 0, 0, err
	}
	limit = limits.Unlimited
	if l, ok := byKey[key]; ok {
		limit = l.Value
	}
	if limit == limits.Unlimited {
		return limit, 0, nil
	}
	usage, err := s.repo.Usage(ctx, tenantID, key == limits.Findings)
	if err != nil {
		return 0, 0, err
	}
	return limit, usage[key], nil
}

// Limit returns the organization's effective limit of key (limits.Unlimited
// when none applies), without counting usage: for a caller that counts
// usage itself under its own lock (the shared claim path counts shared jobs
// in flight in its claim transaction).
func (s *Service) Limit(ctx context.Context, tenantID shared.ID, key limits.Key) (int, error) {
	if !key.PerOrganization() {
		return 0, limits.ErrInvalid
	}
	byKey, err := s.stored(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	if l, ok := byKey[key]; ok {
		return l.Value, nil
	}
	return limits.Unlimited, nil
}

// Check refuses an addition of delta to key when it would exceed the
// organization's limit: *limits.ErrLimitReached. Any read error refuses too
// (fail-closed). Unlimited never refuses and counts no usage.
func (s *Service) Check(ctx context.Context, tenantID shared.ID, key limits.Key, delta int) error {
	if !key.PerOrganization() || key.IsUncounted() {
		return limits.ErrInvalid
	}
	limit, used, err := s.limitAndUsage(ctx, tenantID, key)
	if err != nil {
		s.log.Warn("limit check failed; refusing (fail-closed)", "key", string(key), "error", err)
		return &limits.ErrLimitReached{Key: key, Unavailable: true}
	}
	if limits.AllowAddition(limit, used, delta) {
		return nil
	}
	refusals.WithLabelValues(string(key)).Inc()
	return &limits.ErrLimitReached{Key: key, Limit: limit, Used: used}
}

// Headroom returns how many more of key the organization may add: Unlimited
// when no limit applies (no usage is counted), 0 at or over the limit. When
// the limit or usage cannot be read it returns *limits.ErrLimitReached with
// Unavailable (callers refuse: fail-closed).
func (s *Service) Headroom(ctx context.Context, tenantID shared.ID, key limits.Key) (int, error) {
	if !key.PerOrganization() {
		return 0, limits.ErrInvalid
	}
	limit, used, err := s.limitAndUsage(ctx, tenantID, key)
	if err != nil {
		s.log.Warn("limit headroom failed; refusing (fail-closed)", "key", string(key), "error", err)
		return 0, &limits.ErrLimitReached{Key: key, Unavailable: true}
	}
	if limit == limits.Unlimited {
		return limits.Unlimited, nil
	}
	return max(0, limit-used), nil
}

// RecordRefusals counts n additions of key refused by its limit (a caller
// that refused part of a batch after Headroom).
func (s *Service) RecordRefusals(key limits.Key, n int) {
	if n > 0 {
		refusals.WithLabelValues(string(key)).Add(float64(n))
	}
}

// CheckOrgsPerUser refuses a self-service organization for a person who
// already owns the instance's orgs_per_user (unlimited unless an
// administrator set it in the self-service defaults).
func (s *Service) CheckOrgsPerUser(ctx context.Context, userID shared.ID) error {
	d, _, err := s.SelfServiceDefaults(ctx)
	if err != nil {
		return &limits.ErrLimitReached{Key: limits.OrgsPerUser, Unavailable: true}
	}
	limit := d.Get(limits.OrgsPerUser)
	if limit == limits.Unlimited {
		return nil
	}
	n, err := s.repo.CountOwnedTenants(ctx, userID)
	if err != nil {
		return &limits.ErrLimitReached{Key: limits.OrgsPerUser, Limit: limit, Unavailable: true}
	}
	if !limits.AllowAddition(limit, n, 1) {
		refusals.WithLabelValues(string(limits.OrgsPerUser)).Inc()
		return &limits.ErrLimitReached{Key: limits.OrgsPerUser, Limit: limit, Used: n}
	}
	return nil
}

// UpdateSelfServiceDefaults saves the self-service defaults (the caller
// checked super admin and a fresh authenticator code). Audited at critical
// severity. Existing organizations are not changed.
func (s *Service) UpdateSelfServiceDefaults(ctx context.Context, actor *admin.AdminUser, d limits.Limits, expectedVersion int, ip, ua string) (int, error) {
	if actor == nil {
		return 0, errors.New("changing the self-service defaults needs an administrator")
	}
	if err := d.Validate(); err != nil {
		return 0, err
	}
	id := actor.ID()
	v, err := s.repo.SaveSelfServiceDefaults(ctx, d, expectedVersion, &id, s.now().UTC())
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.cached, s.version, s.cachedAt = d, v, s.now()
	s.mu.Unlock()
	body := map[string]any{"version": v}
	for k, val := range d {
		body[string(k)] = val
	}
	s.writeAudit(ctx, actor, ActionSelfServiceDefaultsChanged, nil, "self_service_default_limits", body, ip, ua)
	s.log.Warn("self-service default limits changed", "alert", ActionSelfServiceDefaultsChanged, "admin_id", actor.ID().String())
	return v, nil
}

// LimitInput is one operator limit for one organization.
type LimitInput struct {
	Key       limits.Key
	Value     int
	Reason    string
	ExpiresAt *time.Time
	// After is the limit from ExpiresAt on (limits.Unlimited for none); nil
	// keeps the one that was set before. Only with ExpiresAt.
	After *int
}

// ValidReason reports a non-blank reason of at most 500 characters.
func ValidReason(reason string) bool {
	r := strings.TrimSpace(reason)
	return r != "" && len([]rune(r)) <= maxReasonRunes
}

// PutLimit sets one operator limit for one organization (audited). A reason
// is required; an expiry, when given, must be in the future.
func (s *Service) PutLimit(ctx context.Context, actor *admin.AdminUser, tenantID shared.ID, in LimitInput, ip, ua string) error {
	now := s.now().UTC()
	if actor == nil || !in.Key.PerOrganization() || in.Value < limits.Unlimited || !ValidReason(in.Reason) ||
		(in.ExpiresAt != nil && !in.ExpiresAt.After(now)) ||
		(in.After != nil && (in.ExpiresAt == nil || *in.After < limits.Unlimited)) {
		return limits.ErrInvalid
	}
	reason := strings.TrimSpace(in.Reason)
	id := actor.ID()
	l := limits.Limit{TenantID: tenantID, Key: in.Key, Value: in.Value, Origin: limits.OriginOperator,
		Reason: reason, ExpiresAt: in.ExpiresAt, SetBy: &id, SetAt: now}
	if in.After != nil {
		l.Previous = &limits.Previous{Value: *in.After, Reason: reason, SetBy: &id, SetAt: now}
	}
	rows, err := s.rows(ctx, tenantID)
	if err != nil {
		return err
	}
	if err := s.changes.Apply(ctx, platformchange.Change{TenantID: tenantID, Item: "limit." + string(in.Key), Name: limitName(in.Key),
		Before: rows.logged(in.Key, now), After: rows.with(l).logged(in.Key, now), Reason: reason},
		func() error { return s.repo.SetLimit(ctx, l) }); err != nil {
		return err
	}
	body := map[string]any{"key": string(in.Key), "value": in.Value, "reason": reason}
	if in.ExpiresAt != nil {
		body["expires_at"] = in.ExpiresAt.UTC().Format(time.RFC3339)
		if e, ok := s.limitNow(ctx, tenantID, in.Key); ok && e.LimitAfter != nil {
			body["limit_after"] = *e.LimitAfter
		}
	}
	s.writeAudit(ctx, actor, ActionLimitSet, &tenantID, "tenant", body, ip, ua)
	return nil
}

// limitNow reads one limit for the audit entry; false when it cannot be read.
func (s *Service) limitNow(ctx context.Context, tenantID shared.ID, key limits.Key) (limits.Effective, bool) {
	list, err := s.limitsOf(ctx, tenantID)
	if err != nil {
		s.log.Warn("read the limit for the audit entry", "key", string(key), "error", err)
		return limits.Effective{}, false
	}
	for _, e := range list {
		if e.Key == key {
			return e, true
		}
	}
	return limits.Effective{}, false
}

// maxWithoutPrevious bounds the list of limits to settle.
const maxWithoutPrevious = 500

// WithoutPrevious lists the temporary limits, of every organization, whose
// earlier limit was lost before it was kept, and how many there are. The
// caller checked a platform administrator.
func (s *Service) WithoutPrevious(ctx context.Context) ([]limits.WithoutPrevious, int, error) {
	return s.repo.ListWithoutPrevious(ctx, s.now().UTC(), maxWithoutPrevious)
}

// DeleteLimit removes one operator limit (audited). A temporary one gives way
// to the limit it replaced.
func (s *Service) DeleteLimit(ctx context.Context, actor *admin.AdminUser, tenantID shared.ID, key limits.Key, ip, ua string) error {
	if actor == nil || !key.PerOrganization() {
		return limits.ErrInvalid
	}
	rows, err := s.rows(ctx, tenantID)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	left, found := rows.without(key, now)
	if !found {
		return shared.ErrNotFound
	}
	if err := s.changes.Apply(ctx, platformchange.Change{TenantID: tenantID, Item: "limit." + string(key), Name: limitName(key),
		Before: rows.logged(key, now), After: left.logged(key, now)},
		func() error { return s.repo.DeleteLimit(ctx, tenantID, key, limits.OriginOperator, now) }); err != nil {
		return err
	}
	body := map[string]any{"key": string(key)}
	if e, ok := s.limitNow(ctx, tenantID, key); ok {
		body["limit_after"] = e.Limit
	}
	s.writeAudit(ctx, actor, ActionLimitRemoved, &tenantID, "tenant", body, ip, ua)
	return nil
}

func limitName(key limits.Key) string { return "Limit: " + strings.ReplaceAll(string(key), "_", " ") }

func isOperators(l limits.Limit, key limits.Key) bool {
	return l.Origin == limits.OriginOperator && l.Key == key
}

// with returns the rows after an administrator sets l. A temporary limit keeps
// the one it replaces, as the table does (migration temporary_limits_keep_base).
func (rows limitRows) with(l limits.Limit) limitRows {
	out := limitRows{}
	for _, r := range rows {
		if !isOperators(r, l.Key) {
			out = append(out, r)
			continue
		}
		if l.ExpiresAt == nil || l.Previous != nil {
			continue
		}
		l.Previous, l.PreviousUnknown = r.Previous, r.PreviousUnknown
		if r.ExpiresAt == nil {
			l.Previous = &limits.Previous{Value: r.Value, Reason: r.Reason, SetBy: r.SetBy, SetAt: r.SetAt}
		}
	}
	return append(out, l)
}

// without returns the rows after an administrator removes their limit of key at
// t, and whether there is one. A temporary limit gives way to the one it replaced.
func (rows limitRows) without(key limits.Key, t time.Time) (limitRows, bool) {
	out, found := limitRows{}, false
	for _, r := range rows {
		if !isOperators(r, key) {
			out = append(out, r)
			continue
		}
		found = true
		if r.ExpiresAt != nil && r.Active(t) && r.Previous != nil {
			back, _ := r.At(*r.ExpiresAt)
			out = append(out, back)
		}
	}
	return out, found
}

// logged is the limit of key that applies at t as the organization's log shows
// it: with an end date also the limit after it, when that is known. Never the
// reason, which may be from before the organization could read it.
func (rows limitRows) logged(key limits.Key, t time.Time) platformchange.Values {
	shown := func(v int) any {
		if v == limits.Unlimited {
			return "unlimited"
		}
		return v
	}
	l, ok := rows.at(t)[key]
	if !ok {
		return platformchange.Values{"limit": shown(limits.Unlimited)}
	}
	v := platformchange.Values{"limit": shown(l.Value)}
	if l.ExpiresAt != nil {
		v["until"] = l.ExpiresAt.UTC().Format(time.RFC3339)
		if !rows.previousUnknown(key) {
			after := limits.Unlimited
			if next, ok := rows.at(*l.ExpiresAt)[key]; ok {
				after = next.Value
			}
			v["limit_after"] = shown(after)
		}
	}
	return v
}

// previousUnknown reports a temporary limit of key stored before the one it
// replaced was kept.
func (rows limitRows) previousUnknown(key limits.Key) bool {
	return slices.ContainsFunc(rows, func(l limits.Limit) bool { return l.Key == key && l.PreviousUnknown })
}

func (s *Service) writeAudit(ctx context.Context, actor *admin.AdminUser, action string, id *shared.ID, resource string, body map[string]any, ip, ua string) {
	if s.audit == nil || actor == nil {
		return
	}
	b := admin.NewAuditLogBuilder(actor, action).
		Resource(resource, id, "").
		Context(ip, ua).
		Request("PUT", "", body)
	// A change for every new organization is critical; one organization's
	// limit or deny is high.
	if action == ActionSelfServiceDefaultsChanged {
		b = b.Critical()
	} else {
		b = b.High()
	}
	s.createAudit(ctx, action, b.Build())
}

func (s *Service) createAudit(ctx context.Context, action string, entry *admin.AuditLog) {
	if s.audit == nil {
		return
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.audit.Create(actx, entry); err != nil {
		s.log.Error("write admin audit", "action", action, "error", err)
	}
}

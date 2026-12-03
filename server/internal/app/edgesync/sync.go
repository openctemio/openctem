package edgesync

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/openctemio/contract/syncfeed"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// FerryObject is one sealed object for the relay to write.
type FerryObject struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// FerryRequest is the relay's job (the shape of the sdk-go ferry). It holds
// the link's mailbox token (a hash of the link id), never the link id, and
// no credential or location: the relay host maps Mailbox to its own
// settings.
type FerryRequest struct {
	Token    string        `json:"token"`
	After    uint64        `json:"after"`
	MaxPages int           `json:"max_pages"`
	MaxBytes int           `json:"max_bytes"`
	Hello    bool          `json:"hello,omitempty"`
	Put      []FerryObject `json:"put,omitempty"`
}

// SyncPayload is the payload of the relay's connector_sync command.
type SyncPayload struct {
	// Scanner names the tool for the grant check and the job signature.
	Scanner  string       `json:"scanner"`
	Provider string       `json:"provider"`
	Mailbox  string       `json:"mailbox"`
	Ferry    FerryRequest `json:"ferry"`
}

// ferryResult is what the relay's completion says. Untrusted: only the
// write outcomes and the "more" flag are read.
type ferryResult struct {
	Put  []string `json:"put"`
	More bool     `json:"more"`
}

func defaultJitter(d time.Duration) time.Duration {
	// ±20 %: links of many organizations never pull in step, and a watcher
	// of the mailbox learns no fixed schedule.
	span := int64(d) * 2 / 5
	return d - time.Duration(span/2) + time.Duration(rand.Int64N(span+1)) //nolint:gosec // jitter, not a secret
}

// ScheduledSync is one controller pass over a link: it settles the link's
// open job and queues the next one when due. It returns whether a job was
// queued. The controller's copy is partial and may be minutes old, so the
// pass starts from a fresh read, and every write is conditional on the
// version it read: when a console action (revoke, approve) lands meanwhile
// the pass stops and the next one starts from the new state.
func (s *Service) ScheduledSync(ctx context.Context, due *edgelink.Link) (bool, error) {
	if due == nil || !due.Status.Live() {
		return false, nil
	}
	l, err := s.links.Get(ctx, due.TenantID, due.ID)
	if errors.Is(err, shared.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	queued, err := s.sync(ctx, l)
	if errors.Is(err, edgelink.ErrStale) {
		return false, nil
	}
	return queued, err
}

func (s *Service) sync(ctx context.Context, l *edgelink.Link) (bool, error) {
	if !l.Status.Live() {
		return false, nil
	}
	if err := s.reconcile(ctx, l); err != nil {
		return false, err
	}
	if l.OpenCommandID != nil || !l.Status.Live() {
		return false, nil
	}
	now := s.now().UTC()
	if l.Status == edgelink.StatusPairing && l.OfferExpiresAt != nil && now.After(l.OfferExpiresAt.Add(syncfeed.MaxSkew)) {
		l.WipeKeys()
		l.Status, l.NextSyncAt = edgelink.StatusFailed, nil
		l.SetError(ErrClassPairingExpired, now)
		if err := s.links.Update(ctx, l); err != nil {
			return false, err
		}
		s.logAudit(ctx, systemAudit(l.TenantID), auditapp.NewSuccessEvent(auditdom.ActionEdgeLinkPairingExpired,
			auditdom.ResourceTypeEdgeLink, l.ID.String()).WithResourceName(l.Name).
			WithMessage("The edge did not answer the pairing offer in time; the link's keys were wiped"))
		return false, nil
	}
	if approvalExpired(l, now) {
		l.WipeKeys()
		l.Status, l.NextSyncAt = edgelink.StatusFailed, nil
		l.SetError(ErrClassApprovalExpired, now)
		if err := s.links.Update(ctx, l); err != nil {
			return false, err
		}
		s.logAudit(ctx, systemAudit(l.TenantID), auditapp.NewSuccessEvent(auditdom.ActionEdgeLinkPairingExpired,
			auditdom.ResourceTypeEdgeLink, l.ID.String()).WithResourceName(l.Name).
			WithMessage("No one approved the edge in time; the link's keys were wiped"))
		return false, nil
	}
	if l.Status == edgelink.StatusAwaitingApproval {
		return false, nil // nothing to carry until a person approves
	}
	if l.NextSyncAt != nil && l.NextSyncAt.After(now) {
		return false, nil
	}
	next := now.Add(s.jitter(SyncInterval))
	ok, err := s.links.ClaimSyncDue(ctx, l.TenantID, l.ID, l.NextSyncAt, next)
	if err != nil || !ok {
		return false, err
	}
	l.NextSyncAt = &next
	return s.requestSync(ctx, l)
}

// requestSync queues the relay's job for the link.
func (s *Service) requestSync(ctx context.Context, l *edgelink.Link) (bool, error) {
	now := s.now().UTC()
	if l.RelaySensorID == nil {
		l.SetError(ErrClassRelay, now)
		return false, s.links.Update(ctx, l)
	}
	sn, err := s.sensors.GetByTenantAndID(ctx, l.TenantID, *l.RelaySensorID)
	if err != nil || sn == nil || sn.IsShared() || sn.Status != sensordom.SensorStatusActive ||
		!slices.Contains(sn.EffectiveTools(), ToolName) {
		l.SetError(ErrClassRelay, now)
		return false, s.links.Update(ctx, l)
	}
	req := FerryRequest{
		Token: syncfeed.LinkToken(syncfeed.LinkID(l.LinkID)), After: l.PageSeq,
		MaxPages: MaxPagesPerSync, MaxBytes: MaxBytesPerSync,
	}
	switch l.Status {
	case edgelink.StatusPairing:
		req.Hello = true
		if len(l.OfferObject) > 0 && !l.OfferDelivered {
			req.Put = append(req.Put, FerryObject{Name: l.OfferName, Data: l.OfferObject})
		}
	case edgelink.StatusActive:
		if err := s.refreshScope(ctx, l, false); err != nil {
			s.log.Warn("edge link scope not built", "tenant_id", l.TenantID.String(), "link", l.ID.String(),
				"error", logger.SanitizeError(err))
		}
	case edgelink.StatusRevoking:
		// Pages are no longer applied: fetch as little as the relay allows.
		req.MaxPages, req.MaxBytes = 1, 1
	}
	if len(l.PendingScope) > 0 && l.PendingScopeName != "" {
		req.Put = append(req.Put, FerryObject{Name: l.PendingScopeName, Data: l.PendingScope})
		l.PendingAttempts++
	}
	payload, err := json.Marshal(SyncPayload{Scanner: ToolName, Provider: Provider, Mailbox: l.Mailbox, Ferry: req})
	if err != nil {
		return false, err
	}
	if s.grants != nil {
		g, gerr := s.grants.Get(ctx, l.TenantID, sn.ID)
		if gerr != nil || g == nil || g.Admit(string(command.CommandTypeConnectorSync), payload, nil) != nil {
			l.SetError(ErrClassRelay, now)
			return false, s.links.Update(ctx, l)
		}
	}
	cmd, err := command.NewCommand(l.TenantID, command.CommandTypeConnectorSync, command.CommandPriorityNormal, payload)
	if err != nil {
		return false, err
	}
	cmd.SetSensorID(sn.ID)
	cmd.SetExpiration(now.Add(CommandTTL))
	if err := s.commands.Create(ctx, cmd); err != nil {
		return false, err
	}
	id := cmd.ID
	l.OpenCommandID = &id
	if err := s.links.Update(ctx, l); err != nil {
		// The link changed meanwhile (a revoke, say): the job just queued
		// belongs to no link, so it is canceled before the relay takes it.
		s.dropOpenJob(ctx, l.TenantID, &id)
		return false, err
	}
	return true, nil
}

// reconcile settles the link's open job: still running, finished (its
// objects are applied) or failed.
func (s *Service) reconcile(ctx context.Context, l *edgelink.Link) error {
	if l.OpenCommandID == nil {
		return nil
	}
	cmdID := *l.OpenCommandID
	cmd, err := s.commands.GetByTenantAndID(ctx, l.TenantID, cmdID)
	switch {
	case errors.Is(err, shared.ErrNotFound):
		return s.closeJob(ctx, l, cmdID, false, ErrClassCommand)
	case err != nil:
		return err
	}
	switch cmd.Status {
	case command.CommandStatusPending, command.CommandStatusAcknowledged, command.CommandStatusRunning:
		return nil
	case command.CommandStatusCompleted:
		s.settle(ctx, l, cmd)
		return s.closeJob(ctx, l, cmdID, true, "")
	default:
		return s.closeJob(ctx, l, cmdID, false, ErrClassCommand)
	}
}

// closeJob clears the open job and its spooled objects.
func (s *Service) closeJob(ctx context.Context, l *edgelink.Link, cmdID shared.ID, ok bool, class string) error {
	now := s.now().UTC()
	l.OpenCommandID = nil
	if ok {
		l.LastPullAt = &now
	} else {
		l.SetError(class, now)
	}
	if l.Status == edgelink.StatusRevoking && l.PendingAttempts >= MaxRevokeAttempts && len(l.PendingScope) > 0 {
		l.SetError(ErrClassRevokeUndelivered, now)
		s.finishRevoke(ctx, l, now)
	}
	if err := s.links.DeleteObjects(ctx, l.TenantID, cmdID); err != nil {
		s.log.Warn("edge sync objects not removed", "tenant_id", l.TenantID.String(), "error", logger.SanitizeError(err))
	}
	return s.links.Update(ctx, l)
}

// finishRevoke wipes the platform's keys of a revoking link.
func (s *Service) finishRevoke(ctx context.Context, l *edgelink.Link, now time.Time) {
	l.WipeKeys()
	l.Status, l.RevokedAt, l.NextSyncAt = edgelink.StatusRevoked, &now, nil
	s.logAudit(ctx, systemAudit(l.TenantID), auditapp.NewSuccessEvent(auditdom.ActionEdgeLinkKeysWiped,
		auditdom.ResourceTypeEdgeLink, l.ID.String()).WithResourceName(l.Name).
		WithMessage("The revoked edge link's keys were wiped; no more pulls"))
}

// settle applies a completed job: the write outcomes, then the hello, the
// index and the pages the relay uploaded.
func (s *Service) settle(ctx context.Context, l *edgelink.Link, cmd *command.Command) {
	now := s.now().UTC()
	var sent SyncPayload
	_ = json.Unmarshal(cmd.Payload, &sent)
	var res ferryResult
	if len(cmd.Result) > 0 && len(cmd.Result) <= 1<<20 {
		_ = json.Unmarshal(cmd.Result, &res)
	}
	for i, o := range sent.Ferry.Put {
		if i >= len(res.Put) || (res.Put[i] != "created" && res.Put[i] != "exists") {
			continue
		}
		switch o.Name {
		case l.OfferName:
			if o.Name != "" {
				l.OfferDelivered = true
			}
		case l.PendingScopeName:
			if o.Name != "" {
				l.PendingScope, l.PendingScopeName, l.PendingAttempts = nil, "", 0
				if l.Status == edgelink.StatusRevoking {
					s.finishRevoke(ctx, l, now)
				}
			}
		}
	}
	if res.More && l.Status == edgelink.StatusActive {
		next := now.Add(MoreDelay)
		l.NextSyncAt = &next
	}
	objs, err := s.links.Objects(ctx, l.TenantID, cmd.ID)
	if err != nil {
		s.log.Warn("edge sync objects not read", "tenant_id", l.TenantID.String(), "error", logger.SanitizeError(err))
		return
	}
	s.apply(ctx, l, objs)
}

package edgesync

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	ctis "github.com/openctemio/ctis/v2"

	"github.com/openctemio/contract/syncfeed"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/outbox"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Reasons a record from an edge page is dropped (counted on the link).
const (
	DropInternalAsset   = "internal_asset"
	DropInternalFinding = "internal_finding"
	DropInvalidReport   = "invalid_report"
	DropRefusedReport   = "refused_report"
)

// reportBounds bound one CTIS report of an edge page.
var reportBounds = ingest.JSONBounds{
	MaxArrayLen:   ingest.MaxFindingsPerReport,
	MaxContainers: 1_000_000,
	MaxValues:     5_000_000,
}

func keyIDOf(pub []byte) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	return syncfeed.KeyID(pub)
}

// Sender is the source-record sender of a link's reports: the link's own
// id, so its records never mix with any scanner's or another link's.
func Sender(l *edgelink.Link) string { return "edge-link:" + l.ID.String() }

// classOf maps a contract error to a stored class.
func classOf(err error) string {
	switch {
	case errors.Is(err, syncfeed.ErrSignature):
		return ErrClassSignature
	case errors.Is(err, syncfeed.ErrReplay):
		return ErrClassReplay
	case errors.Is(err, syncfeed.ErrGap):
		return ErrClassGap
	case errors.Is(err, syncfeed.ErrChain):
		return ErrClassChain
	case errors.Is(err, syncfeed.ErrClock):
		return ErrClassClock
	case errors.Is(err, syncfeed.ErrBody):
		return ErrClassBody
	}
	return ErrClassOpen
}

// apply opens the objects of a finished job in order, failing closed: the
// hello (pairing), the index, then the pages from the cursor on. A page
// that does not open, verify, follow or decode stops the cycle at that
// page; the next job brings it again.
func (s *Service) apply(ctx context.Context, l *edgelink.Link, objs []edgelink.Object) {
	var hello, index []byte
	var pages []edgelink.Object
	for _, o := range objs {
		switch {
		case o.Kind == edgelink.ObjectHello && o.Seq == 1:
			hello = o.Data
		case o.Kind == edgelink.ObjectIndex && o.Seq == 1:
			index = o.Data
		case o.Kind == edgelink.ObjectPage:
			pages = append(pages, o)
		}
	}
	if l.Status == edgelink.StatusPairing && len(hello) > 0 {
		s.applyHello(ctx, l, hello)
		return
	}
	if l.Status != edgelink.StatusActive {
		return // a revoking link applies nothing more
	}
	k, err := s.keys(l)
	if err != nil {
		l.SetError(ErrClassKeys, s.now().UTC())
		return
	}
	peer, err := syncfeed.NewPeer(ed25519.PublicKey(l.EdgeSignPub))
	if err != nil {
		l.SetError(ErrClassKeys, s.now().UTC())
		return
	}
	link := syncfeed.LinkID(l.LinkID)
	if len(index) > 0 {
		s.applyIndex(ctx, l, k, peer, link, index)
	}
	s.applyPages(ctx, l, k, peer, link, pages)
}

func (s *Service) applyHello(ctx context.Context, l *edgelink.Link, obj []byte) {
	now := s.now().UTC()
	k, err := s.keys(l)
	if err != nil {
		l.SetError(ErrClassKeys, now)
		return
	}
	h, err := syncfeed.OpenHello(k.sign, []*syncfeed.DecryptionKey{k.dec}, syncfeed.LinkID(l.LinkID), obj, now)
	if err != nil {
		s.refused(ctx, l, ErrClassHello, "hello")
		return
	}
	l.HelloSignPub, l.HelloEncPub = append([]byte(nil), h.SignKey...), h.EncKey.Bytes()
	l.HelloCheck, l.HelloVersion, l.HelloReceivedAt = h.Check, h.Version, &now
	l.Status = edgelink.StatusAwaitingApproval
	l.LastError, l.LastErrorAt = "", nil
	s.logAudit(ctx, systemAudit(l.TenantID), auditapp.NewSuccessEvent(auditdom.ActionEdgeLinkHelloReceived,
		auditdom.ResourceTypeEdgeLink, l.ID.String()).WithResourceName(l.Name).
		WithMessage("An edge sensor answered the pairing offer; waiting for a person to compare the check").
		WithMetadata("edge_version", h.Version))
}

func (s *Service) applyIndex(ctx context.Context, l *edgelink.Link, k *linkKeys, peer *syncfeed.Peer, link syncfeed.LinkID, obj []byte) {
	now := s.now().UTC()
	var notBefore time.Time
	if l.IndexIssuedAt != nil {
		notBefore = *l.IndexIssuedAt
	}
	idx, at, err := syncfeed.OpenIndex([]*syncfeed.DecryptionKey{k.dec}, peer, link, obj, notBefore, now)
	if err != nil {
		if errors.Is(err, syncfeed.ErrClock) {
			return // an older index only repeats stale news
		}
		s.refused(ctx, l, ErrClassIndex, "index")
		return
	}
	first, last := idx.First, idx.Last
	l.IndexFirst, l.IndexLast, l.IndexIssuedAt = &first, &last, &at
	// The edge no longer holds the next page: ask for a snapshot.
	if idx.First > l.PageSeq+1 {
		l.Resync = true
	}
}

func (s *Service) applyPages(ctx context.Context, l *edgelink.Link, k *linkKeys, peer *syncfeed.Peer, link syncfeed.LinkID, pages []edgelink.Object) {
	cur := syncfeed.Cursor{Seq: l.PageSeq, IssuedAt: timeOr(l.PageIssuedAt)}
	copy(cur.Digest[:], l.PageDigest)
	keys := []*syncfeed.DecryptionKey{k.dec}
	for _, o := range pages {
		now := s.now().UTC()
		if o.Seq != cur.Seq+1 {
			// A replayed or rolled-back page, or a hole before this one.
			class := ErrClassReplay
			if o.Seq > cur.Seq+1 {
				class = ErrClassGap
				l.Resync = true
			}
			s.refused(ctx, l, class, "page")
			return
		}
		op, err := syncfeed.Open(keys, peer, syncfeed.Address{Kind: syncfeed.KindPage, Link: link, Seq: o.Seq}, o.Data)
		if err != nil {
			s.refused(ctx, l, classOf(err), "page")
			return
		}
		next, err := cur.Advance(op, now)
		if err != nil {
			if errors.Is(err, syncfeed.ErrGap) {
				l.Resync = true
			}
			s.refused(ctx, l, classOf(err), "page")
			return
		}
		page, err := syncfeed.DecodePage(op.Body)
		if err != nil {
			s.refused(ctx, l, ErrClassBody, "page")
			return
		}
		if err := s.applyPage(ctx, l, page, o.Seq); err != nil {
			l.SetError(ErrClassIngest, now)
			s.log.Warn("edge page not applied; it is retried", "tenant_id", l.TenantID.String(), "link", l.ID.String(),
				"seq", o.Seq, "error", logger.SanitizeError(err))
			return
		}
		// The cursor moves only after the page's reports are stored, and is
		// written before the next page: a crash re-applies at most this
		// page, and re-applying is idempotent (findings by fingerprint,
		// source records by source).
		cur = next
		issued := cur.IssuedAt
		l.PageSeq, l.PageDigest, l.PageIssuedAt = cur.Seq, append([]byte(nil), cur.Digest[:]...), &issued
		l.PagesTotal++
		if l.LastError != "" && l.LastError != ErrClassRelay {
			l.LastError, l.LastErrorAt = "", nil
		}
		if err := s.links.Update(ctx, l); err != nil {
			s.log.Warn("edge cursor not stored", "tenant_id", l.TenantID.String(), "error", logger.SanitizeError(err))
			return
		}
	}
}

func timeOr(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// applyPage ingests a page's reports and applies its "gone" entries.
func (s *Service) applyPage(ctx context.Context, l *edgelink.Link, page *syncfeed.Page, seq uint64) error {
	now := s.now().UTC()
	sender := Sender(l)
	if page.Mode == "snapshot" && page.Snapshot != nil {
		switch {
		case page.Snapshot.Part == 1:
			l.SnapshotID, l.SnapshotStartedAt = page.Snapshot.ID, &now
		case page.Snapshot.ID != l.SnapshotID:
			// A part of a snapshot whose start the platform did not see:
			// its absence marks would be wrong, so none are made.
			l.SnapshotID, l.SnapshotStartedAt = "", nil
		}
	}
	agt := &sensordom.Sensor{TenantID: &l.TenantID, Status: sensordom.SensorStatusActive}
	tool := ingest.EdgeToolPrefix + page.Source.ID
	for i, raw := range page.Reports {
		report, err := ingest.DecodeStrictReport(raw, maxReportDepth, reportBounds)
		if err != nil {
			l.AddDropped(DropInvalidReport, 1)
			continue
		}
		da, df := DropInternal(report)
		l.AddDropped(DropInternalAsset, int64(da))
		l.AddDropped(DropInternalFinding, int64(df))
		if len(report.Assets) == 0 && len(report.Findings) == 0 {
			continue
		}
		// The platform names the tool and the channel, never the edge.
		report.Tool = &ctis.Tool{Name: tool, Version: page.Source.Version}
		report.Metadata.Channel = ctis.ChannelIntegration
		_, err = s.ingester.Ingest(ctx, agt, ingest.Input{
			Report: report, ReportID: uuid.NewString(), CoverageType: ingest.CoverageTypePartial,
			Options: ingest.Options{
				Binding: ingest.EdgeBinding(), SourceName: sender, SenderName: l.Name,
				SourceRun:       fmt.Sprintf("edge:%s:%d:%d", l.ID.String(), seq, i),
				NoCatalogWrites: true, DeferAutoResolve: true,
			},
		})
		if err != nil {
			// A report the ingest refuses as invalid is dropped and counted;
			// anything else (a store error) stops the page so it runs again.
			if errors.Is(err, shared.ErrValidation) || errors.Is(err, shared.ErrForbidden) ||
				errors.Is(err, ingest.ErrToolNotPermitted) {
				l.AddDropped(DropRefusedReport, 1)
				continue
			}
			return err
		}
		l.ReportsTotal++
	}
	if err := s.applyGone(ctx, l, page.Gone, sender, now); err != nil {
		return err
	}
	if page.Mode == "snapshot" && page.Snapshot != nil && page.Snapshot.Last &&
		page.Snapshot.ID == l.SnapshotID && l.SnapshotStartedAt != nil {
		if s.stale != nil {
			if _, err := s.stale.MarkEdgeSourceNotSeenSince(ctx, l.TenantID, sender, *l.SnapshotStartedAt, now); err != nil {
				return err
			}
		}
		l.SnapshotID, l.SnapshotStartedAt, l.Resync = "", nil, false
	}
	return nil
}

// applyGone marks the link's own source records stale for what the edge no
// longer sees. Never a resolve, never another source's record.
func (s *Service) applyGone(ctx context.Context, l *edgelink.Link, gone []syncfeed.Gone, sender string, now time.Time) error {
	if s.stale == nil || len(gone) == 0 {
		return nil
	}
	type keys struct{ assets, findings []string }
	by := map[string]*keys{}
	for _, g := range gone {
		k := by[g.Reason]
		if k == nil {
			k = &keys{}
			by[g.Reason] = k
		}
		if g.Kind == "asset" {
			k.assets = append(k.assets, strings.ToLower(strings.TrimSpace(g.Key)))
		} else {
			k.findings = append(k.findings, strings.TrimSpace(g.Key))
		}
	}
	for reason, k := range by {
		if _, err := s.stale.MarkEdgeSourceGone(ctx, l.TenantID, sender, k.assets, k.findings, reason, now); err != nil {
			return err
		}
	}
	return nil
}

// DropInternal removes from an edge report every asset whose value is an
// internal address or name, and every finding on one of them (an edge
// works on public scope only; anything internal in its output is a bug or
// a lie, and the platform never stores it). It returns the counts.
func DropInternal(r *ctis.Report) (assets, findings int) {
	dropped := map[string]bool{}
	kept := r.Assets[:0]
	for _, a := range r.Assets {
		if Internal(a.Value) || (a.Name != "" && Internal(a.Name)) {
			dropped[a.ID] = true
			assets++
			continue
		}
		kept = append(kept, a)
	}
	r.Assets = kept
	keptF := r.Findings[:0]
	for _, f := range r.Findings {
		if dropped[f.AssetRef] {
			findings++
			continue
		}
		keptF = append(keptF, f)
	}
	r.Findings = keptF
	return assets, findings
}

// refused records a refused object: a critical audit event, and for a
// signature, chain or open failure an organization alert (someone may be
// writing objects for this link).
func (s *Service) refused(ctx context.Context, l *edgelink.Link, class, kind string) {
	// The same refusal repeats every cycle until someone acts: audit and
	// alert once per change of class.
	repeat := l.LastError == class
	l.SetError(class, s.now().UTC())
	if repeat {
		return
	}
	s.logAudit(ctx, systemAudit(l.TenantID), auditapp.NewFailureEvent(auditdom.ActionEdgeLinkObjectRefused,
		auditdom.ResourceTypeEdgeLink, l.ID.String(), nil).WithResourceName(l.Name).
		WithMessage("An object from the edge was refused; the link stopped at it").
		WithMetadata("class", class).WithMetadata("kind", kind))
	if s.notify == nil || (class != ErrClassSignature && class != ErrClassChain && class != ErrClassOpen) {
		return
	}
	id, _ := uuid.Parse(l.ID.String())
	if err := s.notify.Enqueue(ctx, outbox.EnqueueParams{
		TenantID: l.TenantID, EventType: string(integration.EventTypeSecurityAlert), AggregateType: "edge_link",
		AggregateID: &id, Severity: "critical",
		Title:    "Edge sensor link stopped: an object did not verify",
		Body:     "The platform refused an object for the edge link \"" + l.Name + "\" (" + class + "). Pulling stopped at it. Check the edge host and the mailbox, and revoke the link if the edge may be compromised.",
		Metadata: map[string]any{"edge_link_id": l.ID.String(), "class": class},
	}); err != nil {
		s.log.Warn("edge link alert not queued", "tenant_id", l.TenantID.String(), "error", logger.SanitizeError(err))
	}
}

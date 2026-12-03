package edgesync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/openctemio/contract/addrscope"
	"github.com/openctemio/contract/syncfeed"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The pace written into every scope document. Bounds come from the
// contract (passive at least hourly, active at least six-hourly).
var defaultPlan = syncfeed.Plan{PassiveEveryS: 6 * 3600, ActiveEveryS: 24 * 3600, MaxRate: 50}

// internalSuffixes are host name endings that are never public. The
// contract and the scope package refuse the common ones; this list adds the
// namespaces organizations use for their own networks, so the platform
// leaves them out before the contract has to.
var internalSuffixes = []string{
	".local", ".internal", ".lan", ".corp", ".home.arpa", ".localhost", ".localdomain", ".intranet", ".private",
}

// Internal reports whether a scope entry or a reported value is internal:
// a private, loopback, link-local or CGNAT address or network, a name of a
// private namespace, or a single-label name (no public name has none).
func Internal(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		return addrscope.IsInternalPrefix(p) || scopedom.InternalName(v)
	}
	if scopedom.InternalName(v) {
		return true
	}
	h := strings.ToLower(strings.TrimSuffix(asset.HostOf(v), "."))
	h = strings.TrimPrefix(h, "*.")
	if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return addrscope.IsInternal(a)
	}
	if h == "" || !strings.Contains(h, ".") {
		return true
	}
	for _, sfx := range internalSuffixes {
		if strings.HasSuffix(h, sfx) || h == strings.TrimPrefix(sfx, ".") {
			return true
		}
	}
	return false
}

// scopeInput is the tenant's scope in the contract's shape, with what was
// left out before the contract saw it.
type scopeInput struct {
	in      syncfeed.ScopeInput
	dropped []edgelink.Dropped
}

func addDrop(out *scopeInput, entry, reason string) {
	out.dropped = append(out.dropped, edgelink.Dropped{Entry: entry, Reason: reason})
}

// collectScope reads the tenant's own scope: permanent, active scope
// entries (names and address ranges), verified domains and exclusions.
// Active checks are allowed on verified domains and on permanent entries the
// tenant gave an active tier (domain, address and range entries only; a
// host entry stays passive, because the edge applies an active entry to the
// names under it).
func (s *Service) collectScope(ctx context.Context, tenantID shared.ID) (*scopeInput, error) {
	out := &scopeInput{}
	if s.scope == nil {
		return out, nil
	}
	targets, err := s.scope.ActiveTargets(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("read scope targets: %w", err)
	}
	for _, t := range targets {
		if t == nil || t.ExpiresAt() != nil || t.Status() != scopedom.StatusActive {
			continue // one-off entries authorize a scan, never the edge's standing work
		}
		p := strings.TrimSpace(t.Pattern())
		active := t.MaxTier() >= scopedom.TierActive
		switch t.TargetType() {
		case scopedom.TargetTypeDomain, scopedom.TargetTypeSubdomain, scopedom.TargetTypeHost:
			name := strings.TrimPrefix(strings.ToLower(p), "*.")
			if Internal(name) {
				addDrop(out, p, syncfeed.DropInternalName)
				continue
			}
			out.in.Roots = append(out.in.Roots, name)
			if active && t.TargetType() == scopedom.TargetTypeDomain {
				out.in.Active = append(out.in.Active, name)
			}
		case scopedom.TargetTypeIPAddress, scopedom.TargetTypeCIDR, scopedom.TargetTypeIPRange:
			r := p
			if a, err := netip.ParseAddr(p); err == nil {
				r = netip.PrefixFrom(a, a.BitLen()).String()
			}
			if Internal(r) {
				addDrop(out, p, syncfeed.DropInternalAddress)
				continue
			}
			out.in.Ranges = append(out.in.Ranges, r)
			if active {
				out.in.Active = append(out.in.Active, r)
			}
		}
	}
	verified, err := s.scope.VerifiedDomainNames(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("read verified domains: %w", err)
	}
	for _, d := range verified {
		d = strings.ToLower(strings.TrimSpace(d))
		if Internal(d) {
			addDrop(out, d, syncfeed.DropInternalName)
			continue
		}
		out.in.Roots = append(out.in.Roots, d)
		out.in.Active = append(out.in.Active, d)
	}
	excl, err := s.scope.ActiveExclusions(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("read scope exclusions: %w", err)
	}
	for _, e := range excl {
		if e == nil {
			continue
		}
		switch e.ExclusionType() {
		case scopedom.ExclusionTypeDomain, scopedom.ExclusionTypeSubdomain, scopedom.ExclusionTypeIPAddress,
			scopedom.ExclusionTypeCIDR, scopedom.ExclusionTypeIPRange:
			p := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(e.Pattern())), "*.")
			if a, err := netip.ParseAddr(p); err == nil {
				p = netip.PrefixFrom(a, a.BitLen()).String()
			}
			if Internal(p) {
				continue // an internal exclusion is moot: nothing internal is in scope
			}
			out.in.Exclusions = append(out.in.Exclusions, p)
		}
	}
	return out, nil
}

// BuiltScope is a scope document ready to seal, with what was left out.
type BuiltScope struct {
	Scope   syncfeed.Scope
	Dropped []edgelink.Dropped
	Counts  map[string]int
	// Hash is the content hash (roots, ranges, exclusions, active, plan):
	// a change means a new document.
	Hash []byte
	// Empty: nothing public is left in the tenant's scope (the document
	// would hold no root and no range, which the contract refuses).
	Empty bool
}

// BuildScope builds the link's scope document from the tenant's scope.
// Everything internal is left out and listed; the contract's BuildScope
// leaves out anything the platform missed, and Validate refuses the result
// if it still held one.
func (s *Service) BuildScope(ctx context.Context, l *edgelink.Link) (*BuiltScope, error) {
	src, err := s.collectScope(ctx, l.TenantID)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	src.in.Plan, src.in.AckSeq, src.in.Resync = defaultPlan, l.PageSeq, l.Resync
	src.in.ExpiresAt = now.Add(ScopeTTL)
	doc, dropped, err := syncfeed.BuildScope(src.in, now)
	for _, d := range dropped {
		src.dropped = append(src.dropped, edgelink.Dropped{Entry: d.Entry, Reason: d.Reason})
	}
	if len(src.dropped) > 200 {
		src.dropped = src.dropped[:200]
	}
	if err != nil {
		return &BuiltScope{Dropped: src.dropped, Empty: scopeIsEmpty(err)}, err
	}
	content, _ := json.Marshal(struct {
		R, G, E, A []string
		P          syncfeed.Plan
	}{doc.Roots, doc.Ranges, doc.Exclusions, doc.Active, doc.Plan})
	sum := sha256.Sum256(content)
	return &BuiltScope{
		Scope: doc, Dropped: src.dropped, Hash: sum[:],
		Counts: map[string]int{"roots": len(doc.Roots), "ranges": len(doc.Ranges), "exclusions": len(doc.Exclusions),
			"active": len(doc.Active), "left_out": len(src.dropped)},
	}, nil
}

// scopeIsEmpty reports whether BuildScope failed only because no public root
// or range is left (the contract's own wording, pinned by a test).
func scopeIsEmpty(err error) bool {
	return errors.Is(err, syncfeed.ErrScope) && strings.Contains(err.Error(), "no roots or ranges")
}

// idleRoot is the name of the idle scope document (RFC 2606 example domain:
// nobody's, and excluded in the same document, so the edge touches nothing).
const idleRoot = "example.com"

// idleHash marks the link's scope as the idle document in ScopeBodyHash, so
// a later real scope always differs from it and is sent at once.
var idleHash = func() []byte { h := sha256.Sum256([]byte("openctem/edge-scope/idle/v1")); return h[:] }()

// sealIdle seals a scope document that makes the edge stop work when the
// tenant has no public scope left. The contract refuses a document with no
// root or range and offers no pause, and "revoked" would delete the edge's
// keys and force pairing again. The idle document names one root and
// excludes it in the same document: exclusions win, so the edge scans,
// resolves and reports nothing until a real scope arrives (the next pass
// after the tenant adds one). It keeps the pages acknowledged.
func (s *Service) sealIdle(l *edgelink.Link, now time.Time) error {
	doc := syncfeed.Scope{
		Rev: syncfeed.ReaderRev, Roots: []string{idleRoot}, Exclusions: []string{idleRoot}, Plan: defaultPlan,
		AckSeq: l.PageSeq, Resync: l.Resync, ExpiresAt: now.Add(ScopeTTL),
	}
	if err := s.sealScope(l, &doc, now); err != nil {
		return err
	}
	l.ScopeBodyHash, l.ScopeCounts = idleHash, map[string]int{"roots": 0, "ranges": 0, "exclusions": 0, "active": 0, "left_out": len(l.ScopeDropped)}
	return nil
}

// scopeDue reports whether the link needs a new scope document: none yet,
// its content changed, the pages it acknowledges moved, a resync is asked
// or withdrawn, or the delivered one is getting old.
func scopeDue(l *edgelink.Link, b *BuiltScope, now time.Time) bool {
	switch {
	case l.ScopeSeq == 0, l.ScopeIssuedAt == nil:
		return true
	case !bytes.Equal(l.ScopeBodyHash, b.Hash):
		return true
	case l.ScopeAckSeq != l.PageSeq, l.ScopeResync != l.Resync:
		return true
	case now.Sub(*l.ScopeIssuedAt) >= ScopeRefresh:
		return true
	}
	return false
}

// refreshScope seals the next scope document when one is due and none is
// waiting for the relay (never more than one per cycle: the edge reads
// scope documents in order).
func (s *Service) refreshScope(ctx context.Context, l *edgelink.Link, force bool) error {
	if l.Status != edgelink.StatusActive || len(l.PendingScope) > 0 || len(l.EdgeEncPub) == 0 {
		return nil
	}
	b, err := s.BuildScope(ctx, l)
	now := s.now().UTC()
	if err != nil {
		if b != nil {
			l.ScopeDropped = b.Dropped
		}
		l.SetError(ErrClassScopeEmpty, now)
		if b != nil && b.Empty {
			// Nothing public is left in scope: the edge must stop, not keep
			// scanning the roots it was last given until its document expires.
			if bytes.Equal(l.ScopeBodyHash, idleHash) && l.ScopeIssuedAt != nil && now.Sub(*l.ScopeIssuedAt) < ScopeRefresh &&
				l.ScopeAckSeq == l.PageSeq && l.ScopeResync == l.Resync {
				return nil
			}
			return s.sealIdle(l, now)
		}
		return err
	}
	if !force && !scopeDue(l, b, now) {
		return nil
	}
	if err := s.sealScope(l, &b.Scope, now); err != nil {
		return err
	}
	l.ScopeBodyHash, l.ScopeDropped, l.ScopeCounts = b.Hash, b.Dropped, b.Counts
	return nil
}

// sealRevoked seals the revoked scope document: the edge stops, deletes its
// keys and results.
func (s *Service) sealRevoked(l *edgelink.Link) error {
	now := s.now().UTC()
	l.PendingScope, l.PendingScopeName = nil, ""
	return s.sealScope(l, &syncfeed.Scope{Rev: syncfeed.ReaderRev, Revoked: true, Plan: defaultPlan,
		ExpiresAt: now.Add(24 * time.Hour)}, now)
}

// sealScope signs and seals a scope document to the edge's pinned key as
// the next object of the platform's stream, and holds it for the relay.
func (s *Service) sealScope(l *edgelink.Link, doc *syncfeed.Scope, now time.Time) error {
	k, err := s.keys(l)
	if err != nil {
		return err
	}
	to, err := syncfeed.ParseEncryptionKey(l.EdgeEncPub)
	if err != nil {
		return fmt.Errorf("edge encryption key: %w", err)
	}
	body, err := syncfeed.EncodeScope(doc, now)
	if err != nil {
		return err
	}
	var prev [32]byte
	if l.ScopeSeq > 0 {
		copy(prev[:], l.ScopeDigest)
	}
	addr := syncfeed.Address{Kind: syncfeed.KindScope, Link: syncfeed.LinkID(l.LinkID), Seq: l.ScopeSeq + 1}
	obj, dig, err := syncfeed.SealChained(k.sign, to, syncfeed.SealInput{Addr: addr, IssuedAt: now, Prev: prev, Body: body})
	if err != nil {
		return err
	}
	exp := doc.ExpiresAt
	l.ScopeSeq, l.ScopeDigest, l.ScopeIssuedAt, l.ScopeExpiresAt = addr.Seq, dig[:], &now, &exp
	l.ScopeAckSeq, l.ScopeResync = doc.AckSeq, doc.Resync
	l.PendingScope, l.PendingScopeName, l.PendingAttempts = obj, syncfeed.ObjectName(addr), 0
	return nil
}

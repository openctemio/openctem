package edgesync

import (
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
)

// View is what the console sees of a link. It never carries key material:
// no seed, no decryption key, no pairing code or its hash, no sealed
// object, and not the check: a person reads it on the edge host and types it.
// The edge's public key appears only as its key id.
type View struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Mailbox       string           `json:"mailbox"`
	RelaySensorID string           `json:"relay_sensor_id,omitempty"`
	Status        string           `json:"status"`
	Transport     string           `json:"transport,omitempty"`
	EdgeVersion   string           `json:"edge_version,omitempty"`
	EdgeKeyID     string           `json:"edge_key_id,omitempty"`
	OfferExpires  *time.Time       `json:"offer_expires_at,omitempty"`
	ApprovedAt    *time.Time       `json:"approved_at,omitempty"`
	Scope         ScopeView        `json:"scope"`
	PageSeq       uint64           `json:"page_seq"`
	PageIssuedAt  *time.Time       `json:"page_issued_at,omitempty"`
	IndexFirst    *uint64          `json:"index_first,omitempty"`
	IndexLast     *uint64          `json:"index_last,omitempty"`
	Behind        uint64           `json:"behind"`
	Resync        bool             `json:"resync"`
	LastPullAt    *time.Time       `json:"last_pull_at,omitempty"`
	LastError     string           `json:"last_error,omitempty"`
	LastErrorAt   *time.Time       `json:"last_error_at,omitempty"`
	PagesTotal    int64            `json:"pages_total"`
	ReportsTotal  int64            `json:"reports_total"`
	Dropped       map[string]int64 `json:"dropped"`
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
	RevokedAt     *time.Time       `json:"revoked_at,omitempty"`
}

// ScopeView is the scope document the edge works under, and what was left
// out of it ("left out because internal").
type ScopeView struct {
	Seq       uint64             `json:"seq"`
	IssuedAt  *time.Time         `json:"issued_at,omitempty"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
	Pending   bool               `json:"pending"`
	Counts    map[string]int     `json:"counts"`
	LeftOut   []edgelink.Dropped `json:"left_out"`
}

func (s *Service) view(l *edgelink.Link) View {
	v := View{
		ID: l.ID.String(), Name: l.Name, Mailbox: l.Mailbox, Status: string(l.Status), Transport: string(l.Transport),
		OfferExpires: l.OfferExpiresAt, ApprovedAt: l.ApprovedAt, PageSeq: l.PageSeq, PageIssuedAt: l.PageIssuedAt,
		IndexFirst: l.IndexFirst, IndexLast: l.IndexLast, Resync: l.Resync, LastPullAt: l.LastPullAt,
		LastError: l.LastError, LastErrorAt: l.LastErrorAt, PagesTotal: l.PagesTotal, ReportsTotal: l.ReportsTotal,
		Dropped: l.DroppedCounts, CreatedAt: l.CreatedAt, UpdatedAt: l.UpdatedAt, RevokedAt: l.RevokedAt,
		Scope: ScopeView{Seq: l.ScopeSeq, IssuedAt: l.ScopeIssuedAt, ExpiresAt: l.ScopeExpiresAt,
			Pending: len(l.PendingScope) > 0, Counts: l.ScopeCounts, LeftOut: l.ScopeDropped},
	}
	if l.RelaySensorID != nil {
		v.RelaySensorID = l.RelaySensorID.String()
	}
	if l.Status == edgelink.StatusAwaitingApproval {
		v.EdgeVersion = l.HelloVersion
	}
	if len(l.EdgeSignPub) > 0 {
		v.EdgeKeyID = keyIDOf(l.EdgeSignPub)
		v.EdgeVersion = l.HelloVersion
	}
	if l.IndexLast != nil && *l.IndexLast > l.PageSeq {
		v.Behind = *l.IndexLast - l.PageSeq
	}
	if v.Dropped == nil {
		v.Dropped = map[string]int64{}
	}
	if v.Scope.Counts == nil {
		v.Scope.Counts = map[string]int{}
	}
	if v.Scope.LeftOut == nil {
		v.Scope.LeftOut = []edgelink.Dropped{}
	}
	return v
}

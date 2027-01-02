package scope

// Authorization letters (RFC-065 §13): upload, list, read the file, revoke.
// A letter authorizes nothing by itself; the scope entries that name it do,
// through the organization's approval policy, and only while it is valid.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// LetterFileStore keeps a letter's file (the attachment storage).
type LetterFileStore interface {
	Store(ctx context.Context, tenantID, uploadedBy shared.ID, filename, contentType string, size int64, r io.Reader) (shared.ID, error)
	Open(ctx context.Context, tenantID, attachmentID shared.ID) (io.ReadCloser, string, string, error)
}

// SetLetters wires the letters an authorization_letter entry names. Without
// them such an entry is refused (fail closed).
func (s *Service) SetLetters(r scopedom.LetterRepository) { s.letters = r }

// letterRef checks the letter a new letter entry names: the tenant's, and
// valid now.
func (s *Service) letterRef(ctx context.Context, tenantID shared.ID, letterID string) (*shared.ID, error) {
	if strings.TrimSpace(letterID) == "" {
		return nil, scopedom.ErrLetterRequired
	}
	id, err := shared.IDFromString(letterID)
	if err != nil {
		return nil, scopedom.ErrLetterNotFound
	}
	if s.letters == nil {
		return nil, scopedom.ErrLetterNotValid
	}
	l, err := s.letters.GetByID(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if !l.InEffect(time.Now()) {
		return nil, scopedom.ErrLetterNotValid
	}
	return &id, nil
}

// OnRevoke sets what runs after a letter is revoked: the scope service's
// ledger narrowing (Service.NarrowLetter).
func (ls *LetterService) OnRevoke(fn func(ctx context.Context, tenantID shared.ID)) { ls.revoked = fn }

// LetterService manages authorization letters.
type LetterService struct {
	repo scopedom.LetterRepository
	// revoked narrows the job signer's ledger once a letter is revoked
	// (Service.NarrowLetter; nil: the periodic ledger sync does it).
	revoked func(ctx context.Context, tenantID shared.ID)
	files   LetterFileStore
	notify  func(ctx context.Context, tenantID shared.ID, title, body string, msg *notificationdom.Message)
	now     func() time.Time
	modules letterModules
}

// letterModules says which modules an organization has off.
type letterModules interface {
	TenantDisabledModules(ctx context.Context, tenantID string) map[string]bool
}

// SetModuleGuard makes the expiry notice skip organizations with the scope
// module off: they cannot open or renew a letter.
func (ls *LetterService) SetModuleGuard(m letterModules) { ls.modules = m }

// NewLetterService wires the service. notify tells every administrator
// (nil: nobody).
func NewLetterService(repo scopedom.LetterRepository, files LetterFileStore, notify func(ctx context.Context, tenantID shared.ID, title, body string, msg *notificationdom.Message)) *LetterService {
	return &LetterService{repo: repo, files: files, notify: notify, now: func() time.Time { return time.Now().UTC() }}
}

// UploadLetterInput is a new letter and its file.
type UploadLetterInput struct {
	TenantID    shared.ID
	UploadedBy  shared.ID
	Title       string
	Issuer      string
	Reference   string
	ValidFrom   time.Time // zero: now
	ValidUntil  time.Time
	Filename    string
	ContentType string
	Size        int64
	File        io.Reader
}

// MaxLetterFileSize bounds a letter's file.
const MaxLetterFileSize = 10 << 20 // the attachment storage limit

// Upload stores the file and the letter. The file's SHA-256 is recorded so
// the letter a run relied on can be proven later.
func (ls *LetterService) Upload(ctx context.Context, in UploadLetterInput) (*scopedom.Letter, error) {
	if ls == nil || ls.repo == nil || ls.files == nil {
		return nil, fmt.Errorf("authorization letters are not configured")
	}
	now := ls.now()
	from := in.ValidFrom
	if from.IsZero() {
		from = now
	}
	if err := scopedom.ValidateLetterDetails(in.Title, in.Issuer, in.Reference, from, in.ValidUntil, now); err != nil {
		return nil, err
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(in.ContentType, ";")[0]))
	if !scopedom.LetterContentTypes[ct] {
		return nil, scopedom.ErrLetterFileType
	}
	if in.Size <= 0 || in.Size > MaxLetterFileSize || in.File == nil {
		return nil, fmt.Errorf("%w: the letter file is required (at most %d MB)", shared.ErrValidation, MaxLetterFileSize>>20)
	}
	h := sha256.New()
	attachmentID, err := ls.files.Store(ctx, in.TenantID, in.UploadedBy, in.Filename, ct, in.Size,
		io.TeeReader(io.LimitReader(in.File, MaxLetterFileSize), h))
	if err != nil {
		return nil, fmt.Errorf("store the letter file: %w", err)
	}
	by := in.UploadedBy
	l := &scopedom.Letter{
		ID: shared.NewID(), TenantID: in.TenantID, Title: strings.TrimSpace(in.Title),
		Issuer: strings.TrimSpace(in.Issuer), Reference: strings.TrimSpace(in.Reference),
		ValidFrom: from.UTC(), ValidUntil: in.ValidUntil.UTC(), AttachmentID: attachmentID,
		FileSHA256: hex.EncodeToString(h.Sum(nil)), UploadedBy: &by, CreatedAt: now,
	}
	if err := ls.repo.Create(ctx, l); err != nil {
		return nil, err
	}
	return l, nil
}

// List lists the tenant's letters.
func (ls *LetterService) List(ctx context.Context, tenantID shared.ID) ([]*scopedom.Letter, error) {
	return ls.repo.List(ctx, tenantID)
}

// Get returns one letter of the tenant.
func (ls *LetterService) Get(ctx context.Context, tenantID, id shared.ID) (*scopedom.Letter, error) {
	return ls.repo.GetByID(ctx, tenantID, id)
}

// File opens a letter's file.
func (ls *LetterService) File(ctx context.Context, tenantID, id shared.ID) (io.ReadCloser, string, string, *scopedom.Letter, error) {
	l, err := ls.repo.GetByID(ctx, tenantID, id)
	if err != nil {
		return nil, "", "", nil, err
	}
	rc, contentType, filename, err := ls.files.Open(ctx, tenantID, l.AttachmentID)
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("open the letter file: %w", err)
	}
	return rc, contentType, filename, l, nil
}

// Revoke revokes a letter: every entry naming it stops authorizing at once
// (the in-effect read joins the letter). Administrators are told.
func (ls *LetterService) Revoke(ctx context.Context, tenantID, id, by shared.ID) (*scopedom.Letter, error) {
	if err := ls.repo.Revoke(ctx, tenantID, id, by, ls.now()); err != nil {
		return nil, err
	}
	if ls.revoked != nil {
		ls.revoked(context.WithoutCancel(ctx), tenantID)
	}
	l, err := ls.repo.GetByID(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if ls.notify != nil {
		n, _ := ls.repo.CountEntries(ctx, tenantID, id)
		ls.notify(ctx, tenantID, "Authorization letter revoked",
			fmt.Sprintf("%s: scope entries naming it no longer authorize scans (%s)", l.Title, notifymsg.Counted(n, "entry", "entries")),
			notificationdom.Msg("scope.letter_revoked", "letter", l.Title, "count", n))
	}
	return l, nil
}

// EntryCounts is how many active entries name each of the tenant's letters.
func (ls *LetterService) EntryCounts(ctx context.Context, tenantID shared.ID) (map[shared.ID]int, error) {
	return ls.repo.CountEntriesByLetter(ctx, tenantID)
}

// NotifyExpiring tells administrators about letters that end within 30 days,
// and again within 7, once each. The level is recorded before the notice goes
// out, so a letter is never announced twice. At most batch notices go out;
// letters of organizations that are skipped do not count.
func (ls *LetterService) NotifyExpiring(ctx context.Context, now time.Time, batch int) (int, error) {
	if ls == nil || ls.repo == nil || ls.notify == nil {
		return 0, nil
	}
	sent := 0
	var after *scopedom.Letter
	for {
		var afterUntil time.Time
		var afterID shared.ID
		if after != nil {
			afterUntil, afterID = after.ValidUntil, after.ID
		}
		due, err := ls.repo.ListExpiryNoticeDue(ctx, now, afterUntil, afterID, batch)
		if err != nil {
			return sent, err
		}
		for _, l := range due {
			after = l
			if sent >= batch {
				return sent, nil
			}
			if ls.modules != nil && ls.modules.TenantDisabledModules(ctx, l.TenantID.String())[moduledom.ModuleScopeConfig] {
				continue
			}
			told, err := ls.announceExpiry(ctx, now, l)
			if err != nil {
				return sent, err
			}
			if told {
				sent++
			}
		}
		if len(due) < batch || batch <= 0 {
			return sent, nil
		}
	}
}

// announceExpiry records the notice level and tells the administrators; false
// when that level was announced already.
func (ls *LetterService) announceExpiry(ctx context.Context, now time.Time, l *scopedom.Letter) (bool, error) {
	level := scopedom.LetterNoticeFirstDays
	left := l.ValidUntil.Sub(now)
	if left <= scopedom.LetterNoticeLastDays*24*time.Hour {
		level = scopedom.LetterNoticeLastDays
	}
	n, err := ls.repo.CountEntries(ctx, l.TenantID, l.ID)
	if err != nil {
		return false, err
	}
	first, err := ls.repo.MarkExpiryNoticed(ctx, l.TenantID, l.ID, level)
	if err != nil {
		return false, err
	}
	if !first {
		return false, nil
	}
	// Whole days left, rounded up: a letter that ends tonight says 1.
	days := int((left + 24*time.Hour - time.Nanosecond) / (24 * time.Hour))
	ls.notify(ctx, l.TenantID, "Authorization letter ends soon",
		fmt.Sprintf("%s: ends in %s. Scope entries that stop then: %d", l.Title, notifymsg.Counted(days, "day", "days"), n),
		notificationdom.Msg("scope.letter_expiring", "letter", l.Title, "days", days, "count", n))
	return true, nil
}

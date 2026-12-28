package leakedsecretpolicy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Leaked accounts imported by an older version can hold extra fields in clear
// text: the import could not know that such a field was a password. No read
// shows them, but the database and its backups hold them. The upgrade counts
// them and changes nothing; an administrator who made a backup encrypts them.

// ActionFieldsEncrypted is the admin audit action of one press.
const ActionFieldsEncrypted = "platform.leaked_account_fields_encrypted"

// encryptBudget bounds the work of one press, well inside the request limit.
// What is left is told, and pressing again goes on.
const encryptBudget = 10 * time.Second

var (
	// ErrNoFieldStore: the server has no store for these fields.
	ErrNoFieldStore = errors.New("leaked account fields are not available on this server")
	// ErrBackupNotConfirmed refuses a press without the backup confirmation.
	ErrBackupNotConfirmed = fmt.Errorf("%w: confirm that a backup of the database was made", shared.ErrValidation)
)

// ClearFields counts leaked accounts with extra fields in clear text.
type ClearFields struct {
	Accounts      int64
	Organizations int64
}

// FieldStore counts and encrypts these fields over all organizations.
type FieldStore interface {
	CanEncrypt() bool
	Count(ctx context.Context) (ClearFields, error)
	Encrypt(ctx context.Context, budget time.Duration) (done, skipped int, err error)
}

// ClearFieldsStatus is what an administrator sees: numbers only.
type ClearFieldsStatus struct {
	ClearFields
	CanEncrypt bool
}

// EncryptResult is what one press did.
type EncryptResult struct {
	Encrypted int
	// Skipped rows also hold fields encrypted with a key the server does not
	// have; they are unchanged.
	Skipped int
	Left    int64
}

// SetFieldStore connects the store of leaked accounts.
func (s *Service) SetFieldStore(f FieldStore) {
	if s != nil {
		s.fields = f
	}
}

// ClearFields counts, and changes nothing.
func (s *Service) ClearFields(ctx context.Context) (ClearFieldsStatus, error) {
	if s.fields == nil {
		return ClearFieldsStatus{}, ErrNoFieldStore
	}
	n, err := s.fields.Count(ctx)
	if err != nil {
		return ClearFieldsStatus{}, err
	}
	return ClearFieldsStatus{ClearFields: n, CanEncrypt: s.fields.CanEncrypt()}, nil
}

// EncryptClearFields encrypts the fields. The caller checked the permission
// and the fresh step-up. It may be repeated: an encrypted row is not touched
// again.
func (s *Service) EncryptClearFields(ctx context.Context, actor *admin.AdminUser, backupMade bool, reason, ip, userAgent string) (EncryptResult, error) {
	if actor == nil {
		return EncryptResult{}, ErrNoActor
	}
	reason, err := consolesetting.CheckReason(reason)
	if err != nil {
		return EncryptResult{}, err
	}
	switch {
	case !backupMade:
		return EncryptResult{}, ErrBackupNotConfirmed
	case s.fields == nil:
		return EncryptResult{}, ErrNoFieldStore
	case !s.fields.CanEncrypt():
		return EncryptResult{}, credential.ErrNoEncryptionKey
	}

	var res EncryptResult
	var runErr error
	res.Encrypted, res.Skipped, runErr = s.fields.Encrypt(ctx, encryptBudget)
	// What was done is recorded even when the administrator closed the page.
	ctx = context.WithoutCancel(ctx)
	details := map[string]any{"accounts_encrypted": res.Encrypted, "accounts_skipped": res.Skipped, "complete": runErr == nil, "backup_confirmed": true}
	left, countErr := s.fields.Count(ctx)
	if countErr == nil {
		res.Left = left.Accounts
		details["accounts_left"] = left.Accounts
	}
	s.recorder.Record(ctx, actor, consolesetting.Change{
		Action: ActionFieldsEncrypted, Key: SettingKey, Title: "Fields of old leaked accounts encrypted",
		Method: "POST", Path: "/api/v1/admin/settings/leaked-secret-storage/encrypt", Reason: reason, Critical: true, Notify: true,
		Details: details,
	}, ip, userAgent)
	if err := errors.Join(runErr, countErr); err != nil {
		return res, fmt.Errorf("encrypt fields of leaked accounts: %w", err)
	}
	return res, nil
}

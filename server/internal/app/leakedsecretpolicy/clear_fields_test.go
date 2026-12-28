package leakedsecretpolicy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeFields struct {
	left, done, skipped int
	runs                int
	noKey               bool
	fail                error
}

func (f *fakeFields) CanEncrypt() bool { return !f.noKey }
func (f *fakeFields) Count(context.Context) (ClearFields, error) {
	return ClearFields{Accounts: int64(f.left), Organizations: 1}, nil
}
func (f *fakeFields) Encrypt(context.Context, time.Duration) (int, int, error) {
	f.runs++
	f.left -= f.done
	return f.done, f.skipped, f.fail
}

// Encrypting is one press by a person, with a backup and a reason. Every
// press is in the audit log with numbers only.
func TestEncryptClearFields(t *testing.T) {
	ctx := context.Background()
	svc, audit := newSvc(false)
	if _, err := svc.ClearFields(ctx); !errors.Is(err, ErrNoFieldStore) {
		t.Fatalf("nothing connected: %v", err)
	}
	f := &fakeFields{left: 5, done: 3, skipped: 1}
	svc.SetFieldStore(f)

	if n, err := svc.ClearFields(ctx); err != nil || n.Accounts != 5 || !n.CanEncrypt || f.runs != 0 {
		t.Fatalf("count %+v, %v", n, err)
	}
	for name, tc := range map[string]struct {
		reason string
		backup bool
		want   error
	}{"no reason": {" ", true, consolesetting.ErrReasonRequired}, "no backup": {"old import", false, ErrBackupNotConfirmed}} {
		if _, err := svc.EncryptClearFields(ctx, cst.SuperAdmin(t), tc.backup, tc.reason, "", ""); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := svc.EncryptClearFields(ctx, nil, true, "old import", "", ""); !errors.Is(err, ErrNoActor) {
		t.Errorf("no person: %v", err)
	}
	if f.runs != 0 || len(audit.Entries) != 0 {
		t.Fatal("a refused press did something")
	}

	res, err := svc.EncryptClearFields(ctx, cst.SuperAdmin(t), true, "old import", "", "")
	if err != nil || res.Encrypted != 3 || res.Skipped != 1 || res.Left != 2 {
		t.Fatalf("%+v, %v", res, err)
	}
	if len(audit.Entries) != 1 || audit.Entries[0].Action != ActionFieldsEncrypted || !strings.Contains(audit.JSON(t), `"accounts_encrypted":3,"accounts_left":2,"accounts_skipped":1`) {
		t.Fatalf("audit: %s", audit.JSON(t))
	}

	// A run that breaks off after some rows is told and still in the log.
	f.fail = shared.ErrInternal
	if _, err := svc.EncryptClearFields(ctx, cst.SuperAdmin(t), true, "again", "", ""); err == nil || len(audit.Entries) != 2 || !strings.Contains(audit.JSON(t), `"complete":false`) {
		t.Fatalf("broken run: %v, %s", err, audit.JSON(t))
	}

	f.noKey = true
	if _, err := svc.EncryptClearFields(ctx, cst.SuperAdmin(t), true, "again", "", ""); !errors.Is(err, credential.ErrNoEncryptionKey) || len(audit.Entries) != 2 {
		t.Fatalf("no key: %v", err)
	}
}

package contentpack

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/openctemio/openctem/server/pkg/domain/attachment"
	dom "github.com/openctemio/openctem/server/pkg/domain/contentpack"
)

// missingRecheck bounds the archives one MissingFiles call looks for again.
const missingRecheck = 20

// storageError is a read or a write the file storage failed. What it said is
// for the log only: a caller answers with the registered code.
func storageError(doing string, err error) error {
	return errors.Join(dom.ErrStorageUnavailable, fmt.Errorf("%s: %w", doing, err))
}

// readArchive reads a stored archive of at most size bytes. An archive that
// is not in the storage is dom.ErrFilesMissing; any other failure is not, so
// a storage that is down never looks like lost files.
func readArchive(ctx context.Context, store Storage, namespace, key string, size int64) ([]byte, error) {
	rc, _, err := store.Download(ctx, namespace, key)
	if errors.Is(err, attachment.ErrNotFound) {
		return nil, dom.ErrFilesMissing
	}
	if err != nil {
		return nil, storageError("read content pack", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, size+1))
	if err != nil {
		return nil, storageError("read content pack", err)
	}
	return data, nil
}

// archiveGone reports whether the storage says the archive is not there.
func archiveGone(ctx context.Context, store Storage, namespace, key string) (bool, error) {
	rc, _, err := store.Download(ctx, namespace, key)
	if errors.Is(err, attachment.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, storageError("look for a content pack", err)
	}
	return false, rc.Close()
}

// MissingFiles is how many active packs, the platform's and every
// organization's, have an archive that a read found gone and that is still
// gone. It looks again for the longest missing ones first, so the count
// falls by itself when the files are put back.
func (s *PlatformService) MissingFiles(ctx context.Context) (int64, error) {
	files, total, err := s.repo.MissingFiles(ctx, missingRecheck)
	if err != nil {
		return 0, err
	}
	for _, f := range files {
		namespace := platformNamespace
		if !f.TenantID.IsZero() {
			namespace = f.TenantID.String()
		}
		gone, err := archiveGone(ctx, s.store, namespace, f.StorageKey)
		if err != nil {
			return int64(total), nil //nolint:nilerr // the storage does not answer now: the record stands
		}
		if gone {
			continue
		}
		if err := s.repo.ClearMissing(ctx, f); err != nil {
			return 0, err
		}
		total--
	}
	return int64(total), nil
}

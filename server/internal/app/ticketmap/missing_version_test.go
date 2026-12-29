package ticketmap

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	ticketmapdom "github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// versionStore holds one profile and its versions by number.
type versionStore struct {
	ticketmapdom.Repository
	profile  *ticketmapdom.Profile
	versions map[int]*ticketmapdom.Version
	fail     error
}

func (m *versionStore) GetProfile(_ context.Context, tenantID, id shared.ID) (*ticketmapdom.Profile, error) {
	if m.profile.TenantID != tenantID || m.profile.ID != id {
		return nil, shared.ErrNotFound
	}
	return m.profile, nil
}

func (m *versionStore) GetVersion(_ context.Context, _, _ shared.ID, version int) (*ticketmapdom.Version, error) {
	if m.fail != nil {
		return nil, m.fail
	}
	v, ok := m.versions[version]
	if !ok {
		return nil, shared.ErrNotFound
	}
	return v, nil
}

// A profile whose published or draft version row is missing is still
// returned, with the missing numbers listed.
func TestGetProfileWithMissingVersion(t *testing.T) {
	ctx := context.Background()
	tid, pid := shared.NewID(), shared.NewID()
	store := &versionStore{
		profile:  &ticketmapdom.Profile{ID: pid, TenantID: tid, PublishedVersion: 2, DraftVersion: 3},
		versions: map[int]*ticketmapdom.Version{3: {Version: 3}},
	}
	svc := NewService(store, nil, nil, nil, "", logger.NewNop())

	view, err := svc.GetProfile(ctx, tid, pid)
	if err != nil {
		t.Fatalf("profile with a missing published version: %v", err)
	}
	if view.Published != nil || view.Draft == nil || !slices.Equal(view.MissingVersions, []int{2}) {
		t.Fatalf("published missing: %+v", view)
	}

	store.versions = map[int]*ticketmapdom.Version{2: {Version: 2}}
	if view, err = svc.GetProfile(ctx, tid, pid); err != nil || view.Published == nil || view.Draft != nil || !slices.Equal(view.MissingVersions, []int{3}) {
		t.Fatalf("draft missing: %+v %v", view, err)
	}

	store.versions = map[int]*ticketmapdom.Version{2: {Version: 2}, 3: {Version: 3}}
	if view, err = svc.GetProfile(ctx, tid, pid); err != nil || view.MissingVersions != nil {
		t.Fatalf("both present: %+v %v", view, err)
	}

	// Another error is still an error, and a missing profile stays not found.
	store.fail = errors.New("db down")
	if _, err = svc.GetProfile(ctx, tid, pid); err == nil {
		t.Fatal("a read failure must not be hidden")
	}
	if _, err = svc.GetProfile(ctx, tid, shared.NewID()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("missing profile: %v", err)
	}
}

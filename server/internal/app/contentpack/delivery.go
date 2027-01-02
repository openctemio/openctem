package contentpack

// Delivery serves content packs to sensors over the sensor channel
// (research/139 §3, RFC-061 §3.4): the platform is the only place sensors
// get content from. A sensor sees its organization's active packs and the
// platform's packs on the stable channel; it fetches a pack by digest, or
// its file index and the files it lacks, and never the same digest twice.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	dom "github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Delivery scopes, as the sensor's cache names them.
const (
	ScopeTenant   = "tenant"
	ScopePlatform = "platform"
)

// InstanceScope is the content scope of a shared (instance) sensor in place
// of an organization id: its desired set holds the platform's stable packs
// only, never an organization's pack (RFC-061 §3.7). It is not a UUID, so
// it can never be mistaken for an organization.
const InstanceScope = "instance"

// maxDesiredPacks bounds each part of the desired document.
const maxDesiredPacks = 500

// DeliveredPack is one entry of the desired document.
type DeliveredPack struct {
	Digest    string          `json:"digest"`
	Scope     string          `json:"scope"`
	Size      int64           `json:"size"`
	Signature json.RawMessage `json:"signature"`
}

// Desired is what a sensor of the organization should hold, and the
// revoked digests it must drop.
type Desired struct {
	Packs   []DeliveredPack `json:"packs"`
	Revoked []string        `json:"revoked,omitempty"`
}

// IndexEntry is one file of a pack's index.
type IndexEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Delivery serves packs to sensors.
type Delivery struct {
	tenant   *Service
	platform *PlatformService
	cache    *archiveCache
	now      func() time.Time

	mu   sync.Mutex
	sets map[string]desiredMemo
}

// desiredTTL is how long a computed set authorizes file requests: a delta
// install asks for many files of one pack within seconds; a revocation
// takes effect within this time.
const desiredTTL = 10 * time.Second

type desiredMemo struct {
	at      time.Time
	set     map[string]located
	revoked []string
	etag    string
}

// NewDelivery builds the sensor delivery over the tenant and platform pack
// stores (either may be nil).
func NewDelivery(tenant *Service, platform *PlatformService) *Delivery {
	return &Delivery{tenant: tenant, platform: platform, cache: newArchiveCache(256 << 20), now: time.Now, sets: map[string]desiredMemo{}}
}

type located struct {
	pack    DeliveredPack
	id      string
	scope   string
	name    string
	kind    string
	version string
}

// desired lists what the organization's sensors may hold, keyed by digest
// (computed at most once per desiredTTL per organization).
func (d *Delivery) desired(ctx context.Context, tenantID string) (map[string]located, []string, error) {
	d.mu.Lock()
	m, ok := d.sets[tenantID]
	d.mu.Unlock()
	if ok && d.now().Sub(m.at) < desiredTTL {
		return m.set, m.revoked, nil
	}
	set, revoked, err := d.compute(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	d.mu.Lock()
	if len(d.sets) > 10000 {
		d.sets = map[string]desiredMemo{}
	}
	d.sets[tenantID] = desiredMemo{at: d.now(), set: set, revoked: revoked, etag: etagOf(set, revoked)}
	d.mu.Unlock()
	return set, revoked, nil
}

func (d *Delivery) compute(ctx context.Context, tenantID string) (map[string]located, []string, error) {
	out := map[string]located{}
	var revoked []string
	if d.tenant != nil && tenantID != InstanceScope {
		active, _, err := d.tenant.List(ctx, ListInput{TenantID: tenantID, Status: string(dom.StatusActive), Deliverable: true, Limit: maxDesiredPacks})
		if err != nil {
			return nil, nil, err
		}
		for _, p := range active {
			out[p.Digest] = located{DeliveredPack{p.Digest, ScopeTenant, p.SizeBytes, p.Signature}, p.ID.String(), ScopeTenant, p.Name, p.Kind, p.Version}
		}
		gone, _, err := d.tenant.List(ctx, ListInput{TenantID: tenantID, Status: string(dom.StatusRevoked), Limit: maxDesiredPacks})
		if err != nil {
			return nil, nil, err
		}
		for _, p := range gone {
			if _, still := out[p.Digest]; !still {
				revoked = append(revoked, p.Digest)
			}
		}
	}
	if d.platform != nil {
		channels, err := d.platform.Channels(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range channels {
			if c.Channel != dom.ChannelStable {
				continue
			}
			if _, dup := out[c.Digest]; dup {
				continue
			}
			p, err := d.platform.Get(ctx, c.PackID.String())
			if err != nil || p.Status != dom.StatusActive {
				continue
			}
			out[p.Digest] = located{DeliveredPack{p.Digest, ScopePlatform, p.SizeBytes, p.Signature}, p.ID.String(), ScopePlatform, p.Name, p.Kind, p.Version}
		}
		gone, _, err := d.platform.List(ctx, dom.Filter{Status: dom.StatusRevoked}, maxDesiredPacks, 0)
		if err != nil {
			return nil, nil, err
		}
		for _, p := range gone {
			if _, still := out[p.Digest]; !still {
				revoked = append(revoked, p.Digest)
			}
		}
	}
	sort.Strings(revoked)
	return out, revoked, nil
}

// Desired is the organization's desired document and its ETag (the hash
// of the document: unchanged content, unchanged ETag).
//
// tenantID is an organization id, or InstanceScope for a shared sensor,
// whose set holds platform packs only.
func (d *Delivery) Desired(ctx context.Context, tenantID string) (*Desired, string, error) {
	if err := checkScope(tenantID); err != nil {
		return nil, "", err
	}
	set, revoked, err := d.desired(ctx, tenantID)
	if err != nil {
		return nil, "", err
	}
	doc := desiredDoc(set, revoked)
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	return doc, `"` + hex.EncodeToString(sum[:16]) + `"`, nil
}

func checkScope(tenantID string) error {
	if tenantID == InstanceScope {
		return nil
	}
	_, err := parseTenant(tenantID)
	return err
}

func desiredDoc(set map[string]located, revoked []string) *Desired {
	doc := &Desired{Packs: make([]DeliveredPack, 0, len(set)), Revoked: revoked}
	for _, l := range set {
		doc.Packs = append(doc.Packs, l.pack)
	}
	sort.Slice(doc.Packs, func(i, j int) bool { return doc.Packs[i].Digest < doc.Packs[j].Digest })
	return doc
}

// etagOf is the ETag of a desired document: the hash of its encoding, so
// unchanged content keeps its ETag.
func etagOf(set map[string]located, revoked []string) string {
	b, err := json.Marshal(desiredDoc(set, revoked))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// Version is the ETag of the scope's desired document (the sensor's
// content_version on the heartbeat answer): it changes when a pack is
// promoted, revoked or added to what the scope may hold, and only then.
// Computed at most once per desiredTTL per scope, so a heartbeat costs a
// map lookup.
func (d *Delivery) Version(ctx context.Context, tenantID string) (string, error) {
	if err := checkScope(tenantID); err != nil {
		return "", err
	}
	set, revoked, err := d.desired(ctx, tenantID)
	if err != nil {
		return "", err
	}
	d.mu.Lock()
	m, ok := d.sets[tenantID]
	d.mu.Unlock()
	if ok && m.etag != "" {
		return m.etag, nil
	}
	return etagOf(set, revoked), nil
}

// Pinnable is a pack a job may pin: what the job's content member carries.
type Pinnable struct {
	DeliveredPack
	Name    string
	Kind    string
	Version string
}

// Deliverable reports whether digest is one the scope's sensors may hold: a
// platform stable pack, or, for an organization, one of its own active
// packs. It is the check a job signature depends on: another organization's
// digest, a revoked one and an unknown one are all not deliverable, and a
// shared sensor's scope holds platform packs only.
func (d *Delivery) Deliverable(ctx context.Context, tenantID, digest string) (bool, error) {
	if err := checkScope(tenantID); err != nil {
		return false, err
	}
	set, _, err := d.desired(ctx, tenantID)
	if err != nil {
		return false, err
	}
	_, ok := set[digest]
	return ok, nil
}

// PlatformStable is the platform pack named name on the stable channel (the
// one every sensor may hold): ErrNotFound when the name has none.
func (d *Delivery) PlatformStable(ctx context.Context, name string) (*Pinnable, error) {
	set, _, err := d.desired(ctx, InstanceScope)
	if err != nil {
		return nil, err
	}
	for _, l := range set {
		if l.name == name && l.scope == ScopePlatform {
			return &Pinnable{DeliveredPack: l.pack, Name: l.name, Kind: l.kind, Version: l.version}, nil
		}
	}
	return nil, shared.ErrNotFound
}

// archive returns the canonical archive of a digest the organization's
// sensors may hold; any other digest (another organization's, revoked,
// unknown) is ErrNotFound.
func (d *Delivery) archive(ctx context.Context, tenantID, digest string) (*servedArchive, error) {
	if err := dom.ValidateDigest(digest); err != nil {
		return nil, fmt.Errorf("%w: %v", shared.ErrNotFound, err)
	}
	set, _, err := d.desired(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	l, ok := set[digest]
	if !ok {
		return nil, shared.ErrNotFound
	}
	if a := d.cache.get(digest); a != nil {
		return a, nil
	}
	var data []byte
	if l.scope == ScopeTenant {
		_, data, err = d.tenant.Archive(ctx, tenantID, l.id)
	} else {
		_, data, err = d.platform.Archive(ctx, l.id)
	}
	if err != nil {
		return nil, err
	}
	a, err := dom.ReadPlatformCanonical(data, digest)
	if err != nil {
		return nil, fmt.Errorf("%w: stored content pack is corrupt", shared.ErrInternal)
	}
	s := serve(a)
	d.cache.put(digest, s)
	return s, nil
}

// servedArchive is an archive with its files hashed once: an update asks for
// many files of one pack, and each request must cost the file it asks for,
// not the whole pack.
type servedArchive struct {
	*dom.Archive
	index []IndexEntry
	bySHA map[string][]byte
}

func serve(a *dom.Archive) *servedArchive {
	s := &servedArchive{Archive: a, index: make([]IndexEntry, 0, len(a.Files)), bySHA: make(map[string][]byte, len(a.Files))}
	for _, f := range a.Files {
		sum := sha256.Sum256(f.Data)
		sha := hex.EncodeToString(sum[:])
		s.index = append(s.index, IndexEntry{Path: f.Path, SHA256: sha, Size: int64(len(f.Data))})
		s.bySHA[sha] = f.Data
	}
	return s
}

func (s *servedArchive) file(sha string) ([]byte, bool) {
	data, ok := s.bySHA[sha]
	return data, ok
}

// Archive is a pack's canonical archive.
func (d *Delivery) Archive(ctx context.Context, tenantID, digest string) ([]byte, error) {
	a, err := d.archive(ctx, tenantID, digest)
	if err != nil {
		return nil, err
	}
	return a.Canonical, nil
}

// Index is a pack's file index.
func (d *Delivery) Index(ctx context.Context, tenantID, digest string) ([]IndexEntry, error) {
	a, err := d.archive(ctx, tenantID, digest)
	if err != nil {
		return nil, err
	}
	return a.index, nil
}

// File is one file of a pack, by its sha256 (lower-case hex).
func (d *Delivery) File(ctx context.Context, tenantID, digest, sha string) ([]byte, error) {
	a, err := d.archive(ctx, tenantID, digest)
	if err != nil {
		return nil, err
	}
	data, ok := a.file(sha)
	if !ok {
		return nil, shared.ErrNotFound
	}
	return data, nil
}

// archiveCache keeps the most recently served archives (a delta fetch asks
// for many files of one pack) within a byte budget.
type archiveCache struct {
	mu     sync.Mutex
	budget int64
	used   int64
	order  []string
	items  map[string]*servedArchive
}

func newArchiveCache(budget int64) *archiveCache {
	return &archiveCache{budget: budget, items: map[string]*servedArchive{}}
}

func (c *archiveCache) get(digest string) *servedArchive {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.items[digest]
	if a != nil {
		c.touch(digest)
	}
	return a
}

func (c *archiveCache) touch(digest string) {
	for i, d := range c.order {
		if d == digest {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	c.order = append(c.order, digest)
}

func (c *archiveCache) put(digest string, a *servedArchive) {
	size := 2 * a.Size() // the canonical bytes and the parsed files
	if size > c.budget {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[digest]; ok {
		return
	}
	for c.used+size > c.budget && len(c.order) > 0 {
		old := c.order[0]
		c.order = c.order[1:]
		c.used -= 2 * c.items[old].Size()
		delete(c.items, old)
	}
	c.items[digest] = a
	c.used += size
	c.order = append(c.order, digest)
}

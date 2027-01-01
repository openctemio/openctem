// Package apikey provides public types and helpers reusable across the codebase.
package apikey

import (
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ID is a type alias for shared.ID.
type ID = shared.ID

// Status represents the API key status.
type Status string

const (
	StatusActive  Status = "active"
	StatusExpired Status = "expired"
	StatusRevoked Status = "revoked"
)

// IsValid returns true if the status is valid.
func (s Status) IsValid() bool {
	switch s {
	case StatusActive, StatusExpired, StatusRevoked:
		return true
	}
	return false
}

// APIKey represents a tenant API key for programmatic access.
type APIKey struct {
	id          ID
	tenantID    ID
	userID      *ID // nil = tenant-level key
	name        string
	description string
	keyHash     string
	keyPrefix   string // first 8 chars for identification
	scopes      []string
	rateLimit   int
	status      Status
	expiresAt   *time.Time
	lastUsedAt  *time.Time
	lastUsedIP  string
	useCount    int64
	createdBy   *ID
	createdAt   time.Time
	updatedAt   time.Time
	revokedAt   *time.Time
	revokedBy   *ID

	// access is what the key may do: AccessRead (default) or AccessImport.
	access Access
	// importAssetGroupID limits an import key to the assets of one group of
	// its tenant (nil: no limit).
	importAssetGroupID *ID
	// importFormat limits an import key to one upload format: a ctis format
	// or "mapping:<name>" ("" : any format).
	importFormat string
}

// Access is what a key may do.
type Access string

const (
	// AccessRead keys are read-only: the API serves them GET, HEAD and
	// OPTIONS only.
	AccessRead Access = "read"
	// AccessImport keys may only send finding uploads (POST
	// /api/v1/findings/imports) and read the result of an upload; they read
	// nothing else and change nothing else.
	AccessImport Access = "import"
)

// IsValid reports whether a is a known access.
func (a Access) IsValid() bool { return a == AccessRead || a == AccessImport }

// ImportScopes are the permissions an import key carries, fixed by the
// server: the upload route's gate plus findings:read for the upload's own
// result. The key reaches no other route whatever these say (the API-key
// middleware's import allow-list).
func ImportScopes() []string {
	return []string{"findings:write", "assets:write", "assets:import", "findings:read"}
}

// NewAPIKey creates a new API key entity.
func NewAPIKey(id, tenantID ID, name, keyHash, keyPrefix string) *APIKey {
	now := time.Now()
	return &APIKey{
		id:        id,
		tenantID:  tenantID,
		name:      name,
		keyHash:   keyHash,
		keyPrefix: keyPrefix,
		scopes:    []string{},
		rateLimit: 1000,
		status:    StatusActive,
		access:    AccessRead,
		createdAt: now,
		updatedAt: now,
	}
}

// Reconstruct creates an APIKey from stored data (database reconstruction).
func Reconstruct(
	id, tenantID ID,
	userID *ID,
	name, description, keyHash, keyPrefix string,
	scopes []string,
	rateLimit int,
	status Status,
	expiresAt, lastUsedAt *time.Time,
	lastUsedIP string,
	useCount int64,
	createdBy *ID,
	createdAt, updatedAt time.Time,
	revokedAt *time.Time,
	revokedBy *ID,
) *APIKey {
	return &APIKey{
		id:          id,
		tenantID:    tenantID,
		userID:      userID,
		name:        name,
		description: description,
		keyHash:     keyHash,
		keyPrefix:   keyPrefix,
		scopes:      aiperm.CanonicalAll(scopes),
		rateLimit:   rateLimit,
		status:      status,
		expiresAt:   expiresAt,
		lastUsedAt:  lastUsedAt,
		lastUsedIP:  lastUsedIP,
		useCount:    useCount,
		createdBy:   createdBy,
		createdAt:   createdAt,
		updatedAt:   updatedAt,
		revokedAt:   revokedAt,
		revokedBy:   revokedBy,
		access:      AccessRead,
	}
}

// WithImportAccess restores the stored access and import limits of a key
// (database reconstruction). An unknown stored access reads as read-only
// (fail closed: never as an import key).
func (k *APIKey) WithImportAccess(access Access, groupID *ID, format string) *APIKey {
	if access != AccessImport {
		k.access, k.importAssetGroupID, k.importFormat = AccessRead, nil, ""
		return k
	}
	k.access, k.importAssetGroupID, k.importFormat = AccessImport, groupID, format
	return k
}

// SetImportAccess makes the key an import key with optional limits.
func (k *APIKey) SetImportAccess(groupID *ID, format string) {
	k.access = AccessImport
	k.importAssetGroupID = groupID
	k.importFormat = format
	k.updatedAt = time.Now()
}

// --- Getters ---

func (k *APIKey) ID() ID                 { return k.id }
func (k *APIKey) TenantID() ID           { return k.tenantID }
func (k *APIKey) UserID() *ID            { return k.userID }
func (k *APIKey) Name() string           { return k.name }
func (k *APIKey) Description() string    { return k.description }
func (k *APIKey) KeyHash() string        { return k.keyHash }
func (k *APIKey) KeyPrefix() string      { return k.keyPrefix }
func (k *APIKey) Scopes() []string       { return k.scopes }
func (k *APIKey) RateLimit() int         { return k.rateLimit }
func (k *APIKey) Status() Status         { return k.status }
func (k *APIKey) ExpiresAt() *time.Time  { return k.expiresAt }
func (k *APIKey) LastUsedAt() *time.Time { return k.lastUsedAt }
func (k *APIKey) LastUsedIP() string     { return k.lastUsedIP }
func (k *APIKey) UseCount() int64        { return k.useCount }
func (k *APIKey) CreatedBy() *ID         { return k.createdBy }
func (k *APIKey) CreatedAt() time.Time   { return k.createdAt }
func (k *APIKey) UpdatedAt() time.Time   { return k.updatedAt }
func (k *APIKey) RevokedAt() *time.Time  { return k.revokedAt }
func (k *APIKey) RevokedBy() *ID         { return k.revokedBy }

// Access is what the key may do; a zero value reads as AccessRead.
func (k *APIKey) Access() Access {
	if k.access == AccessImport {
		return AccessImport
	}
	return AccessRead
}

// ImportOnly reports whether the key may only send finding uploads.
func (k *APIKey) ImportOnly() bool { return k.access == AccessImport }

// ImportAssetGroupID is the asset group an import key is limited to (nil:
// none).
func (k *APIKey) ImportAssetGroupID() *ID { return k.importAssetGroupID }

// ImportFormat is the only upload format an import key accepts ("": any).
func (k *APIKey) ImportFormat() string { return k.importFormat }

// --- Setters ---

func (k *APIKey) SetDescription(desc string) {
	k.description = desc
	k.updatedAt = time.Now()
}

func (k *APIKey) SetScopes(scopes []string) {
	k.scopes = aiperm.CanonicalAll(scopes)
	k.updatedAt = time.Now()
}

func (k *APIKey) SetRateLimit(limit int) {
	k.rateLimit = limit
	k.updatedAt = time.Now()
}

func (k *APIKey) SetExpiresAt(t *time.Time) {
	k.expiresAt = t
	k.updatedAt = time.Now()
}

func (k *APIKey) SetUserID(id *ID) {
	k.userID = id
	k.updatedAt = time.Now()
}

func (k *APIKey) SetCreatedBy(id ID) {
	k.createdBy = &id
}

// Revoke marks the key as revoked.
func (k *APIKey) Revoke(revokedBy ID) error {
	if k.status == StatusRevoked {
		return fmt.Errorf("%w: key is already revoked", shared.ErrValidation)
	}
	now := time.Now()
	k.status = StatusRevoked
	k.revokedAt = &now
	k.revokedBy = &revokedBy
	k.updatedAt = now
	return nil
}

// EffectiveStatus is the status as of now: an active key past its expiry
// reads as expired. The stored row is not rewritten.
func (k *APIKey) EffectiveStatus(now time.Time) Status {
	if k.status == StatusActive && k.expiresAt != nil && !k.expiresAt.After(now) {
		return StatusExpired
	}
	return k.status
}

// IsActive returns true if the key is active and not expired.
func (k *APIKey) IsActive() bool {
	if k.status != StatusActive {
		return false
	}
	if k.expiresAt != nil && k.expiresAt.Before(time.Now()) {
		return false
	}
	return true
}

// --- Errors ---

var (
	ErrAPIKeyNotFound   = fmt.Errorf("%w: api key not found", shared.ErrNotFound)
	ErrAPIKeyNameExists = fmt.Errorf("%w: api key name already exists", shared.ErrAlreadyExists)
)

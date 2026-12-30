package postgres

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SSODisconnectRepository reads an organization's own sign-in connections and
// removes one of them.
type SSODisconnectRepository struct {
	db *DB
}

// NewSSODisconnectRepository creates the repository.
func NewSSODisconnectRepository(db *DB) *SSODisconnectRepository {
	return &SSODisconnectRepository{db: db}
}

var errDisconnectNotBuilt = errors.New("not built")

// Connections lists the organization's connections.
func (r *SSODisconnectRepository) Connections(context.Context, shared.ID) (identityprovider.OwnConnections, error) {
	return identityprovider.OwnConnections{}, errDisconnectNotBuilt
}

// EndsSession reports whether removing the connection ends the session.
func (r *SSODisconnectRepository) EndsSession(context.Context, shared.ID, shared.ID, string) (bool, error) {
	return false, errDisconnectNotBuilt
}

// Check returns what Disconnect would refuse, and changes nothing.
func (r *SSODisconnectRepository) Check(context.Context, identityprovider.Disconnection) error {
	return errDisconnectNotBuilt
}

// Disconnect removes the connection and ends its sessions, all or nothing.
func (r *SSODisconnectRepository) Disconnect(context.Context, identityprovider.Disconnection) (identityprovider.Disconnected, error) {
	return identityprovider.Disconnected{}, errDisconnectNotBuilt
}

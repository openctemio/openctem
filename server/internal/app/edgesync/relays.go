package edgesync

// Which of the organization's sensors can carry an edge's objects (the
// relay), and what the others lack.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// What a sensor lacks to be a relay.
const (
	// MissingActive: the sensor is disabled or revoked.
	MissingActive = "not_active"
	// MissingGrant: its grant does not admit the edge sync job
	// (collector:edge_sync).
	MissingGrant = "no_grant"
	// MissingTool: it does not report the edge_sync tool. A sensor reports it
	// once it has a mailbox file (SENSOR_EDGE_MAILBOXES).
	MissingTool = "no_tool"
)

// Relay is one of the organization's sensors as a possible relay.
type Relay struct {
	SensorID string   `json:"sensor_id"`
	Name     string   `json:"name"`
	Usable   bool     `json:"usable"`
	Missing  []string `json:"missing"`
}

// maxRelayPages bounds the sensors looked at (100 a page).
const maxRelayPages = 10

// Relays lists the organization's own sensors that are not revoked, usable
// ones first.
func (s *Service) Relays(ctx context.Context, tenantID shared.ID) ([]Relay, error) {
	out := []Relay{}
	for page := 1; page <= maxRelayPages; page++ {
		res, err := s.sensors.List(ctx, sensordom.Filter{TenantID: &tenantID}, pagination.New(page, 100))
		if err != nil {
			return nil, err
		}
		for _, sn := range res.Data {
			if !ownSensor(sn, tenantID) || sn.Status == sensordom.SensorStatusRevoked {
				continue
			}
			missing := s.relayMissing(ctx, tenantID, sn)
			out = append(out, Relay{SensorID: sn.ID.String(), Name: sn.Name, Usable: len(missing) == 0, Missing: missing})
		}
		if page >= res.TotalPages {
			break
		}
	}
	slices.SortStableFunc(out, func(a, b Relay) int {
		if a.Usable != b.Usable {
			if a.Usable {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// ownSensor: never a shared platform sensor or another organization's.
func ownSensor(sn *sensordom.Sensor, tenantID shared.ID) bool {
	return sn != nil && !sn.IsShared() && sn.TenantID != nil && sn.TenantID.Equals(tenantID)
}

// relayMissing is what sn lacks to be a relay; empty when it can be one.
func (s *Service) relayMissing(ctx context.Context, tenantID shared.ID, sn *sensordom.Sensor) []string {
	missing := []string{}
	if sn.Status != sensordom.SensorStatusActive {
		missing = append(missing, MissingActive)
	}
	if !s.grantAdmitsSync(ctx, tenantID, sn.ID) {
		missing = append(missing, MissingGrant)
	}
	if !slices.Contains(sn.EffectiveTools(), ToolName) {
		missing = append(missing, MissingTool)
	}
	return missing
}

func (s *Service) grantAdmitsSync(ctx context.Context, tenantID, sensorID shared.ID) bool {
	if s.grants == nil {
		return false
	}
	g, err := s.grants.Get(ctx, tenantID, sensorID)
	if err != nil || g == nil {
		return false
	}
	probe, _ := json.Marshal(map[string]any{"scanner": ToolName, "provider": Provider})
	return g.Admit(string(command.CommandTypeConnectorSync), probe, nil) == nil
}

// checkRelay checks that the relay is one of the tenant's own active sensors
// whose grant admits the edge_sync job and that runs the tool.
func (s *Service) checkRelay(ctx context.Context, tenantID, relayID shared.ID) error {
	sn, err := s.sensors.GetByTenantAndID(ctx, tenantID, relayID)
	if err != nil || !ownSensor(sn, tenantID) {
		return fmt.Errorf("%w: relay sensor not found", ErrRelay)
	}
	if missing := s.relayMissing(ctx, tenantID, sn); len(missing) > 0 {
		return fmt.Errorf("%w: %s", ErrRelay, strings.Join(missing, ", "))
	}
	return nil
}

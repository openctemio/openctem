package command

import (
	"context"
	"testing"

	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type oneSharedGrant struct{ GrantReader }

func (oneSharedGrant) GetShared(context.Context, shared.ID) (*sensordom.Grant, error) {
	return &sensordom.Grant{}, nil
}

type anyContracts struct{}

func (anyContracts) CurrentManifest(context.Context, *shared.ID, shared.ID) (*sensordom.ManifestVersion, error) {
	return &sensordom.ManifestVersion{Manifest: sensordom.Manifest{Schema: 1, Tools: []sensordom.ManifestTool{
		{Name: "subfinder", Contract: &sensordom.ToolContract{Tier: "T0"}}}}}, nil
}

// A shared sensor's own tool contracts never decide which shared jobs it
// gets: its gate is built without its manifest.
func TestSharedSubjectIgnoresTheSensorsContracts(t *testing.T) {
	s := &Service{grants: oneSharedGrant{}, contracts: anyContracts{}, logger: logger.NewNop()}
	subj := s.sharedSubject(context.Background(), &sensordom.Sensor{ID: shared.NewID(), Scope: sensordom.ScopeInstance})
	if subj.closed || subj.grant == nil {
		t.Fatalf("subject %+v", subj)
	}
	if subj.manifest != nil {
		t.Fatalf("a shared sensor's manifest reached its claim gate: %+v", subj.manifest)
	}
}

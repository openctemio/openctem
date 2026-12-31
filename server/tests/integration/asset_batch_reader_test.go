package integration

import (
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
)

// Ingest reads the assets of a run in batches only from a repository that
// offers it: the one it is wired with must.
var _ ingest.AssetBatchReader = (*postgres.AssetRepository)(nil)

package ingest

import (
	"context"
	"errors"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A repository has one package list, and it describes its default branch
// (docs/architecture/software-components.md). A sensor's report says which
// branch it scanned; that name is compared with the default branch stored for
// the repository, so the report's own "is default" flag decides nothing once
// one is stored.

// inventoryMode is what a report may do to a repository's package list.
type inventoryMode int

const (
	// inventoryReplace: the report describes the list; it replaces its
	// channel's earlier one.
	inventoryReplace inventoryMode = iota
	// inventoryAdd: the default branch is not known; packages are added and
	// refreshed, none is removed.
	inventoryAdd
	// inventoryKeep: a scan of another branch; the list stays as it is.
	inventoryKeep
)

// packageRules is what a report may do to the package lists of its assets.
type packageRules struct {
	// modes are per repository asset; an asset without one is replaced.
	modes map[shared.ID]inventoryMode
	// addOnly: no list loses a package (Options.AddPackagesOnly).
	addOnly bool
}

func (r packageRules) mode(assetID shared.ID) inventoryMode {
	if m := r.modes[assetID]; m != inventoryReplace || !r.addOnly {
		return m
	}
	return inventoryAdd
}

const (
	packagesOtherBranchNote    = "Packages were not recorded: the repository's package list follows its default branch, and this report is of another branch."
	packagesUnknownDefaultNote = "No package was removed from the repository's list: its default branch is not known."
	packagesNoBranchNote       = "The report names no branch, so its packages were recorded as the repository's."
)

// inventoryModes decides, per repository asset of a sensor's report, what the
// report may do to its package list. An asset without an entry is not a
// repository and is written as before. A CI run's report is decided in cirun,
// before ingest; an import or an integration names no scanned branch.
func (s *Service) inventoryModes(ctx context.Context, agt *sensor.Sensor, binding Binding, report *ctis.Report,
	assetMap map[string]shared.ID, tenantRules branch.BranchTypeRules, output *Output,
) map[shared.ID]inventoryMode {
	if agt == nil || agt.ID.IsZero() || binding.Kind == BindingCIRun || binding.Kind == BindingEdge || s.branchRepo == nil {
		return nil
	}
	var modes map[shared.ID]inventoryMode
	for i := range report.Assets {
		a := &report.Assets[i]
		id, ok := assetMap[a.ID]
		if a.Type != ctis.AssetTypeRepository || !ok || id.IsZero() ||
			(len(report.Dependencies) == 0 && len(softwareObservations(a)) == 0) {
			continue
		}
		mode, note := s.repositoryInventoryMode(ctx, id, report.Metadata.Branch, tenantRules)
		if note != "" {
			output.PackagesNote = note
		}
		if modes == nil {
			modes = map[shared.ID]inventoryMode{}
		}
		modes[id] = mode
	}
	return modes
}

func (s *Service) repositoryInventoryMode(ctx context.Context, repositoryID shared.ID, info *ctis.BranchInfo,
	tenantRules branch.BranchTypeRules,
) (inventoryMode, string) {
	if info == nil || info.Name == "" {
		return inventoryReplace, packagesNoBranchNote
	}
	def, err := s.branchRepo.GetDefaultBranch(ctx, repositoryID)
	if errors.Is(err, branch.ErrNotFound) && info.IsDefaultBranch {
		// The first report of the repository names its default branch: stored
		// as inferred, unless somebody set one meanwhile (read back).
		if _, cerr := s.findingProcessor.getOrCreateBranch(ctx, repositoryID, info, nil, tenantRules); cerr != nil {
			s.logger.Warn("default branch of a report not recorded", "repository_id", repositoryID.String(), "error", logger.SanitizeError(cerr))
		}
		def, err = s.branchRepo.GetDefaultBranch(ctx, repositoryID)
	}
	switch {
	case err != nil || def == nil:
		// Not known, or not readable now: nothing is removed.
		return inventoryAdd, packagesUnknownDefaultNote
	case def.Name() == info.Name:
		return inventoryReplace, ""
	}
	return inventoryKeep, packagesOtherBranchNote
}

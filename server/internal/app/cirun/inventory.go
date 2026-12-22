package cirun

import (
	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

// The repository has one package list, and it describes one line of code: the
// default branch (docs/architecture/software-components.md). Only a CI run of
// that branch writes it.
// Every other run (a pull request, a tag, a release or feature branch, a
// fork, a run whose branch or whose repository's default branch is unknown)
// keeps its packages on the run: its upload's result lists them.

// maxKeptPackages bounds the package URLs an upload's result lists.
const maxKeptPackages = 500

// Why a run's packages stay on the run.
const (
	packagesNotDefaultBranch     = "Packages stay on this run: the repository's package list follows its default branch."
	packagesDefaultBranchUnknown = "Packages stay on this run: the repository's default branch is not known, so its package list was not changed."
	packagesBranchUnknown        = "Packages stay on this run: the job's token names no branch, so the repository's package list was not changed."
)

// writesInventory reports whether the run may write the repository's package
// list, and why not. It reads only what the exchange stored from the
// verified token and the platform's own default branch, never the report.
func writesInventory(run *cirun.Run) (bool, string) {
	switch {
	case defaultBranchRun(run) && run.PullRequest == "" && run.Branch != "" && run.Branch == run.DefaultBranch:
		return true, ""
	case run.DefaultBranch == "":
		return false, packagesDefaultBranchUnknown
	case run.Branch == "" && run.PullRequest == "" && run.Ref == "":
		return false, packagesBranchUnknown
	}
	return false, packagesNotDefaultBranch
}

// withholdInventory takes the packages, and what else the report says about
// the repository itself (technologies, services, properties: software too),
// out of a scoped report whose run may not write the inventory. The findings
// stay as they are, with the package each names. It returns the package URLs
// for the upload's result, how many packages there were, and why.
func withholdInventory(report *ctis.Report, run *cirun.Run) ingest.KeptPackages {
	ok, why := writesInventory(run)
	if ok {
		return ingest.KeptPackages{}
	}
	for i := range report.Assets {
		a := &report.Assets[i]
		*a = ctis.Asset{ID: a.ID, Type: a.Type, Value: a.Value}
	}
	if len(report.Dependencies) == 0 {
		return ingest.KeptPackages{}
	}
	nodes, valid := ingest.DependencyNodes(report.Dependencies)
	report.Dependencies = nil
	kept := ingest.KeptPackages{Note: why}
	seen := map[string]bool{}
	for i := range nodes {
		if !valid[i] {
			continue
		}
		kept.Total++
		p := nodes[i].PURL.String()
		if seen[p] || len(kept.PURLs) >= maxKeptPackages || len(p) > software.MaxEvidenceLen {
			continue
		}
		seen[p] = true
		kept.PURLs = append(kept.PURLs, p)
	}
	return kept
}

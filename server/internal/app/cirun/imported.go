package cirun

import (
	"regexp"
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// A CI run may upload the file a tool wrote (SARIF, an SBOM, OSV results, a
// DefectDojo export, ...) instead of a CTIS report; findingimport converts
// it. A converted report names whatever assets the file names, so before
// ingest it is cut to the run's repository: findings filed on an asset that
// is not the run's repository (a host, a domain, an image, another
// repository) are dropped and counted, never ingested. What stays is
// scoped exactly like a CTIS report (ScopeReport): one repository asset,
// the branch, commit and pull request of the verified token.

// repoLike matches a value that names a repository by host and path
// ("github.com/acme/api", "https://gitlab.example.com/grp/x").
var repoLike = regexp.MustCompile(`^(?i)([a-z][a-z0-9+.-]*://)?[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]+)?/`)

// inRunRepository reports whether a converted report's asset is the run's
// repository or a part of its checkout: a repository asset whose value is
// the repository, a path inside it, or a value that names no repository at
// all (a lockfile path, a package URL of the scanned project).
func inRunRepository(a *ctis.Asset, run *cirun.Run) bool {
	switch a.Type {
	case ctis.AssetTypeRepository:
	case ctis.AssetTypeUnclassified, ctis.AssetTypePackage:
		// A lockfile path or a package of the checkout (CTIS 2.0 importers
		// type them so): part of the run's repository unless it names
		// another repository.
		return !repoLike.MatchString(strings.TrimSpace(a.Value))
	default:
		return false
	}
	v := strings.TrimSpace(a.Value)
	if strings.HasPrefix(strings.ToLower(v), "pkg:") || !repoLike.MatchString(v) {
		return true
	}
	want := asset.NormalizeName(run.Repository, asset.AssetTypeRepository, "")
	got := asset.NormalizeName(v, asset.AssetTypeRepository, "")
	reported := cirun.NameWithoutPort(want)
	return got == want || strings.HasPrefix(got, want+"/") || got == reported || strings.HasPrefix(got, reported+"/")
}

// ScopeImported cuts a converted report to the run's repository and scopes
// it (ScopeReport). It returns how many findings were dropped because they
// were filed on another asset.
func ScopeImported(report *ctis.Report, run *cirun.Run) (dropped int, err error) {
	keep := map[string]bool{}
	for i := range report.Assets {
		if inRunRepository(&report.Assets[i], run) {
			keep[report.Assets[i].ID] = true
		}
	}
	findings := report.Findings[:0]
	for _, f := range report.Findings {
		if f.AssetRef != "" && !keep[f.AssetRef] {
			dropped++
			continue
		}
		findings = append(findings, f)
	}
	report.Findings = findings
	// The run's repository is the only asset; every kept finding is on it.
	repo, err := ctis.CanonicalRepository(cirun.NameWithoutPort(run.Repository))
	if err != nil {
		return dropped, ErrReportOutOfScope
	}
	report.Assets = []ctis.Asset{{ID: repoAssetRef, Type: ctis.AssetTypeRepository, Value: repo}}
	for i := range report.Findings {
		report.Findings[i].AssetRef = repoAssetRef
	}
	if err := ScopeReport(report, run); err != nil {
		return dropped, err
	}
	return dropped, nil
}

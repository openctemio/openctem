package ingest

// SBOM dependencies of a CTIS report into the software catalog. Design:
// server/docs/rfcs/RFC-070-software-components-inventory.md.

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/licensepolicy"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

// ComponentProcessor writes the dependencies of a report as package
// snapshots, one per owning asset.
type ComponentProcessor struct {
	writer software.PackageWriter
	logger *slog.Logger
	// license re-evaluates the license policy on the assets written.
	license LicenseEvaluator
	// sink queues the vulnerability matcher for the assets whose packages
	// changed, so a dependency report is matched in minutes, not at the
	// daily sweep.
	sink SoftwareChangeSink
}

// LicenseEvaluator re-evaluates the organization's license policy on the
// packages of these assets (internal/app/licensepolicy).
type LicenseEvaluator interface {
	EvaluateAssets(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (licensepolicy.Result, error)
}

// SetLicenseEvaluator wires the license policy evaluation.
func (p *ComponentProcessor) SetLicenseEvaluator(e LicenseEvaluator) { p.license = e }

// SetSoftwareChangeSink wires the matcher's queue of changed assets.
func (p *ComponentProcessor) SetSoftwareChangeSink(sink SoftwareChangeSink) { p.sink = sink }

// NewComponentProcessor creates a new component processor.
func NewComponentProcessor(writer software.PackageWriter, logger *slog.Logger) *ComponentProcessor {
	return &ComponentProcessor{writer: writer, logger: logger}
}

// PackageChannel is the package channel of a report: a sensor, an
// integration, a person (finding import) or a CI upload.
func PackageChannel(fromSensor bool, sourceType string) string {
	switch {
	case fromSensor:
		return software.ChannelSensor
	case strings.EqualFold(sourceType, "integration"):
		return software.ChannelIntegration
	case strings.EqualFold(sourceType, "manual"):
		return software.ChannelFindingImport
	default:
		return software.ChannelCI
	}
}

// DependencyNodes converts CTIS dependencies to package nodes, index-aligned
// with deps; ok[i] is false for an entry without a usable identity or a root
// entry (the project itself), whose depends_on marks the direct packages.
func DependencyNodes(deps []ctis.Dependency) (nodes []software.PackageNode, ok []bool) {
	nodes = make([]software.PackageNode, len(deps))
	ok = make([]bool, len(deps))
	direct := map[string]bool{}
	for i := range deps {
		if deps[i].Relationship == ctis.DependencyRoot {
			for _, ref := range deps[i].DependsOn {
				direct[ref] = true
			}
		}
	}
	for i := range deps {
		d := &deps[i]
		if d.Relationship == ctis.DependencyRoot {
			continue
		}
		n, valid := dependencyNode(d)
		if !valid {
			continue
		}
		if n.Relationship == software.RelationshipUnknown && (direct[d.ID] || direct[d.PURL] || direct[d.Name]) {
			n.Relationship = software.RelationshipDirect
		}
		nodes[i], ok[i] = n, true
	}
	return nodes, ok
}

func dependencyNode(d *ctis.Dependency) (software.PackageNode, bool) {
	var n software.PackageNode
	p, err := software.ParsePURL(d.PURL)
	if err != nil {
		// No purl: the ecosystem is unknown in CTIS 2.0 (it is the purl
		// type), so the package gets a generic synthetic identity.
		p, err = software.SyntheticPURL("", d.Name, d.Version)
		if err != nil {
			return n, false
		}
		n.Synthetic = true
	}
	if p.Version == "" {
		p.Version = clipVersion(d.Version)
	}
	ref := d.ID
	if ref == "" {
		ref = d.PURL
	}
	if ref == "" {
		ref = d.Name + "@" + d.Version
	}
	location := ""
	if len(d.Locations) > 0 {
		location = d.Locations[0].Path
	}
	n.Ref = ref
	n.PURL = p
	n.DisplayName = d.Name
	n.Location = software.CleanLocation(location)
	n.Relationship = software.NormalizeRelationship(string(d.Relationship))
	n.Scope = dependencyScope(d)
	n.Licenses = software.NormalizeLicenses(d.Licenses)
	n.DependsOn = d.DependsOn
	return n, true
}

// dependencyScope reads the scope a producer put in the dependency
// properties (CycloneDX scope, trivy "dev").
func dependencyScope(d *ctis.Dependency) string {
	for _, k := range []string{"scope", "dependency_scope"} {
		if v, ok := d.Properties[k].(string); ok {
			if s := software.NormalizeScope(v); s != "" {
				return s
			}
		}
	}
	if dev, ok := d.Properties["dev"].(bool); ok && dev {
		return software.ScopeDevelopment
	}
	return ""
}

func clipVersion(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > software.MaxPackageVer {
		v = v[:software.MaxPackageVer]
	}
	return v
}

// ProcessBatch writes the report's dependencies, one snapshot per owning
// asset, written as its channel's mode says (software.SnapshotMode).
func (p *ComponentProcessor) ProcessBatch(
	ctx context.Context,
	tenantID shared.ID,
	report *ctis.Report,
	assetMap map[string]shared.ID,
	channel string,
	rules packageRules,
	output *Output,
) error {
	if len(report.Dependencies) == 0 || p.writer == nil {
		return nil
	}
	if len(assetMap) == 0 {
		p.logger.Warn("no asset found for dependency linking")
		return nil
	}
	depAssetIDs := p.resolveDepAssetIDs(report, assetMap)
	nodes, ok := DependencyNodes(report.Dependencies)
	byAsset := map[shared.ID][]software.PackageNode{}
	order := []shared.ID{}
	for i := range nodes {
		if !ok[i] || depAssetIDs[i].IsZero() {
			continue
		}
		if _, seen := byAsset[depAssetIDs[i]]; !seen {
			order = append(order, depAssetIDs[i])
		}
		byAsset[depAssetIDs[i]] = append(byAsset[depAssetIDs[i]], nodes[i])
	}
	replace, partial := software.SnapshotMode(channel)
	var changed []shared.ID
	var older software.PackageWriteResult // the lists left out as older
	for _, assetID := range order {
		mode := rules.mode(assetID)
		if mode == inventoryKeep {
			output.PackagesNotRecorded += len(byAsset[assetID])
			continue
		}
		res, err := p.writer.WritePackages(ctx, tenantID, software.PackageSnapshot{
			AssetID: assetID, Channel: channel, Packages: byAsset[assetID],
			Replace: replace && mode == inventoryReplace, Partial: partial || mode == inventoryAdd,
			ObservedAt: rules.observedAt, Complete: rules.complete && !partial && mode == inventoryReplace,
		})
		if err != nil {
			p.logger.Warn("failed to write packages", "asset_id", assetID.String(), "error", sanitizeIngestLogField(err.Error()))
			output.Errors = append(output.Errors, "packages: "+err.Error())
			if noteRetryable(output, err) {
				// The report runs again. The lists already written will not
				// read as changed then, so say so now.
				p.softwareChanged(tenantID, changed)
				return err
			}
			continue
		}
		output.ComponentsCreated += res.Versions
		output.DependenciesLinked += res.Links
		if res.OlderLists > 0 {
			output.PackagesNotRecorded += res.OlderPackages
			older.OlderLists += res.OlderLists
			if older.KnownListAt == nil || res.KnownListAt.After(*older.KnownListAt) {
				older.KnownListAt = res.KnownListAt
			}
		}
		if PackagesChanged(res) {
			changed = append(changed, assetID)
		}
	}
	if older.OlderLists > 0 {
		output.PackagesNote = strings.TrimSpace(output.PackagesNote + " " + fmt.Sprintf(packagesOlderNote,
			older.KnownListAt.Format("2006-01-02 15:04 MST"), older.OlderLists))
	}
	p.softwareChanged(tenantID, changed)
	if p.license != nil {
		if _, err := p.license.EvaluateAssets(ctx, tenantID, order); err != nil {
			p.logger.Warn("license policy evaluation failed", "tenant_id", tenantID.String(), "error", sanitizeIngestLogField(err.Error()))
		}
	}
	return nil
}

func (p *ComponentProcessor) softwareChanged(tenantID shared.ID, assetIDs []shared.ID) {
	if p.sink != nil && len(assetIDs) > 0 {
		p.sink.SoftwareChanged(tenantID, assetIDs)
	}
}

// PackagesChanged reports whether a package write linked, removed or
// superseded anything: the asset's inventory may now match other
// vulnerabilities.
func PackagesChanged(res software.PackageWriteResult) bool {
	return res.Links > 0 || res.Removed > 0 || res.Superseded > 0
}

// resolveDepAssetIDs returns, index-aligned with report.Dependencies, the
// persisted asset ID each dependency should link to. Resolution order:
//  1. Single-asset report → that asset (the common SBOM case; deterministic,
//     replacing the old random map-iteration pick).
//  2. Multi-asset report → the report asset whose value or name appears in the
//     dependency's file path(s) (monorepo / multi-target SBOMs emit per-target
//     paths). The most specific (longest) match wins.
//  3. Unresolved → a deterministic fallback asset (preserving the previous
//     "link it somewhere" behavior rather than dropping the component), logged
//     so the ambiguity is visible.
//
// A dependency that names its asset (asset_ref) goes to that asset only; when
// that asset was not persisted (left out, out of scope) the dependency is
// skipped, never moved to another asset: a multi-host scan export (a
// .nessus file) carries each host's installed packages this way.
func (p *ComponentProcessor) resolveDepAssetIDs(report *ctis.Report, assetMap map[string]shared.ID) []shared.ID {
	out := make([]shared.ID, len(report.Dependencies))
	byRef := func(i int) bool {
		ref := report.Dependencies[i].AssetRef
		if ref == "" {
			return false
		}
		out[i] = assetMap[ref] // zero when not persisted: skipped
		return true
	}

	// Single-asset fast path.
	if len(assetMap) == 1 {
		var only shared.ID
		for _, id := range assetMap {
			only = id
		}
		for i := range out {
			if !byRef(i) {
				out[i] = only
			}
		}
		return out
	}

	// Build path-match candidates (value/name → persisted asset ID) and a
	// deterministic fallback (smallest ctis asset ID that maps to a persisted
	// asset), both derived from report.Assets.
	matchers, fallback := p.buildAssetMatchers(report, assetMap)

	for i := range report.Dependencies {
		if byRef(i) {
			continue
		}
		dep := &report.Dependencies[i]
		if id, ok := matchDepToAsset(dep, matchers); ok {
			out[i] = id
			continue
		}
		out[i] = fallback
		if fallback.IsZero() {
			p.logger.Warn("SBOM dependency could not be attributed to any asset; skipping",
				"name", sanitizeIngestLogField(dep.Name), "version", sanitizeIngestLogField(dep.Version))
		} else {
			p.logger.Debug("SBOM dependency not attributable to a specific asset; using fallback",
				"name", sanitizeIngestLogField(dep.Name), "version", sanitizeIngestLogField(dep.Version), "asset_id", fallback.String())
		}
	}
	return out
}

// assetMatcher pairs a lowercased match token (asset value or name) with its
// persisted asset ID.
type assetMatcher struct {
	token string
	id    shared.ID
}

// buildAssetMatchers builds the path-match tokens for each report asset that is
// present in assetMap, plus a deterministic fallback asset ID (the one with the
// lexicographically smallest ctis asset ID). Longer tokens are ordered first so
// the most specific match wins.
func (p *ComponentProcessor) buildAssetMatchers(report *ctis.Report, assetMap map[string]shared.ID) ([]assetMatcher, shared.ID) {
	matchers := make([]assetMatcher, 0, len(report.Assets)*2)
	fallback := shared.ID{}
	fallbackKey := ""

	for _, a := range report.Assets {
		id, ok := assetMap[a.ID]
		if !ok {
			continue
		}
		if fallbackKey == "" || a.ID < fallbackKey {
			fallbackKey = a.ID
			fallback = id
		}
		for _, tok := range []string{a.Value, a.Name} {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok != "" {
				matchers = append(matchers, assetMatcher{token: tok, id: id})
			}
		}
	}

	// If report.Assets is empty/uncorrelated, fall back to a deterministic pick
	// from assetMap itself so the fallback is never zero when assets exist.
	if fallback.IsZero() {
		bestKey := ""
		for k, id := range assetMap {
			if bestKey == "" || k < bestKey {
				bestKey = k
				fallback = id
			}
		}
	}

	sort.SliceStable(matchers, func(i, j int) bool {
		return len(matchers[i].token) > len(matchers[j].token)
	})
	return matchers, fallback
}

// matchDepToAsset returns the asset whose value/name token appears in any of the
// dependency's file paths. The matchers are pre-sorted longest-first, so the
// first hit is the most specific.
func matchDepToAsset(dep *ctis.Dependency, matchers []assetMatcher) (shared.ID, bool) {
	if len(matchers) == 0 {
		return shared.ID{}, false
	}
	paths := make([]string, 0, len(dep.Locations))
	for _, loc := range dep.Locations {
		if loc.Path != "" {
			paths = append(paths, strings.ToLower(loc.Path))
		}
	}
	for _, m := range matchers {
		for _, path := range paths {
			if strings.Contains(path, m.token) {
				return m.id, true
			}
		}
	}
	return shared.ID{}, false
}

// findParentInDB attempts to find a parent dependency in the database.
// This is a fallback for when the parent was created in a previous scan but not included in current batch.
// Returns the parent's asset_dependency ID and depth if found.

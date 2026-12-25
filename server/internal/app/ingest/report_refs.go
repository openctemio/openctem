package ingest

import "github.com/openctemio/ctis/v2"

// DropDanglingRefs clears every reference of a report that names something no
// longer in it. Whoever takes assets, packages or endpoints out of a report
// calls it afterwards: what is taken out takes its references with it, so the
// rest is still a valid CTIS document (a dangling reference refuses the whole
// report, and with it every finding).
//
// It is for a report the platform cut itself, never for one as it arrived: a
// producer's dangling reference stays an error. A finding's asset_ref is
// required and is not touched; the caller decides what a finding is filed on.
// Nothing about a finding is lost: its package, versions and the chain that
// brings it in are the finding's own (vulnerability).
func DropDanglingRefs(r *ctis.Report) {
	if r == nil {
		return
	}
	assets, packages, endpoints := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range r.Assets {
		assets[r.Assets[i].ID] = true
	}
	for i := range r.Dependencies {
		packages[r.Dependencies[i].ID] = true
	}
	for i := range r.Endpoints {
		endpoints[r.Endpoints[i].ID] = true
	}
	drop := func(ref *string, in map[string]bool) {
		if *ref != "" && !in[*ref] {
			*ref = ""
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		drop(&f.DependencyRef, packages)
		if f.Web != nil && f.Web.EndpointRef != "" && !endpoints[f.Web.EndpointRef] {
			web := *f.Web // a part of the report may be shared with another
			web.EndpointRef = ""
			f.Web = &web
		}
	}
	for i := range r.Dependencies {
		d := &r.Dependencies[i]
		drop(&d.AssetRef, assets)
		d.DependsOn = presentRefs(d.DependsOn, packages)
	}
	for i := range r.Endpoints {
		drop(&r.Endpoints[i].OriginRef, assets)
	}
	kept := r.Relationships[:0:0]
	for _, rel := range r.Relationships {
		if assets[rel.FromRef] && assets[rel.ToRef] {
			kept = append(kept, rel)
		}
	}
	r.Relationships = kept
}

// presentRefs returns the refs that are in the set; the input slice as it is
// when all are.
func presentRefs(refs []string, in map[string]bool) []string {
	for i, ref := range refs {
		if in[ref] {
			continue
		}
		out := append([]string(nil), refs[:i]...)
		for _, rest := range refs[i+1:] {
			if in[rest] {
				out = append(out, rest)
			}
		}
		return out
	}
	return refs
}

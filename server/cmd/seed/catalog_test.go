package main

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var catalogNow = time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)

func TestCatalogIDsAreReservedAndNeverRealOrTestIDs(t *testing.T) {
	re := regexp.MustCompile(`^CVE-2099-[0-9]{5}$`)
	ids := catalogBlockIDs()
	if len(ids) != catalogCVECount {
		t.Fatalf("block has %d ids, want %d", len(ids), catalogCVECount)
	}
	for _, id := range ids {
		if !re.MatchString(id) || !isReservedCVE(id) {
			t.Errorf("id %q is outside the reserved range", id)
		}
	}
	// The ids the API steps' findings use get catalog rows too.
	for _, id := range []string{"CVE-2099-20000", "CVE-2099-20099", "CVE-2099-30029"} {
		if !isReservedCVE(id) {
			t.Errorf("%s is not reserved", id)
		}
	}
	for _, id := range []string{"CVE-2026-90001", "CVE-2024-0001"} {
		if isReservedCVE(id) {
			t.Errorf("%s must not be treated as reserved", id)
		}
	}
}

func TestBuildCVERespectsEveryColumnCheck(t *testing.T) {
	cve := regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	alias := regexp.MustCompile(`^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]+$`)
	ghsa := regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
	sevs := map[string]bool{"none": true, "low": true, "medium": true, "high": true, "critical": true}
	edge := map[string]int{}
	for n := 0; n < 2*catalogCVECount; n++ {
		id := fmt.Sprintf("CVE-2099-%05d", catalogCVEBase+n)
		s := buildCVE(id, catalogNow, 199)
		if again := buildCVE(id, catalogNow, 199); !reflect.DeepEqual(again, s) {
			t.Fatalf("%s: not deterministic", id)
		}
		if !cve.MatchString(s.ID) || len(s.Status) > 32 || utf8.RuneCountInString(s.Description) > 4000 {
			t.Errorf("%s: id/status/description out of bounds", id)
		}
		if s.CVSS != nil && (*s.CVSS < 0 || *s.CVSS > 10) {
			t.Errorf("%s: cvss %v", id, *s.CVSS)
		}
		if (s.CVSSVersion != nil && len(*s.CVSSVersion) > 8) || (s.Vector != nil && len(*s.Vector) > 200) {
			t.Errorf("%s: cvss text too long", id)
		}
		if s.Severity != nil && !sevs[*s.Severity] {
			t.Errorf("%s: severity %q", id, *s.Severity)
		}
		if s.Published != nil && s.Modified != nil && s.Modified.Before(*s.Published) {
			t.Errorf("%s: modified before published", id)
		}
		if s.Sequence < 0 || s.EPSS < 0 || s.EPSS > 1 {
			t.Errorf("%s: sequence or epss out of range", id)
		}
		for _, a := range s.Aliases {
			if len(a.ID) < 5 || len(a.ID) > 64 || !alias.MatchString(a.ID) || strings.HasPrefix(a.ID, "CVE-") || a.Version < 1 {
				t.Errorf("%s: alias %q", id, a.ID)
			}
			if a.Source == "ghsa" {
				edge["ghsa alias"]++
				if !ghsa.MatchString(a.ID) {
					t.Errorf("%s: %q is not a GHSA id", id, a.ID)
				}
			} else {
				edge["osv alias"]++
			}
		}
		if k := s.KEV; k != nil {
			edge["kev"]++
			if utf8.RuneCountInString(k.Vendor) > 255 || utf8.RuneCountInString(k.Product) > 255 {
				t.Errorf("%s: kev text too long", id)
			}
			if k.Due == nil {
				edge["kev without due date"]++
			}
		}
		for _, h := range s.History {
			if h.Score < 0 || h.Score > 1 || (h.Percentile != nil && (*h.Percentile < 0 || *h.Percentile > 1)) {
				t.Errorf("%s: epss history out of range", id)
			}
			if h.Percentile == nil {
				edge["null percentile"]++
			}
		}
		if n >= catalogCVECount {
			continue
		}
		for name, hit := range map[string]bool{
			"null cvss": s.CVSS == nil, "null published": s.Published == nil, "null severity": s.Severity == nil,
			"empty status": s.Status == "", "32-char status": len(s.Status) == 32,
			"4000-char description": utf8.RuneCountInString(s.Description) == 4000, "empty description": s.Description == "",
			"200-char vector": s.Vector != nil && len(*s.Vector) == 200, "epss 1.0": s.EPSS == 1, "epss 0.0": s.EPSS == 0,
			"no model version": s.EPSSModel == nil, "no cwe": len(s.CWEs) == 0,
		} {
			if hit {
				edge[name]++
			}
		}
	}
	for _, name := range []string{"null cvss", "null published", "null severity", "empty status", "32-char status", "4000-char description",
		"empty description", "200-char vector", "epss 1.0", "epss 0.0", "kev without due date", "no model version", "kev", "ghsa alias",
		"osv alias", "null percentile", "no cwe"} {
		if edge[name] == 0 {
			t.Errorf("no generated CVE covers the edge case %q", name)
		}
	}
}

func TestBuildAffectedShapes(t *testing.T) {
	key := regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}#[0-9a-f]{16}$`)
	seen, schemes := map[string]bool{}, map[string]bool{}
	var exact, open, wide, cond int
	for n := 0; n < 2*catalogCVECount; n++ {
		s := buildCVE(fmt.Sprintf("CVE-2099-%05d", catalogCVEBase+n), catalogNow, 1)
		for which := 0; which < 2; which++ {
			a := buildAffected(s, which)
			if !key.MatchString(a.RangeKey) || seen[a.RangeKey] {
				t.Fatalf("range key %q malformed or repeated", a.RangeKey)
			}
			seen[a.RangeKey] = true
			schemes[a.Scheme] = true
			if a.Exact != nil && (a.Start != nil || a.End != nil) {
				t.Errorf("%s: an exact version excludes a range", a.RangeKey)
			}
			for _, v := range []*string{a.Exact, a.Start, a.End} {
				if v != nil && len(*v) > 64 {
					t.Errorf("%s: version longer than 64", a.RangeKey)
				}
			}
			if len(a.Edition) > 64 || len(a.Target) > 64 || a.ProductIdx < 0 || a.ProductIdx >= catProdN {
				t.Errorf("%s: edition/target/product out of bounds", a.RangeKey)
			}
			switch {
			case a.Exact != nil:
				exact++
			case a.End == nil || a.Start == nil:
				open++
			}
			if a.Start != nil && len(*a.Start) == 64 {
				wide++
			}
			if a.CondIdx >= 0 {
				cond++
			}
		}
	}
	if len(schemes) != len(affectedSchemes) || exact == 0 || open == 0 || wide == 0 || cond == 0 {
		t.Errorf("shapes not covered: schemes %d exact %d open %d wide %d cond %d", len(schemes), exact, open, wide, cond)
	}
}

func TestBuildProductRespectsCatalogChecks(t *testing.T) {
	names, keys := map[string]bool{}, map[string]bool{}
	var purlOnly, both, cpeOnly int
	for i := 0; i < catProdN; i++ {
		p := buildProduct(i)
		if names[p.Name] || keys[p.Key] || !strings.HasPrefix(p.Name, catProduct) {
			t.Errorf("product %d: name or key repeated: %q %q", i, p.Name, p.Key)
		}
		names[p.Name], keys[p.Key] = true, true
		if (p.CPEVendor == nil) != (p.CPEProduct == nil) || (p.PURLType == nil) != (p.PURLName == nil) {
			t.Errorf("product %d: cpe or purl pair half set", i)
		}
		if p.PURLType != nil && p.PURLNS == nil {
			t.Errorf("product %d: purl type without namespace", i)
		}
		if utf8.RuneCountInString(p.Vendor) > 128 || utf8.RuneCountInString(p.Name) > 200 || utf8.RuneCountInString(p.Description) > 2000 || len(p.Homepage) > 512 {
			t.Errorf("product %d: text out of bounds", i)
		}
		switch {
		case p.CPEVendor == nil:
			purlOnly++
		case p.PURLType != nil:
			both++
		default:
			cpeOnly++
		}
	}
	if purlOnly == 0 || both == 0 || cpeOnly == 0 {
		t.Errorf("identification kinds not covered: %d %d %d", purlOnly, both, cpeOnly)
	}
}

func TestAdvisoryCardsValidateAtEveryRevision(t *testing.T) {
	states, exploit, modes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, sp := range cardSpecs(catalogBlockIDs()) {
		revs := 1
		if sp.Revisions == 3 {
			revs = 3
		}
		for rev := 1; rev <= revs; rev++ {
			c := buildCard(sp, rev, catalogNow)
			if err := c.Validate(); err != nil {
				t.Fatalf("card %d revision %d: %v", sp.Num, rev, err)
			}
			states[c.Review.State], exploit[c.Exploitation.Status], modes[c.Review.Mode] = true, true, true
			if !strings.HasPrefix(c.ID, "OCA-2099-") {
				t.Errorf("card id %q is outside the reserved year", c.ID)
			}
		}
	}
	if len(states) != 3 || len(exploit) != 5 || !modes["two_person"] || !modes["single_review"] {
		t.Errorf("card states %v exploitation %v modes %v do not cover every value", states, exploit, modes)
	}
}

func TestProgramsValidateAndUseReservedNames(t *testing.T) {
	statuses, types, streams := map[string]bool{}, map[string]bool{}, map[bool]bool{}
	for i := 0; i < 10; i++ {
		p := buildProgram(i, catalogNow)
		if err := p.Validate(); err != nil {
			t.Fatalf("program %d: %v", i, err)
		}
		if len(p.TermsText) > 20000 {
			t.Errorf("program %d: terms over 20000", i)
		}
		for _, it := range p.Items {
			if it.Kind != "other" && !strings.Contains(it.Raw, "example.") && !strings.HasPrefix(it.Raw, "203.0.113.") {
				t.Errorf("program %d: scope item %q is not a reserved name", i, it.Raw)
			}
		}
		statuses[p.Status], types[p.Type], streams[p.LocalOnly] = true, true, true
	}
	if len(statuses) != 3 || len(types) != 2 || len(streams) != 2 {
		t.Errorf("programs do not cover every status/type/stream: %v %v %v", statuses, types, streams)
	}
}

func TestTaxonomyEntriesRespectNamespaceCheck(t *testing.T) {
	ns := regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}(:[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?$`)
	seen := map[string]bool{}
	for _, e := range taxonomyEntries() {
		k := e.NS + "/" + e.ID
		if !ns.MatchString(e.NS) || e.ID == "" || len(e.ID) > 200 || seen[k] || (e.Title != nil && utf8.RuneCountInString(*e.Title) > 500) {
			t.Errorf("entry %q breaks a column check", k)
		}
		seen[k] = true
	}
	for _, id := range cweIDs { // every CWE a record cites is in the catalog
		if !seen["CWE/"+id] {
			t.Errorf("%s is cited by records but has no taxonomy entry", id)
		}
	}
}

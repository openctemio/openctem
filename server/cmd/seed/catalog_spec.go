package main

// Catalog and intel data (CVE records, KEV, EPSS, aliases, advisory cards,
// taxonomy, program and relay feeds). These tables are platform-wide and are
// normally filled by the signed feeds, so the schema filler skips them. The
// builders here are pure: the same id and clock always give the same row, and
// every row respects the column checks the migrations declare, so a test can
// check them without a database.

import (
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"time"
)

// catalogCVEBase is the first id of the generated block (CVE-2099-40000...).
// The year 2099 is not a real assignment year: ids cannot collide with real
// CVEs or with the ids tests use (CVE-2026-9xxxx). The findings the API steps
// create already use CVE-2099-20000..20099 and CVE-2099-30000..30029; those
// ids get catalog rows too, so every finding joins a record.
const (
	srcNVD          = "nvd"
	srcOSV          = "osv"
	cveRejected     = "Rejected"
	wordPublished   = "published"
	cweInput        = "CWE-20"
	attackExploit   = "T1190"
	wordReported    = "reported"
	wordWithdrawn   = "withdrawn"
	tierVendor      = "vendor"
	tierCert        = "cert"
	wordFailed      = "failed"
	wordOpen        = "open"
	wordUTC         = "UTC"
	feedVuln        = "vulnfeed"
	wordRefused     = "refused"
	cvssV31         = "3.1"
	cweXSS          = "CWE-79"
	wordReviewed    = "reviewed"
	wordNone        = "none"
	modeTwoPerson   = "two_person"
	catalogCVEBase  = 40000
	catalogCVECount = 48 // one full cycle of every edge case below
	catalogCVEYear  = "CVE-2099-"
)

var (
	cveSeverities = []string{wordNone, critLow, critMedium, critHigh, modCritical}
	cveStatuses   = []string{"Analyzed", "Modified", "Awaiting Analysis", "Undergoing Analysis", "Received", "Deferred", cveRejected}
	cveVectors    = map[string]string{
		cvssV31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"3.0":   "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
		"4.0":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"2.0":   "AV:N/AC:L/Au:N/C:P/I:P/A:P",
	}
	cweIDs = []string{cweXSS, "CWE-89", cweInput, "CWE-22", "CWE-78", "CWE-119", "CWE-125", "CWE-287", "CWE-352", "CWE-416", "CWE-434", "CWE-502", "CWE-787", "CWE-918", "NVD-CWE-Other", "NVD-CWE-noinfo"}
	// ghsaAlphabet is the alphabet GHSA ids use (the card validator's too).
	ghsaAlphabet = "23456789cfghjmpqrvwx"
)

// numericSuffix returns the number after the last dash of a CVE id.
func numericSuffix(id string) int {
	n, _ := strconv.Atoi(id[strings.LastIndexByte(id, '-')+1:])
	return n
}

func hash32(parts ...string) uint32 {
	h := fnv.New32a()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum32()
}

// ghsaID builds a well-formed GHSA id from a seed string.
func ghsaID(seed string) string {
	h := hash32("ghsa", seed)
	g := func(n int) string {
		var b strings.Builder
		for i := 0; i < 4; i++ {
			b.WriteByte(ghsaAlphabet[(h>>uint(i*3+n))%uint32(len(ghsaAlphabet))]) //nolint:gosec // bounded
			h = h*16777619 + uint32(n+i)                                          //nolint:gosec // deterministic mix
		}
		return b.String()
	}
	return "GHSA-" + g(1) + "-" + g(2) + "-" + g(3)
}

type kevSpec struct {
	Vendor, Product, Name, Description string
	Added                              time.Time
	Due                                *time.Time
	Ransomware                         *string
	Notes                              *string
	CWEs                               []string
}

type epssPoint struct {
	Date       time.Time
	Score      float64
	Percentile *float64
}

type aliasSpec struct {
	ID      string
	Source  string
	Version int64
}

type cveSpec struct {
	ID          string
	N           int
	Status      string
	Published   *time.Time
	Modified    *time.Time
	Description string
	CVSS        *float64
	CVSSVersion *string
	Vector      *string
	Severity    *string
	CWEs        []string
	Synced      time.Time
	Sequence    int64

	KEV       *kevSpec
	EPSS      float64
	EPSSModel *string
	History   []epssPoint
	Aliases   []aliasSpec
}

func ptr[T any](v T) *T { return &v }

// buildCVE returns the catalog rows of one reserved CVE id. The edge cases
// are chosen by the id's number modulo 48, so any run of 48 consecutive ids
// holds each one.
//
//nolint:cyclop,gocognit // one flat rule per column
func buildCVE(id string, now time.Time, seq int64) cveSpec {
	n := numericSuffix(id)
	k := n % catalogCVECount
	sevIdx := n % len(cveSeverities)
	sev := cveSeverities[sevIdx]
	c := cveSpec{ID: id, N: n, Sequence: seq}
	c.Status = cveStatuses[n%len(cveStatuses)]
	switch k {
	case 9:
		c.Status = "" // the column allows an empty status
	case 10:
		c.Status = "Vendor Advisory Pending Analysis" // 32 characters, the cap
	case 11:
		c.Status = cveRejected
	}
	if k != 11 && c.Status == cveRejected {
		c.Status = "Analyzed"
	}
	c.Synced = now.Add(-time.Duration(2+n%40) * time.Hour)
	if k != 13 { // published_at and last_modified_at are nullable
		pub := now.AddDate(0, 0, -(30 + n%700))
		c.Published = &pub
		mod := pub.Add(time.Duration(24*(1+n%20)) * time.Hour)
		if mod.After(now) {
			mod = now.Add(-time.Hour)
		}
		c.Modified = &mod
	}
	switch k {
	case 3:
		c.Description = MaxText(4000)
	case 9:
		c.Description = ""
	case 14, 15, 16, 17, 18:
		c.Description = EdgeText(k, 1000)
	default:
		c.Description = fmt.Sprintf("Synthetic weakness in example product %d: a remote attacker on a reachable example.com service can trigger the flaw (%s severity). Fixed in 2.%d.%d.", n%97, sev, n%9, n%5)
	}
	// Score by severity band; none is 0.0, critical reaches 10.0.
	base := map[string]float64{wordNone: 0, critLow: 2.1, critMedium: 5.4, critHigh: 7.6, modCritical: 9.3}[sev]
	score := base + float64(n%6)/10
	switch {
	case k == 5:
		score, sev = 10.0, modCritical
	case sev == wordNone:
		score = 0.0
	case sev == critLow && score >= 4:
		score = 3.9
	case sev == critMedium && score >= 7:
		score = 6.9
	case sev == critHigh && score >= 9:
		score = 8.9
	case score > 10:
		score = 10
	}
	if k != 13 && k != 11 { // no score before analysis, and none for a rejected id
		c.CVSS = ptr(score)
		ver := []string{cvssV31, cvssV31, "4.0", "3.0", "2.0"}[n%5]
		c.CVSSVersion = ptr(ver)
		vec := cveVectors[ver]
		if k == 7 { // 200 characters, the cap
			vec = Truncate(vec+strings.Repeat("/E:H/RL:O/RC:C", 20), 200)
		}
		c.Vector = ptr(vec)
	}
	if k != 13 {
		c.Severity = ptr(sev)
	}
	switch k % 6 {
	case 0: // none
	case 1:
		c.CWEs = []string{cweIDs[n%len(cweIDs)]}
	default:
		for i := 0; i < 1+k%4; i++ {
			c.CWEs = append(c.CWEs, cweIDs[(n+i*5)%len(cweIDs)])
		}
	}
	c.CWEs = dedupeStrings(c.CWEs)

	// KEV: every third id, plus every critical one that is not rejected.
	if k != 11 && (n%3 == 0 || sev == modCritical) {
		added := now.AddDate(0, 0, -(7 + n%300))
		kev := &kevSpec{
			Vendor:      fmt.Sprintf("Example Vendor %d", n%12),
			Product:     fmt.Sprintf("Example Product %d", n%97),
			Name:        fmt.Sprintf("Example Product %d remote code execution", n%97),
			Description: fmt.Sprintf("Example Product %d allows a remote attacker to run code; exploitation is reported against example.org hosts.", n%97),
			Added:       added,
			CWEs:        c.CWEs,
		}
		if n%4 != 3 {
			kev.Due = ptr(added.AddDate(0, 0, 21))
		}
		switch n % 3 {
		case 0:
			kev.Ransomware = ptr("Known")
		case 1:
			kev.Ransomware = ptr("Unknown")
		}
		if n%2 == 0 {
			kev.Notes = ptr("Apply the vendor update. See https://example.com/advisories/" + id)
		}
		switch k {
		case 21: // maximum-width text
			kev.Vendor = Truncate(MaxText(255), 255)
			kev.Product = Truncate(MaxText(255), 255)
			kev.Name = EdgeText(0, 600)
			kev.Description = MaxText(3000)
			kev.Notes = ptr(MaxText(3000))
		case 24:
			kev.Vendor, kev.Product = EdgeText(2, 255), EdgeText(3, 255)
		}
		c.KEV = kev
	}

	// EPSS: all ids, 0.000000 and 1.000000 included.
	c.EPSS = float64(n%1000) / 1000
	switch k {
	case 1:
		c.EPSS = 1.0
	case 2:
		c.EPSS = 0.0
	case 4:
		c.EPSS = 0.000001
	}
	if c.KEV != nil && c.EPSS < 0.5 {
		c.EPSS += 0.4 // exploited ids score high
	}
	if n%10 != 4 { // model_version is nullable
		c.EPSSModel = ptr("v2025.03.14")
	}
	if n%2 == 0 || c.KEV != nil {
		for d := 1; d <= 4; d++ {
			day := now.AddDate(0, 0, -d).Truncate(24 * time.Hour)
			pt := epssPoint{Date: day, Score: clamp01(c.EPSS - float64(d)*0.01)}
			if n%11 != 0 { // percentile is nullable
				pt.Percentile = ptr(clamp01(pt.Score*0.9 + 0.05))
			}
			c.History = append(c.History, pt)
		}
	}

	// Aliases: GHSA for every other id, OSV-style for every fifth.
	if n%2 == 0 {
		c.Aliases = append(c.Aliases, aliasSpec{ID: ghsaID(id), Source: "ghsa", Version: int64(1 + n%3)})
	}
	if n%5 == 0 {
		c.Aliases = append(c.Aliases, aliasSpec{ID: fmt.Sprintf("PYSEC-2099-%d", n), Source: srcOSV, Version: 1})
	}
	if k == 6 { // longest alias (64 characters)
		c.Aliases = append(c.Aliases, aliasSpec{ID: "SEEDFULL-" + strings.Repeat("A", 55), Source: srcOSV, Version: 9})
	}
	return c
}

func clamp01(f float64) float64 {
	switch {
	case f < 0:
		return 0
	case f > 1:
		return 1
	}
	return float64(int(f*1e6+0.5)) / 1e6
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// catalogBlockIDs are the ids the catalog always creates.
func catalogBlockIDs() []string {
	ids := make([]string, 0, catalogCVECount)
	for i := 0; i < catalogCVECount; i++ {
		ids = append(ids, fmt.Sprintf("%s%05d", catalogCVEYear, catalogCVEBase+i))
	}
	return ids
}

// isReservedCVE reports whether id lies in the reserved 2099 range.
func isReservedCVE(id string) bool {
	return strings.HasPrefix(id, catalogCVEYear) && numericSuffix(id) > 0
}

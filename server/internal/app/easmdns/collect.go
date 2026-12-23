package easmdns

import (
	"context"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Collector gathers the DNS answers the checks read, for one domain and
// names under it. The error means nothing was collected; what DNS answered,
// failures included, is in the output.
type Collector interface {
	Collect(ctx context.Context, tenantID shared.ID, in dnsposture.Input) (dnsposture.Output, error)
}

// Direct collects through the platform's own resolver.
type Direct struct {
	DNS dnsposture.Asker
}

// Collect implements Collector.
func (d Direct) Collect(ctx context.Context, _ shared.ID, in dnsposture.Input) (dnsposture.Output, error) {
	return dnsposture.Collect(ctx, d.DNS, in, dnsposture.Options{})
}

// job is what one collection covers: the due targets of one domain.
type job struct {
	domain  string // "" when nothing can be asked about the targets
	targets []Target
}

func (j job) input(set dnsposture.Set) dnsposture.Input {
	in := dnsposture.Input{Domain: j.domain, Sets: []dnsposture.Set{set}}
	for _, t := range j.targets {
		in.Names = append(in.Names, askedName(t.Name))
	}
	return in
}

// jobsOf groups targets by domain in the order they are due, at most
// dnsposture.MaxNames in each. A domain's first due name places all of them.
func jobsOf(targets []Target, set dnsposture.Set) []job {
	var jobs []job
	open := map[string]int{}
	for _, t := range targets {
		d := askedDomain(t.Name)
		if _, err := dnsposture.CheckInput((job{domain: d, targets: []Target{t}}).input(set)); err != nil ||
			(set == dnsposture.SetEmail && d != t.Name) { // the check skips a name below a registered domain
			d = ""
		}
		i, ok := open[d]
		if !ok || len(jobs[i].targets) >= dnsposture.MaxNames {
			i = len(jobs)
			jobs, open[d] = append(jobs, job{domain: d}), i
		}
		jobs[i].targets = append(jobs[i].targets, t)
	}
	return jobs
}

// wildcardLabel stands for the "*" of a wildcard record: DNS answers a name
// that does not exist from the record.
const wildcardLabel = "openctem-wildcard-check"

// askedName is the host name asked for a target's name.
func askedName(name string) string {
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		return wildcardLabel + "." + rest
	}
	return name
}

// askedDomain is the registered domain name belongs to, "" for a public
// suffix. Only the suffixes of registries count: one of a hosting provider
// is a domain that provider registered. A last label no registry has
// ("corp.internal") counts as one, so internal names are checked too.
func askedDomain(name string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for rest := name; ; {
		suffix, icann := publicsuffix.PublicSuffix(rest)
		if icann || !strings.Contains(suffix, ".") {
			below, ok := strings.CutSuffix(name, "."+suffix)
			if !ok {
				return ""
			}
			return below[strings.LastIndex(below, ".")+1:] + "." + suffix
		}
		_, rest, _ = strings.Cut(suffix, ".") // the suffix of the private suffix
	}
}

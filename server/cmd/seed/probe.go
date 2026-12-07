package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Probe signs in as the volume tenant's owner and times every parameterless
// read (GET) of the contract plus a few heavy list queries, so slow pages
// show up at production-like row counts. Results: api-latency.jsonl and the
// slowest calls in the log.
func (s *Seeder) Probe(ctx context.Context) error {
	if err := s.EnsureTenants(ctx); err != nil {
		return err
	}
	const owner = "owner.volume@seedfull.example.com"
	c, _, err := s.login(ctx, owner, s.state[s.O.VolumeSlug])
	if err != nil {
		return fmt.Errorf("volume owner sign-in: %w", err)
	}
	c.Step = "probe"
	s.owner = c
	raw, err := s.fetchSpec(ctx)
	if err != nil {
		return err
	}
	spec, err := ParseSpec(raw)
	if err != nil {
		return err
	}
	paths := []string{
		"/findings?per_page=50", "/findings?per_page=50&sort=-severity", "/findings?per_page=50&status=new&severity=critical",
		"/findings?per_page=50&search=seedfull", "/findings/stats", "/assets?per_page=50", "/assets?per_page=50&search=seedfull",
		"/assets/stats", "/dashboard", "/audit-logs?per_page=50",
	}
	for p, m := range spec.Paths {
		if _, ok := m["get"]; ok && !strings.Contains(strings.ReplaceAll(p, "{tenant}", ""), "{") && !reOpDenied.MatchString(p) {
			paths = append(paths, strings.ReplaceAll(p, "{tenant}", s.O.VolumeSlug))
		}
	}
	sort.Strings(paths)
	type hit struct {
		Path   string  `json:"path"`
		Status int     `json:"status"`
		Ms     float64 `json:"ms"`
	}
	var hits []hit
	for _, p := range paths {
		start := time.Now()
		status := http.StatusOK
		var out json.RawMessage
		if err := c.Do(ctx, http.MethodGet, p, nil, &out, true, nil); err != nil {
			status = -1
			var ae *APIError
			if asAPIError(err, &ae) {
				status = ae.Status
			}
		}
		hits = append(hits, hit{p, status, float64(time.Since(start).Microseconds()) / 1000})
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Ms > hits[j].Ms })
	f, err := os.OpenFile(filepath.Join(s.O.StateDir, "api-latency.jsonl"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	for i, h := range hits {
		b, _ := json.Marshal(h)
		_, _ = f.Write(append(b, '\n'))
		if i < 25 {
			s.logf("probe %8.0f ms %d %s", h.Ms, h.Status, h.Path)
		}
	}
	return nil
}

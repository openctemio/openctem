package scope

import (
	"context"
	"fmt"
	"testing"
	"time"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A large scan against a long exclusion list: 10,000 targets, 200 URL
// exclusions. One pass must stay well under a second.
func BenchmarkURLExclusions(b *testing.B) {
	now := time.Now()
	var active []*scopedom.Exclusion
	for i := range 200 {
		p := []string{"https://shop%d.example.com/admin/*", "*://old%d.example.com/*", "https://app%d.example.com/admin", "https://app%d.example.com"}[i%4]
		active = append(active, scopedom.ReconstituteExclusion(shared.NewID(), shared.NewID(), scopedom.ExclusionTypeURL,
			fmt.Sprintf(p, i), "test", scopedom.StatusActive, nil, "approver", &now, "requester", now, now))
	}
	s := newFilterService(&fakeExclusionRepo{active: active})
	ctx, tenant := context.Background(), shared.NewID()
	for name, form := range map[string]string{"hosts": "host%d.example.com", "urls": "https://host%d.example.com/login"} {
		targets := make([]string, 10000)
		candidates := make([]ExclusionCandidate, len(targets))
		for i := range targets {
			targets[i] = fmt.Sprintf(form, i)
			candidates[i] = ExclusionCandidate{ID: shared.NewID(), Values: []string{targets[i]}}
		}
		b.Run("run targets/"+name, func(b *testing.B) {
			for range b.N {
				if _, err := s.ExcludedTargets(ctx, tenant.String(), candidates); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("web targets/"+name, func(b *testing.B) {
			for range b.N {
				if _, err := s.WebTargets(ctx, tenant, "nuclei", targets); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

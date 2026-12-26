package scopeauth

import (
	"context"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type withoutProgramsKey struct{}

// WithoutPrograms returns a context in which Load leaves out the entries of
// these programs. It is for an answer to a person who may not know that the
// programs exist (a scope check): their target is then answered like one that
// nothing covers, in every check behind the answer. It only narrows.
func WithoutPrograms(ctx context.Context, programs []shared.ID) context.Context {
	if len(programs) == 0 {
		return ctx
	}
	out := make(map[shared.ID]bool, len(programs))
	for _, id := range programs {
		out[id] = true
	}
	return context.WithValue(ctx, withoutProgramsKey{}, out)
}

func listedEntries(ctx context.Context, targets []*scopedom.Target) []*scopedom.Target {
	left, _ := ctx.Value(withoutProgramsKey{}).(map[shared.ID]bool)
	if len(left) == 0 {
		return targets
	}
	out := make([]*scopedom.Target, 0, len(targets))
	for _, t := range targets {
		if t != nil && t.ProgramID() != nil && left[*t.ProgramID()] {
			continue
		}
		out = append(out, t)
	}
	return out
}

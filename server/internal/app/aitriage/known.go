package aitriage

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// What an analysis is told beside the finding's own fields
// (docs/specs/ai-reachability-facts.md).

// recorded is what scanners recorded, and how much of it there is when none may be
// sent.
type recorded struct {
	QuestionEvidence
	// count is nil when something is sent, or when it cannot be told.
	count *int
}

// known is what the platform knows about the finding.
type known struct {
	asset      *aibundle.Asset
	ransomware bool
	recorded   recorded
	// hidden is where the leaked secrets of the finding's files are.
	hidden codeview.Hidden
}

func knownOf(in aibundle.Input, rec recorded) known {
	return known{asset: in.Asset, ransomware: in.Ransomware, recorded: rec, hidden: in.Hidden}
}

// sendable are the texts that may go with this finding under the ceiling.
func (r recorded) sendable(f *vulnerability.Finding, ceiling aipolicy.Class) []aiquestion.Text {
	if carriesSecret(f) {
		return nil
	}
	var out []aiquestion.Text
	for _, t := range r.Texts {
		if strings.TrimSpace(t.Text) != "" && aipolicy.Allowed(t.Field, ceiling) {
			out = append(out, t)
		}
	}
	return out
}

// readRecorded reads what may be sent. When that fails, none of it is sent and the
// prompt says that there may be some: the analysis is not lost.
func (s *AITriageService) readRecorded(ctx context.Context, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection) recorded {
	e, err := s.readEvidence(ctx, f, ceiling, conn)
	if err != nil {
		s.logger.Warn("AI triage: evidence not read, asked without it", "error", logger.SanitizeError(err), "finding_id", f.ID().String())
		return recorded{}
	}
	out := recorded{QuestionEvidence: e}
	if len(out.sendable(f, ceiling)) == 0 && e.Recorded != nil {
		if n, err := e.Recorded(ctx); err == nil {
			out.count = &n
		}
	}
	return out
}

// writeEvidence writes what may be sent, masked and fenced, and returns the
// platform's own notes about what is not there, and whether a text gives orders.
func writeEvidence(b *strings.Builder, fence aiprompt.Fence, f *vulnerability.Finding, ceiling aipolicy.Class, m *aimask.Masker,
	rec recorded, allow func(aipolicy.Field) bool) (notes []string, orders bool) {
	texts := rec.sendable(f, ceiling)
	if len(texts) == 0 {
		return []string{aievidence.NoneSent(rec.count, ceiling)}, false
	}
	b.WriteString("\n## Recorded evidence\n")
	orders = rec.Suspicious
	for _, t := range texts {
		if !allow(t.Field) {
			continue
		}
		part := ""
		if t.Cut {
			part = ", a part of it"
		}
		block, hit := fence.Wrap("\n" + aievidence.MaskPart(m, t.Field, t.Text) + "\n")
		orders = orders || hit
		fmt.Fprintf(b, "- **%s%s**: %s\n", t.Field, part, block)
	}
	notes = slices.Clone(rec.Notes)
	var leftOut []aipolicy.Field
	for field := range maps.Keys(rec.Missing) {
		if rec.Missing[field] == string(aievidence.ReasonClass) {
			leftOut = append(leftOut, field)
		}
	}
	if line := aievidence.LeftOut(leftOut); line != "" {
		notes = append(notes, line)
	}
	return notes, orders
}

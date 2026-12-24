package aitriage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// countedEvidence counts how often the stored records of a finding are read and
// cleaned.
type countedEvidence struct {
	fakeEvidence
	reads int
}

func (c *countedEvidence) ForQuestion(ctx context.Context, f *vulnerability.Finding, conn tenant.AIConnection, ceiling aipolicy.Class, hosts []string) (QuestionEvidence, error) {
	c.reads++
	return c.fakeEvidence.ForQuestion(ctx, f, conn, ceiling, hosts)
}

// What was recorded is large: one question reads it once. The masker does not read
// it (TestMaskerInput_ReadsNoRecords in tenantai).
func TestCheckQuestion_ReadsTheRecordsOnce(t *testing.T) {
	ev, masking := &countedEvidence{fakeEvidence: webEvidence(true)}, &fakeMaskingInputs{policy: aimask.FullPolicy(), org: maskOrg}
	r := newQuestionRig(t, vulnerability.SeverityMedium, &scripted{says: []string{says("likely_false_positive", notThere)}}, ev)
	r.svc.SetMaskingInputs(masking)

	_, err := r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{r.f.ID()})
	require.NoError(t, err)
	t.Logf("to describe: %d reads of the records, %d inputs of the masker", ev.reads, len(masking.tenants))
	require.Equal(t, 1, ev.reads)
	require.Len(t, masking.tenants, 1)
	require.NoError(t, r.ask(t))
	t.Logf("and to ask: %d and %d", ev.reads, len(masking.tenants))
	require.Equal(t, 2, ev.reads)
	require.Len(t, masking.tenants, 2)
}

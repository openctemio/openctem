package aicheck

import (
	"testing"

	"github.com/stretchr/testify/require"

	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
)

func TestPart(t *testing.T) {
	rows := []aicheckdom.GroupFinding{
		{Reason: "a", Severity: "critical", Waiting: true},
		{Reason: "a", Severity: "critical"},
		{Reason: "b", Severity: "low", Exploited: true, Waiting: true},
		{Reason: "b", Severity: "low", Waiting: true},
	}
	require.Len(t, Part{}.of(rows), 4)
	require.Len(t, Part{Reason: "b"}.of(rows), 2)
	require.Equal(t, []aicheckdom.GroupFinding{rows[0], rows[2]}, Part{OneByOne: true}.of(rows))
	require.Equal(t, []aicheckdom.GroupFinding{rows[2]}, Part{Reason: "b", OneByOne: true}.of(rows))
}

package aiquestion

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/aimask"
)

// The version is stored with each answer. When this fails, the question reads
// differently from now on: raise Version, and put the new hash here.
func TestVersion_FollowsTheText(t *testing.T) {
	in := input(t)
	m, err := aimask.New(make([]byte, aimask.KeySize), aimask.FullPolicy())
	require.NoError(t, err)
	in.Masker = m
	q, err := New(in)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"1": "HASH"}, map[string]string{Version: q.Hash()})
}

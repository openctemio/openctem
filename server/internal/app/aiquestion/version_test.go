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
	require.Equal(t, map[string]string{"1": "5abe3ccc026493890cd24888f474e9d9d04c3fe62551a05e862f5b8901ff2ec4"}, map[string]string{Version: q.Hash()})
}

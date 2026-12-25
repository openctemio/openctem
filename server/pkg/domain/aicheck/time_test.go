package aicheck

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The time left is measured, never guessed.
func TestTimeLeft(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ended := func(n int, over time.Duration) Ended { return Ended{N: n, First: at, Last: at.Add(over)} }
	many, few := ended(61, time.Hour), ended(9, time.Minute)
	for name, tc := range map[string]struct {
		s     Speed
		want  int64
		basis string
	}{
		"the last hour":               {Speed{Left: 540, Hour: many, Trial: ended(50, 50*time.Second)}, 540 * 60, "last_hour"},
		"too few in the last hour":    {Speed{Left: 100, Hour: few, Trial: ended(51, 500*time.Second)}, 1000, "trial"},
		"before the trial":            {Speed{Left: 10, Earlier: ended(11, 100*time.Second)}, 100, "earlier_check"},
		"less than a second for each": {Speed{Left: 1, Hour: ended(101, time.Second)}, 1, "last_hour"},
	} {
		t.Run(name, func(t *testing.T) {
			got, basis := tc.s.TimeLeft()
			require.Equal(t, tc.basis, basis)
			require.NotNil(t, got)
			require.Equal(t, tc.want, *got)
		})
	}
	for name, s := range map[string]Speed{
		"nothing measured": {Left: 5}, "too few": {Left: 5, Hour: few, Trial: few, Earlier: few}, "nothing left": {Hour: many}, "all at one moment": {Left: 5, Hour: ended(20, 0)},
	} {
		got, basis := s.TimeLeft()
		require.Nil(t, got, name)
		require.Empty(t, basis, name)
	}
}

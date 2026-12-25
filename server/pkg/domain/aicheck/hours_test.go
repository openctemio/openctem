package aicheck

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHours(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Berlin")
	require.NoError(t, err)
	at := func(day, h, m int) time.Time { return time.Date(2027, 3, day, h, m, 0, 0, loc) }
	night := Hours{From: 19 * 60, To: 7 * 60, Zone: loc}
	for _, tc := range []struct {
		now  time.Time
		open bool
	}{
		{at(10, 18, 59), false}, {at(10, 19, 0), true}, {at(10, 23, 59), true}, {at(11, 0, 0), true},
		{at(11, 6, 59), true}, {at(11, 7, 0), false}, {at(11, 7, 1), false},
		// The clocks go forward on 28 March at 02:00.
		{at(28, 6, 59), true}, {at(28, 7, 0), false}, {at(28, 19, 0), true},
	} {
		require.Equal(t, tc.open, night.Open(tc.now), tc.now.String())
		require.Equal(t, tc.open, night.Open(tc.now.UTC()), "the zone of the organization counts")
	}
	require.True(t, Hours{}.Open(at(10, 12, 0)), "without hours it runs day and night")
	day := Hours{From: 9 * 60, To: 17 * 60, Zone: loc}
	require.True(t, day.Open(at(10, 9, 0)))
	require.False(t, day.Open(at(10, 17, 0)))
	require.True(t, night.Next(at(28, 7, 1)).Equal(at(28, 19, 0)))
	require.True(t, night.Next(at(27, 20, 0)).Equal(at(27, 20, 0)), "open now")

	require.Error(t, Hours{From: 60, To: 60, Zone: loc}.Valid())
	require.Error(t, Hours{From: -1, To: 60, Zone: loc}.Valid())
	require.Error(t, Hours{From: 1, To: 1441, Zone: loc}.Valid())
	require.Error(t, Hours{From: 1, To: 60}.Valid(), "no zone")
	require.NoError(t, Hours{}.Valid())
	require.NoError(t, night.Valid())
}

package software

import (
	"testing"
	"time"
)

func TestListTime(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct{ stated, want time.Time }{
		"past":                 {now.AddDate(0, -3, 0), now.AddDate(0, -3, 0)},
		"now":                  {now, now},
		"clock a little ahead": {now.Add(5 * time.Minute), now},
		"in the future":        {now.Add(5*time.Minute + time.Second), time.Time{}},
		"none":                 {time.Time{}, time.Time{}},
		"epoch":                {time.Unix(0, 0), time.Time{}},
		"last second of 1999":  {time.Date(1999, 12, 31, 23, 59, 59, 0, time.UTC), time.Time{}},
		"first second of 2000": {time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		if got := ListTime(c.stated, now); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

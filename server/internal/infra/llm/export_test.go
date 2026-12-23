package llm

import "time"

// MemoryPlacesAt is NewMemoryPlaces with a clock.
func MemoryPlacesAt(now func() time.Time) PlaceStore { return newMemoryPlaces(now) }

// Limited is a provider with an own minute limit that is used up.
func Limited(p Provider) Provider {
	l := newRPMLimiter(1)
	l.Allow()
	return newRateLimitedProvider(p, l, 1, time.Millisecond)
}

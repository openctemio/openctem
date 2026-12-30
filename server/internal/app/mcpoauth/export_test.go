package mcpoauth

import (
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// SetClock replaces the service clock in tests.
func SetClock(s *Service, now func() time.Time) { s.now = now }

// NewFetcherWithClient is the server's fetcher with another way out.
func NewFetcherWithClient(c *http.Client, now func() time.Time) MetadataFetcher {
	return newMetadataFetcherWithClient(c, now)
}

// SetShipped replaces the copies of the release.
func SetShipped(s *Service, copies ...*mcpoauth.Client) {
	s.shipped = map[string]*mcpoauth.Client{}
	for _, c := range copies {
		s.shipped[c.ClientID] = c
	}
}

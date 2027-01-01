package integration

// Testing a ticketing connection again after its service did not answer
// (docs/specs/jira-connection-test.md).

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/apierror"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	// The gap before a connection is tested again doubles from
	// connectionRetryFirst to connectionRetryMax.
	connectionRetryFirst = time.Minute
	connectionRetryMax   = time.Hour
	// connectionRetryClaim is how long a claimed test may take before another
	// replica takes the connection over.
	connectionRetryClaim = 5 * time.Minute
	connectionTestLimit  = 45 * time.Second
	// metaConnectionRetries counts the tests without an answer in a row.
	metaConnectionRetries = "connection_retries"
)

// unansweredCodes are the failures that say nothing about the login: the
// service did not answer, answered 5xx, asked to wait, or the network did
// not let the platform reach it.
var unansweredCodes = []apierror.Code{
	apierror.CodeIntegrationUnreachable, apierror.CodeIntegrationUpstreamError, apierror.CodeIntegrationRateLimited,
	apierror.CodeIntegrationNetworkRefused,
}

// ConnectionRetryStore lists and claims connections due for another test.
type ConnectionRetryStore interface {
	// ListConnectionRetries returns connections of every organization whose
	// next test is due.
	ListConnectionRetries(ctx context.Context, now time.Time, limit int) ([]*integrationdom.Integration, error)
	ClaimSyncDue(ctx context.Context, tenantID, id shared.ID, expected *time.Time, next time.Time) (bool, error)
	// RecordConnectionCheck stores the outcome of a test, but only while the
	// row still holds the claim (the time given to ClaimSyncDue). A save of a
	// new login and another replica's claim both set another time (false).
	RecordConnectionCheck(ctx context.Context, i *integrationdom.Integration, claimed time.Time, retries int) (bool, error)
}

// SetConnectionRetryStore turns on testing again after no answer.
func (s *IntegrationService) SetConnectionRetryStore(store ConnectionRetryStore) {
	s.connRetries = store
}

func connectionRetryGap(retries int) time.Duration {
	d := connectionRetryFirst
	for i := 0; i < retries && d < connectionRetryMax; i++ {
		d *= 2
	}
	return min(d, connectionRetryMax)
}

// recordNoAnswer records a test without an answer and when the next one is;
// false when err is an answer, or nothing would test it again.
func (s *IntegrationService) recordNoAnswer(intg *integrationdom.Integration, err error, retries int, now time.Time) bool {
	f := ClassifyConnFailure(err)
	if s.connRetries == nil || !slices.Contains(unansweredCodes, f.Code) {
		return false
	}
	next := now.Add(connectionRetryGap(retries))
	s.logger.Warn("ticketing connection did not answer, it is tested again",
		"tenant_id", intg.TenantID().String(), "integration_id", intg.ID().String(), "code", string(f.Code), "next", next, "error", err)
	intg.SetUnanswered(string(f.Code), f.Message, next)
	return true
}

func connectionRetries(i *integrationdom.Integration) int {
	switch n := i.Metadata()[metaConnectionRetries].(type) {
	case float64: // read from the database
		return int(n)
	case int:
		return n
	}
	return 0
}

func setConnectionRetries(i *integrationdom.Integration, n int) {
	meta := maps.Clone(i.Metadata())
	if n == 0 {
		if _, ok := meta[metaConnectionRetries]; !ok {
			return
		}
		delete(meta, metaConnectionRetries)
	} else {
		if meta == nil {
			meta = map[string]any{}
		}
		meta[metaConnectionRetries] = n
	}
	i.SetMetadata(meta)
}

// RetryTicketingConnections tests the due connections again and returns how
// many it tested. A refused login ends the retries; so does a good one.
func (s *IntegrationService) RetryTicketingConnections(ctx context.Context, now time.Time) (int, error) {
	if s.connRetries == nil || s.ticketingTester == nil {
		return 0, nil
	}
	due, err := s.connRetries.ListConnectionRetries(ctx, now, 20)
	if err != nil {
		return 0, err
	}
	tested := 0
	var errs []error
	for _, i := range due {
		if ctx.Err() != nil {
			break
		}
		// From now, not from the start of the batch; to the microsecond, as the
		// database stores it.
		claimed := time.Now().Add(connectionRetryClaim).Truncate(time.Microsecond)
		won, err := s.connRetries.ClaimSyncDue(ctx, i.TenantID(), i.ID(), i.NextSyncAt(), claimed)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !won {
			continue
		}
		tested++
		retries := connectionRetries(i) + 1
		tctx, cancel := context.WithTimeout(ctx, connectionTestLimit)
		s.recordTicketingTest(tctx, i, retries, now)
		cancel()
		if !i.AwaitsAnswer() {
			retries = 0
		}
		setConnectionRetries(i, retries)
		if _, err := s.connRetries.RecordConnectionCheck(ctx, i, claimed, retries); err != nil {
			errs = append(errs, err)
		}
	}
	return tested, errors.Join(errs...)
}

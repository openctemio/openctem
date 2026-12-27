package sensor

import (
	"context"
	"testing"

	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type recordingForgetter struct {
	calls   []shared.ID
	private []shared.ID
}

func (f *recordingForgetter) ForgetPrivateRefusalsOf(_ context.Context, tenantID, _ shared.ID) (int64, error) {
	f.private = append(f.private, tenantID)
	return 1, nil
}

func (f *recordingForgetter) ForgetRefusalsOf(_ context.Context, tenantID, _ shared.ID, _ string) (int64, error) {
	f.calls = append(f.calls, tenantID)
	return 1, nil
}

// A change of the reported local policy (state, digest or kill switch)
// offers the sensor what it refused again, in its own tenant only; an
// unchanged report and a platform sensor change nothing.
func TestLocalPolicyChanged(t *testing.T) {
	tenant := shared.NewID()
	d1 := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	d2 := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	stored := &sensordom.LocalPolicyReport{State: sensordom.LocalPolicyEnforced, Digest: d1}
	for name, tc := range map[string]struct {
		tenantID *shared.ID
		prev     *sensordom.LocalPolicyReport
		next     *sensordom.LocalPolicyReport
		want     int
	}{
		"digest changed":       {&tenant, stored, &sensordom.LocalPolicyReport{State: sensordom.LocalPolicyEnforced, Digest: d2}, 1},
		"policy removed":       {&tenant, stored, &sensordom.LocalPolicyReport{State: sensordom.LocalPolicyAbsent}, 1},
		"kill switch released": {&tenant, &sensordom.LocalPolicyReport{State: sensordom.LocalPolicyEnforced, Digest: d1, KillSwitch: true}, stored, 1},
		"first report":         {&tenant, nil, stored, 1},
		"unchanged":            {&tenant, stored, &sensordom.LocalPolicyReport{State: sensordom.LocalPolicyEnforced, Digest: d1}, 0},
		"platform sensor":      {nil, stored, &sensordom.LocalPolicyReport{State: sensordom.LocalPolicyEnforced, Digest: d2}, 0},
		"no report":            {&tenant, stored, nil, 0},
	} {
		f := &recordingForgetter{}
		s := &SensorService{refusalForgetter: f, logger: logger.NewNop()}
		s.localPolicyChanged(context.Background(), &sensordom.Sensor{ID: shared.NewID(), TenantID: tc.tenantID, LocalPolicy: tc.prev}, tc.next)
		if len(f.calls) != tc.want {
			t.Errorf("%s: %d calls, want %d", name, len(f.calls), tc.want)
		}
		for _, got := range f.calls {
			if got != tenant {
				t.Errorf("%s: forgot in tenant %s, want the sensor's own", name, got)
			}
		}
	}
}

// The host's private-network switch lifts only the refusals made for it,
// and only when it opens.
func TestLocalPolicyChanged_PrivateNetworks(t *testing.T) {
	tenant := shared.NewID()
	yes, no := true, false
	report := func(allow *bool) *sensordom.LocalPolicyReport {
		return &sensordom.LocalPolicyReport{State: sensordom.LocalPolicyAbsent, AllowPrivate: allow}
	}
	for name, tc := range map[string]struct {
		tenantID   *shared.ID
		prev, next *bool
		want       int
	}{
		"opened":              {&tenant, &no, &yes, 1},
		"first reported open": {&tenant, nil, &yes, 1},
		"closed":              {&tenant, &yes, &no, 0},
		"still open":          {&tenant, &yes, &yes, 0},
		"still closed":        {&tenant, &no, &no, 0},
		"platform sensor":     {nil, &no, &yes, 0},
	} {
		f := &recordingForgetter{}
		s := &SensorService{refusalForgetter: f, logger: logger.NewNop()}
		s.localPolicyChanged(context.Background(), &sensordom.Sensor{ID: shared.NewID(), TenantID: tc.tenantID, LocalPolicy: report(tc.prev)}, report(tc.next))
		if len(f.private) != tc.want || len(f.calls) != 0 {
			t.Errorf("%s: %d private and %d general calls, want %d and 0", name, len(f.private), len(f.calls), tc.want)
		}
	}
}

// A report that says nothing about private networks (a slim heartbeat of
// another SDK, a manifest) takes nothing back: the stored answers stay, so the
// next full report is not "the host allows them now" once more and does not
// hand refused jobs back until they run out of attempts.
func TestLocalPolicyChanged_ReportsThatSayNothingAboutPrivateNetworks(t *testing.T) {
	tenant := shared.NewID()
	yes, no := true, false
	digest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	for name, state := range map[string]sensordom.LocalPolicyReport{
		"no local policy": {State: sensordom.LocalPolicyAbsent},
		"a local policy":  {State: sensordom.LocalPolicyEnforced, Digest: digest},
	} {
		full, silent, withSummary, closed := state, state, state, state
		full.AllowPrivate, full.AllowPrivateFile = &yes, true
		withSummary.Summary = &sensordom.LocalPolicySummary{}
		closed.AllowPrivate, closed.AllowPrivateFile = &no, true
		f := &recordingForgetter{}
		s := &SensorService{refusalForgetter: f, logger: logger.NewNop()}
		a := &sensordom.Sensor{ID: shared.NewID(), TenantID: &tenant, LocalPolicy: &closed}
		for i, step := range []sensordom.LocalPolicyReport{full, silent, full, withSummary, full, silent, silent, full} {
			next := sensordom.MergeLocalPolicyReport(a.LocalPolicy, sensordom.SanitizeLocalPolicyReport(&step))
			s.localPolicyChanged(t.Context(), a, next)
			a.LocalPolicy = next
			if !next.PrivateAllowed() || !next.AllowPrivateFile {
				t.Errorf("%s, report %d: allow_private %t, allow_private_file %t; want both kept", name, i, next.PrivateAllowed(), next.AllowPrivateFile)
			}
		}
		if len(f.private) != 1 || len(f.calls) != 0 {
			t.Errorf("%s: refused jobs handed back %d times (and %d times in general), want once", name, len(f.private), len(f.calls))
		}
	}
}

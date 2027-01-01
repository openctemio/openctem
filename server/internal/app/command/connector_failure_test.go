package command

import (
	"context"
	"strings"
	"testing"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// What a connector says about a failed job reaches the organization (the
// job and the integration's sync error). A transport error there tells open
// ports from closed ones and what a name resolves to, so the platform keeps
// a fixed code and sentence instead.
func TestFail_ConnectorErrorTextsAreFixed(t *testing.T) {
	const ip = "10.20.30.40"
	sync := commanddom.CommandTypeConnectorSync
	scan := commanddom.CommandTypeConnectorScan
	cases := map[string]struct {
		typ       commanddom.CommandType
		raw, code string
	}{
		"closed port":   {sync, `tenable.sc sync of "a": tenable.sc request failed: dial tcp ` + ip + `:443: connect: connection refused`, "unreachable"},
		"filtered port": {sync, `tenable.sc request failed: dial tcp ` + ip + `:443: i/o timeout`, "timeout"},
		"no name":       {sync, `tenable.sc request failed: dial tcp: lookup sc.internal: no such host`, "name_not_found"},
		"blocked":       {sync, "tenable.sc address is loopback, link-local, metadata, multicast or unspecified: " + ip, "address_refused"},
		"certificate":   {sync, "tenable.sc TLS verification failed: x509: certificate is valid for other.internal, not " + ip, "certificate"},
		"keys":          {sync, "tenable.sc rejected the API keys: invalid key from " + ip, "keys_refused"},
		"no keys":       {sync, "the platform did not deliver this integration's Tenable.sc API keys (" + ip + ")", "keys_missing"},
		"not it":        {sync, "tenable.sc returned malformed JSON: " + ip, "not_tenable_sc"},
		"refused":       {sync, "tenable.sc connector refused the job: endpoint " + ip, "refused"},
		"outdated":      {sync, `tenable.sc connector refused the job: unknown include "x"`, "connector_outdated"},
		"anything else": {sync, "panic near " + ip, "sync_failed"},
		"scan, port":    {scan, `tenable.sc scan on "a": tenable.sc request failed: dial tcp ` + ip + `:443: connect: connection refused`, "unreachable"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := failedText(t, tc.typ, tc.raw)
			if !strings.HasPrefix(got, tc.code+": ") {
				t.Fatalf("stored %q, want code %s", got, tc.code)
			}
			for _, secret := range []string{ip, "sc.internal", "other.internal", "panic"} {
				if strings.Contains(got, secret) {
					t.Fatalf("stored %q holds %q", got, secret)
				}
			}
		})
	}

	// A connection that breaks while the answer is read names both ends.
	for _, raw := range []string{
		"tenable.sc read: read tcp 172.18.0.5:51234->" + ip + ":443: read: connection reset by peer",
		"giving up after 5 attempts: write tcp 172.18.0.5:51234->" + ip + ":443: write: broken pipe",
	} {
		for _, typ := range []commanddom.CommandType{sync, scan} {
			if got := failedText(t, typ, raw); !strings.HasPrefix(got, "unreachable: ") || strings.Contains(got, ip) {
				t.Fatalf("%s stored %q", typ, got)
			}
		}
	}

	// A scan keeps what coverage acts on beside the fixed text.
	lost := "tenable.sc request failed: dial tcp " + ip + ":443: connect: connection refused"
	for _, part := range []string{
		"LICENCE_CAPACITY", //nolint:misspell // the connector's wire code
		"IMPORT_BLOCKED",
		"scan_result_id=7",
		"purge_unverified",
		"tenable.sc connector refused the job",
		`after purging 3 address(es) of the previous batch from "rotation"`,
	} {
		got := failedText(t, scan, part+" (status unavailable: "+lost+")")
		if !strings.Contains(got, part) || !strings.Contains(got, "unreachable: ") || strings.Contains(got, ip) {
			t.Fatalf("stored %q, want %q and no address", got, part)
		}
	}

	// The platform reads these to stop asking an old connector for features,
	// and to take a blocked import up again.
	if got := failedText(t, sync, `tenable.sc connector refused the job: unknown field "y"`); !strings.Contains(got, "refused the job") ||
		!strings.Contains(got, "unknown field") {
		t.Fatalf("stored %q loses the outdated-connector marks", got)
	}
	blocked := "IMPORT_BLOCKED: tenable.sc did not import the scan result (scan_result_id=7)"
	if got := failedText(t, scan, blocked); got != blocked {
		t.Fatalf("stored %q, want the scan text kept", got)
	}
	// Other jobs keep their text.
	if got := failedText(t, commanddom.CommandTypeScan, "dial tcp "+ip+": connection refused"); !strings.Contains(got, ip) {
		t.Fatalf("stored %q: a scan job's text changed", got)
	}
}

func failedText(t *testing.T, typ commanddom.CommandType, raw string) string {
	t.Helper()
	cmd, sensor := runningStopScan(t)
	cmd.Type = typ
	repo := &stopRepo{cmd: cmd}
	out, err := NewService(repo, logger.NewNop()).Fail(context.Background(), FailInput{TenantID: cmd.TenantID.String(),
		SensorID: sensor.String(), CommandID: cmd.ID.String(), ErrorMessage: raw})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != commanddom.CommandStatusFailed {
		t.Fatalf("status %s", out.Status)
	}
	return out.ErrorMessage
}

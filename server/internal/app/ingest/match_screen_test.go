package ingest

import (
	"context"
	"testing"

	"github.com/openctemio/ctis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The fixtures follow the shapes of real false positives of a status-only
// nuclei check (HEAD 200, GET 403 on a fixed path): the stored GET answer
// was an edge protection's challenge, not the application. Hosts are
// example.com; bodies are short stand-ins with the same markers.

func httpEvidence(status int, body string, headers ...string) ctis.EvidenceItem {
	resp := &ctis.EvidenceResponse{Status: status, Body: body}
	for i := 0; i+1 < len(headers); i += 2 {
		resp.Headers = append(resp.Headers, ctis.EvidenceHeader{Name: headers[i], Value: headers[i+1]})
	}
	return ctis.EvidenceItem{Kind: "http_exchange", HTTP: &ctis.EvidenceHTTP{
		Request:  &ctis.EvidenceRequest{Method: "GET", URL: "https://app.example.com/web-console/ServerInfo.jsp"},
		Response: resp,
	}}
}

func scannerReport() *ctis.Report {
	return &ctis.Report{Metadata: ctis.ReportMetadata{ID: "r1", Channel: ctis.ChannelScanner}, Tool: &ctis.Tool{Name: "nuclei"}}
}

const (
	cfChallengeBody = `<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>Enable JavaScript and cookies to continue<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></body></html>`
	vercelBody      = `<!DOCTYPE html><html><head><title>Vercel Security Checkpoint</title></head><body>We're verifying your browser</body></html>`
	// An origin's own 403 page served through the edge, with the edge's
	// script injected: not a challenge.
	originForbiddenBody = `<!DOCTYPE html><html><head><title>Forbidden</title></head><body>403 Forbidden<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></body></html>`
)

func TestScreenMatch(t *testing.T) {
	tests := []struct {
		name    string
		report  *ctis.Report
		finding ctis.Finding
		want    []string
	}{
		{
			name: "edge challenge by header",
			finding: ctis.Finding{Tags: []string{"cve", "jboss"}, EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, cfChallengeBody, "Server", "cloudflare", "Cf-Ray", "0-EXA", "Cf-Mitigated", "challenge"),
			}},
			want: []string{vulnerability.HoldEdgeBlockPage},
		},
		{
			name: "edge challenge page without the header",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, cfChallengeBody, "Server", "cloudflare"),
			}},
			want: []string{vulnerability.HoldEdgeBlockPage},
		},
		{
			name: "vercel challenge by header",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, vercelBody, "Server", "Vercel", "X-Vercel-Id", "fra1::abcd", "X-Vercel-Mitigated", "challenge"),
			}},
			want: []string{vulnerability.HoldEdgeBlockPage},
		},
		{
			name: "vercel checkpoint page without the header",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, vercelBody, "Server", "Vercel"),
			}},
			want: []string{vulnerability.HoldEdgeBlockPage},
		},
		{
			name: "vercel firewall deny",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, "Forbidden", "Server", "Vercel", "X-Vercel-Mitigated", "deny"),
			}},
			want: []string{vulnerability.HoldEdgeBlockPage},
		},
		{
			name: "vercel fronted real content is not held",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(200, "<title>Shop</title>", "Server", "Vercel", "X-Vercel-Id", "fra1::abcd"),
			}},
		},
		{
			name: "checkpoint page with Retry-After",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, vercelBody, "Server", "Vercel", "X-Vercel-Mitigated", "challenge", "Retry-After", "0"),
			}},
			want: []string{vulnerability.HoldEdgeBlockPage, vulnerability.HoldThrottledResponse},
		},
		{
			name:    "429",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{httpEvidence(429, "slow down")}},
			want:    []string{vulnerability.HoldThrottledResponse},
		},
		{
			name: "time-based check",
			finding: ctis.Finding{Tags: []string{"sqli", "Time-Based"}, EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(200, "ok"),
			}},
			want: []string{vulnerability.HoldTimingBased},
		},
		{
			name: "edge detection check matching the edge is its finding",
			finding: ctis.Finding{Tags: []string{"waf", "tech"}, EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, cfChallengeBody, "Cf-Mitigated", "challenge"),
			}},
		},
		{
			name: "origin's own 403 page through the edge is not an edge page, and still only a refusal",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, originForbiddenBody, "Server", "cloudflare", "Cf-Ray", "0-EXA"),
			}},
			want: []string{vulnerability.HoldRefusedResponse},
		},
		{
			name:    "clean application answer",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{httpEvidence(200, "<title>JBoss Management Console</title>")}},
		},
		{
			name:    "no HTTP evidence",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{{Kind: "curl"}}},
		},
		{
			name:   "a person's report is never screened",
			report: &ctis.Report{Metadata: ctis.ReportMetadata{Channel: ctis.ChannelManual}},
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{
				httpEvidence(403, cfChallengeBody, "Cf-Mitigated", "challenge"),
			}},
		},
		{
			name: "binary body is not read for page markers",
			finding: ctis.Finding{EvidenceItems: []ctis.EvidenceItem{func() ctis.EvidenceItem {
				e := httpEvidence(403, "PHRpdGxlPkp1c3QgYSBtb21lbnQ8L3RpdGxlPg==")
				e.HTTP.Response.BodyEncoding = ctis.BodyEncodingBase64
				return e
			}()}},
			want: []string{vulnerability.HoldRefusedResponse},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tt.report
			if r == nil {
				r = scannerReport()
			}
			got := screenMatch(r, &tt.finding)
			assert.Equal(t, tt.want, got.Reasons)
			assert.False(t, got.InvalidProducerHold)
		})
	}
}

func TestScreenMatch_ProducerHold(t *testing.T) {
	f := ctis.Finding{EvidenceItems: []ctis.EvidenceItem{httpEvidence(200, "ok")}}
	require.NoError(t, f.SetVerificationHold(ctis.VerificationHold{Reasons: []string{ctis.HoldSoft404}, Status: 200}))
	got := screenMatch(scannerReport(), &f)
	assert.Equal(t, []string{vulnerability.HoldSoft404}, got.Reasons)

	// The producer's reasons and the platform's merge, in the format's order.
	f2 := ctis.Finding{EvidenceItems: []ctis.EvidenceItem{httpEvidence(403, cfChallengeBody, "Cf-Mitigated", "challenge")}}
	require.NoError(t, f2.SetVerificationHold(ctis.VerificationHold{Reasons: []string{ctis.HoldOOBWeak}}))
	assert.Equal(t, []string{vulnerability.HoldEdgeBlockPage, vulnerability.HoldOOBWeak}, screenMatch(scannerReport(), &f2).Reasons)
}

func TestScreenMatch_InvalidProducerHoldIgnored(t *testing.T) {
	f := ctis.Finding{EvidenceItems: []ctis.EvidenceItem{httpEvidence(403, cfChallengeBody, "Cf-Mitigated", "challenge")}}
	f.Extensions.Set(ctis.OpenCTEMNamespace, ctis.VerificationHoldKey, map[string]any{"reasons": []any{"made_up"}})
	got := screenMatch(scannerReport(), &f)
	assert.True(t, got.InvalidProducerHold)
	// The platform's own screen still applies.
	assert.Equal(t, []string{vulnerability.HoldEdgeBlockPage}, got.Reasons)
}

// A status-only nuclei match on an edge challenge is built held, so it
// sends no created event and stays out of scores and SLA, and it keeps its
// evidence.
func TestBuildFinding_HoldsMatchOnEdgeChallenge(t *testing.T) {
	p := NewFindingProcessor(&stubFindingRepository{}, nil, stubAssetRepoGetByID{}, logger.NewNop())
	assetID := shared.NewID()
	cf := &ctis.Finding{
		ID: "f1", Type: ctis.FindingTypeVulnerability, Title: "JBoss console verb tampering",
		Severity: ctis.SeverityCritical, RuleID: "CVE-2010-0738", Tags: []string{"cve", "jboss", "kev"},
		EvidenceItems: []ctis.EvidenceItem{
			httpEvidence(403, cfChallengeBody, "Server", "cloudflare", "Cf-Mitigated", "challenge"),
		},
	}
	report := scannerReport()
	fp, base := generateFindingFingerprint(assetID, cf, report.Tool)
	f, err := p.buildFinding(context.Background(), shared.NewID(), assetID, nil, shared.NewID(), report, cf, fp, base, nil)
	require.NoError(t, err)
	assert.True(t, f.IsHeld())
	assert.Equal(t, []string{vulnerability.HoldEdgeBlockPage}, f.HoldReasons())
	assert.Empty(t, withoutHeld([]*vulnerability.Finding{f}), "a held finding sends no created event")
	assert.Len(t, screenHeld([]*vulnerability.Finding{f}), 1)

	clean := *cf
	clean.EvidenceItems = []ctis.EvidenceItem{httpEvidence(200, "<title>JBoss JMX Console</title>")}
	f2, err := p.buildFinding(context.Background(), shared.NewID(), assetID, nil, shared.NewID(), report, &clean, fp, base, nil)
	require.NoError(t, err)
	assert.False(t, f2.IsHeld(), "a match on the application's own answer is not held")
}

func TestNoticeScreenHeld(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "nuclei", vulnerability.SeverityCritical, "m")
	require.NoError(t, err)
	f.Hold(vulnerability.HoldEdgeBlockPage)
	run, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "nuclei", vulnerability.SeverityCritical, "m")
	require.NoError(t, err)
	run.Hold(vulnerability.HoldTargetThrottled)

	var got []vulnerability.HeldFinding
	ctx := context.WithValue(context.Background(), screenNoticeKey{}, screenNotice(func(_ context.Context, _ shared.ID, held []vulnerability.HeldFinding) {
		got = held
	}))
	noticeScreenHeld(ctx, shared.NewID(), []*vulnerability.Finding{f, run})
	require.Len(t, got, 1, "a throttled run's hold is announced by the run, not the screen")
	assert.Equal(t, f.ID(), got[0].ID)

	// Outside a command nothing is sent and nothing panics.
	noticeScreenHeld(context.Background(), shared.NewID(), []*vulnerability.Finding{f})
}

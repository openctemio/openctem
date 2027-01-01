package ingest

import (
	"encoding/base64"
	"slices"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The products a finding's responses may state: only this asset's own
// answer, never what the request carried, never a block page or an error.
func TestResponseProducts_Guards(t *testing.T) {
	const (
		page   = "https://www.example.com/feed/"
		banner = "PHP/7.4.33"
		html   = `<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>`
	)
	php := responseProduct{name: "PHP", version: "7.4.33"}
	wp := responseProduct{name: "WordPress", version: "6.4.2"}
	header := func(name, value string) ctis.EvidenceHeader { return ctis.EvidenceHeader{Name: name, Value: value} }
	powered := []ctis.EvidenceHeader{header("X-Powered-By", banner)}

	cases := []struct {
		name string
		req  ctis.EvidenceRequest
		resp ctis.EvidenceResponse
		want []responseProduct
	}{
		{name: "header", resp: ctis.EvidenceResponse{Status: 200, Headers: powered}, want: []responseProduct{php}},
		{name: "header of a 404", resp: ctis.EvidenceResponse{Status: 404, Headers: powered}, want: []responseProduct{php}},
		{name: "default port is the same origin", req: ctis.EvidenceRequest{URL: "https://www.example.com:443/x"},
			resp: ctis.EvidenceResponse{Status: 200, Headers: powered}, want: []responseProduct{php}},
		{name: "generator", resp: ctis.EvidenceResponse{Status: 200, Body: html,
			Headers: []ctis.EvidenceHeader{header("Content-Type", "text/html")}}, want: []responseProduct{wp}},
		{name: "generator in base64", resp: ctis.EvidenceResponse{Status: 200,
			Body: base64.StdEncoding.EncodeToString([]byte(html)), BodyEncoding: ctis.BodyEncodingBase64},
			want: []responseProduct{wp}},
		{name: "generator of a 404", resp: ctis.EvidenceResponse{Status: 404, Body: html}},
		{name: "generator in a binary body", resp: ctis.EvidenceResponse{Status: 200, Body: html,
			Headers: []ctis.EvidenceHeader{header("Content-Type", "image/png")}}},
		{name: "a header value without a version", resp: ctis.EvidenceResponse{Status: 200,
			Headers: []ctis.EvidenceHeader{header("Server", "nginx")}}},
		{name: "server error", resp: ctis.EvidenceResponse{Status: 500, Headers: powered}},
		{name: "unavailable", resp: ctis.EvidenceResponse{Status: 503, Headers: powered}},
		{name: "rate limited", resp: ctis.EvidenceResponse{Status: 429, Headers: powered}},
		{name: "block page", resp: ctis.EvidenceResponse{Status: 403,
			Headers: []ctis.EvidenceHeader{header("Server", "cloudflare"), header("Cf-Mitigated", "challenge"), header("X-Powered-By", banner)}}},
		{name: "another host", req: ctis.EvidenceRequest{URL: "https://other.example.com/"},
			resp: ctis.EvidenceResponse{Status: 200, Headers: powered}},
		{name: "another port", req: ctis.EvidenceRequest{URL: "https://www.example.com:8443/"},
			resp: ctis.EvidenceResponse{Status: 200, Headers: powered}},
		{name: "another scheme", req: ctis.EvidenceRequest{URL: "http://www.example.com/"},
			resp: ctis.EvidenceResponse{Status: 200, Headers: powered}},
		{name: "the request carried the header", req: ctis.EvidenceRequest{URL: page,
			Headers: []ctis.EvidenceHeader{header("X-Powered-By", "x")}},
			resp: ctis.EvidenceResponse{Status: 200, Headers: powered}},
		{name: "the request carried the version in its URL", req: ctis.EvidenceRequest{URL: page + "?q=PHP%2F7.4.33"},
			resp: ctis.EvidenceResponse{Status: 200, Headers: powered}},
		{name: "the request carried the version in its body", req: ctis.EvidenceRequest{Method: "POST", URL: page,
			Body: base64.StdEncoding.EncodeToString([]byte("a=7.4.33")), BodyEncoding: ctis.BodyEncodingBase64},
			resp: ctis.EvidenceResponse{Status: 200, Headers: powered}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.req.URL == "" {
				c.req.URL = page
			}
			id := shared.NewID()
			report := &ctis.Report{
				Assets: []ctis.Asset{{ID: "a", Type: ctis.AssetTypeWebOrigin, Value: "https://www.example.com"}},
				Findings: []ctis.Finding{{AssetRef: "a", EvidenceItems: []ctis.EvidenceItem{{
					Kind: "http_exchange", Version: 1, HTTP: &ctis.EvidenceHTTP{Request: &c.req, Response: &c.resp},
				}}}},
			}
			got := responseProducts(report, &alterScope{all: true}, map[string]shared.ID{"a": id})["a"]
			if !slices.Equal(got, c.want) {
				t.Fatalf("products = %+v, want %+v", got, c.want)
			}
		})
	}
}

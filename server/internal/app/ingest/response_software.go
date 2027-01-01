package ingest

// Software a finding's own HTTP responses name (docs/architecture/
// asset-technologies.md, "Software seen in finding responses"): a version
// the asset already has is seen again, and restored when it had been ended,
// because a response of that asset still states it. Nothing new is ever
// recorded: the response text comes from the scanned system, so it may only
// confirm what the inventory already holds.

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/ctis/v2"
	"golang.org/x/net/html"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// maxResponsesPerAsset bounds the responses read for one asset.
	maxResponsesPerAsset = 200
	// maxResponseBodyRead bounds the body bytes searched for a generator.
	maxResponseBodyRead = 64 << 10

	generatorName = "generator"
	metaNameAttr  = "name"
)

// softwareHeaders are the response headers that state server software.
var softwareHeaders = []string{"Server", "X-Powered-By"}

// responseProduct is one product and version a response states.
type responseProduct struct{ name, version string }

// withResponseSoftware returns the report with the technologies its
// findings' responses state, limited to the versions their asset already
// has, and the assets where one of those had been ended. The report itself
// is not changed; it is returned as it is when nothing applies.
func (s *Service) withResponseSoftware(ctx context.Context, tenantID shared.ID, scope *alterScope,
	src attributeSource, report *ctis.Report, assetMap map[string]shared.ID,
) (*ctis.Report, []shared.ID) {
	if s.software == nil || report == nil || len(report.Findings) == 0 || src.kind != asset.SourceKindScan ||
		report.Metadata.Channel == ctis.ChannelManual {
		return report, nil
	}
	found := responseProducts(report, scope, assetMap)
	if len(found) == 0 {
		return report, nil
	}
	ids := make([]shared.ID, 0, len(found))
	for i := range report.Assets {
		if id := assetMap[report.Assets[i].ID]; len(found[report.Assets[i].ID]) > 0 && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	known, err := s.software.repo.KnownVersions(ctx, tenantID, ids)
	if err != nil {
		s.logger.Warn("software of finding responses not recorded", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return report, nil
	}
	tool := src.name
	if report.Tool != nil && report.Tool.Name != "" {
		tool = report.Tool.Name
	}
	observedAt := reportObservedAt(report, time.Now())

	out := *report
	out.Assets = slices.Clone(report.Assets)
	var restored []shared.ID
	for i := range out.Assets {
		a := &out.Assets[i]
		products := found[a.ID]
		if len(products) == 0 {
			continue
		}
		// A probe that read the page states the whole set: adding to a
		// report that stated no technology would turn silence into a list
		// that ends every other one.
		if _, stated := technologiesOf(a); !stated && toolIn(tool, techFingerprintTools) && pageRead(a) {
			continue
		}
		id := assetMap[a.ID]
		have := map[string]bool{}
		for _, t := range a.Technologies {
			have[assettech.Key(t.Name)] = true
		}
		added := slices.Clip(a.Technologies)
		for _, p := range products {
			key := assettech.Key(p.name)
			if have[key] {
				continue
			}
			ended, ok := knownVersion(known, id, p, observedAt)
			if !ok {
				continue
			}
			have[key] = true
			added = append(added, ctis.Technology{Name: p.name, Version: p.version})
			if ended && !slices.Contains(restored, id) {
				restored = append(restored, id)
			}
		}
		a.Technologies = added
	}
	return &out, restored
}

// knownVersion reports whether the asset already has exactly this product
// and version, and whether that link had been ended. A report older than the
// end of a link does not restore it.
func knownVersion(known []software.KnownVersion, assetID shared.ID, p responseProduct, observedAt time.Time) (ended, ok bool) {
	parsed, valid := software.Parse(software.Observation{Name: p.name, Version: p.version, Source: software.SourceTechnology})
	if !valid || parsed.Version.Raw == "" {
		return false, false
	}
	for _, k := range known {
		if k.AssetID != assetID || k.Raw != parsed.Version.Raw || k.Qualifier != parsed.Version.Qualifier ||
			!slices.Contains(k.Names, parsed.Identity.Name) {
			continue
		}
		if k.GoneAt.IsZero() {
			return false, true
		}
		return true, observedAt.After(k.GoneAt)
	}
	return false, false
}

// responseProducts reads, per report asset ref, the products the responses
// of that asset's findings state.
func responseProducts(report *ctis.Report, scope *alterScope, assetMap map[string]shared.ID) map[string][]responseProduct {
	origins := map[string]string{}
	for i := range report.Assets {
		a := &report.Assets[i]
		if id, ok := assetMap[a.ID]; ok && !id.IsZero() && scope.allowedAsset(id) {
			if o := originOf(a.Value); o != "" {
				origins[a.ID] = o
			}
		}
	}
	out := map[string][]responseProduct{}
	read := map[string]int{}
	for i := range report.Findings {
		f := &report.Findings[i]
		origin := origins[f.AssetRef]
		if origin == "" {
			continue
		}
		// A response the platform holds for verification (block page,
		// throttling) says nothing about the application.
		if m := screenMatch(report, f); len(m.Reasons) > 0 || m.InvalidProducerHold {
			continue
		}
		for j := range f.EvidenceItems {
			h := f.EvidenceItems[j].HTTP
			if h == nil || h.Request == nil || h.Response == nil || read[f.AssetRef] >= maxResponsesPerAsset {
				continue
			}
			if st := h.Response.Status; st >= http.StatusInternalServerError || st == http.StatusTooManyRequests {
				continue
			}
			// Another host or port is another system's answer.
			if originOf(h.Request.URL) != origin {
				continue
			}
			read[f.AssetRef]++
			for _, p := range productsOfExchange(h.Request, h.Response) {
				if !slices.Contains(out[f.AssetRef], p) {
					out[f.AssetRef] = append(out[f.AssetRef], p)
				}
			}
		}
	}
	return out
}

// productsOfExchange is what one response states. A value the request itself
// carried is dropped: a system that echoes the request would otherwise let
// the payload of a check write the inventory.
func productsOfExchange(req *ctis.EvidenceRequest, resp *ctis.EvidenceResponse) []responseProduct {
	sent := requestText(req)
	var out []responseProduct
	add := func(header, value string) {
		for _, b := range software.ParseBanner(value) {
			if b.Version == "" {
				continue
			}
			version, _ := software.SplitVersion(b.Version)
			if version == "" || strings.Contains(sent, header) || strings.Contains(sent, strings.ToLower(version)) {
				continue
			}
			out = append(out, responseProduct{name: b.Name, version: b.Version})
		}
	}
	for _, h := range resp.Headers {
		for _, name := range softwareHeaders {
			if strings.EqualFold(h.Name, name) {
				add(strings.ToLower(name), h.Value)
			}
		}
	}
	if resp.Status >= http.StatusOK && resp.Status < http.StatusMultipleChoices {
		for _, v := range generators(resp) {
			add(generatorName, v)
		}
	}
	return out
}

// requestText is the request as sent, lower-cased: its URL, headers and
// body, the URL also unescaped.
func requestText(req *ctis.EvidenceRequest) string {
	var b strings.Builder
	b.WriteString(req.URL)
	if u, err := url.QueryUnescape(req.URL); err == nil {
		b.WriteByte('\n')
		b.WriteString(u)
	}
	for _, h := range req.Headers {
		b.WriteByte('\n')
		b.WriteString(h.Name)
		b.WriteString(": ")
		b.WriteString(h.Value)
	}
	b.WriteByte('\n')
	b.Write(evidenceBody(req.Body, req.BodyEncoding))
	return strings.ToLower(b.String())
}

// evidenceBody is the body as bytes; one that does not decode is empty.
func evidenceBody(body, enc string) []byte {
	if enc != ctis.BodyEncodingBase64 {
		return []byte(body)
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil
	}
	return raw
}

// generators is the content of the generator meta tags of a text response.
func generators(resp *ctis.EvidenceResponse) []string {
	for _, h := range resp.Headers {
		if strings.EqualFold(h.Name, "Content-Type") {
			if t := strings.ToLower(h.Value); !strings.HasPrefix(t, "text/") && !strings.Contains(t, "html") {
				return nil
			}
		}
	}
	body := evidenceBody(resp.Body, resp.BodyEncoding)
	if len(body) > maxResponseBodyRead {
		body = body[:maxResponseBodyRead]
	} else if !utf8.Valid(body) {
		return nil
	}
	var out []string
	z := html.NewTokenizer(bytes.NewReader(body))
	for len(out) < 8 {
		switch z.Next() {
		case html.ErrorToken:
			return out
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data != "meta" {
				continue
			}
			var name, content string
			for _, at := range t.Attr {
				switch at.Key {
				case metaNameAttr:
					name = at.Val
				case "content":
					content = at.Val
				}
			}
			if strings.EqualFold(name, generatorName) {
				out = append(out, content)
			}
		}
	}
	return out
}

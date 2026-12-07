package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"time"
)

// Findings through the API: every source and severity, every lifecycle
// status (approvals, false positive, risk acceptance, duplicates), comments,
// assignment, severity overrides, tags, retests, and file imports through the
// ingest worker.

func init() {
	apiSteps = append(apiSteps,
		Step{Order: 30, Name: "findings-every-source", Run: stepFindings},
		Step{Order: 32, Name: "findings-import", Run: stepFindingImports},
		Step{Order: 35, Name: "finding-lifecycle", Run: stepFindingLifecycle},
	)
}

// findingSources are the sources the API accepts (pkg/domain/vulnerability).
var findingSources = []string{
	"sast", "dast", "sca", "secret", "iac", "container", "cspm", "easm", "va", "rasp", "waf", "siem",
	"manual", "pentest", "bug_bounty", "red_team", "external", "threat_intel", "vendor", "sarif", "sca_tool", modAPI,
}

var severities = []string{"critical", "high", "medium", "low", "info"}

func (s *Seeder) assetIDs(ctx context.Context) []string {
	if ids := s.idsOf(tblAssets); len(ids) > 0 {
		return ids
	}
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := s.owner.Do(ctx, http.MethodGet, "/assets?per_page=100", nil, &out, false, nil); err == nil {
		for _, a := range out.Data {
			s.remember(tblAssets, a.ID)
		}
	}
	return s.idsOf(tblAssets)
}

func (s *Seeder) findingIDs(ctx context.Context) []string {
	if ids := s.idsOf(tblFindings); len(ids) > 0 {
		return ids
	}
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := s.owner.Do(ctx, http.MethodGet, "/findings?per_page=100", nil, &out, false, nil); err == nil {
		for _, f := range out.Data {
			s.remember(tblFindings, f.ID)
		}
	}
	return s.idsOf(tblFindings)
}

func (s *Seeder) memberIDs(ctx context.Context) []string {
	if ids := s.idsOf(tblUsers); len(ids) > 0 {
		return ids
	}
	var out struct {
		Data []struct {
			UserID string `json:"user_id"`
			Role   string `json:"role"`
		} `json:"data"`
	}
	// owners and admins see every asset; a member sees only its data scope,
	// so only they can take any finding
	if err := s.owner.Do(ctx, http.MethodGet, "/tenants/"+s.O.TenantSlug+"/members?per_page=100", nil, &out, false, nil); err == nil {
		for _, m := range out.Data {
			if m.Role == "owner" || m.Role == roleAdmin {
				s.remember(tblUsers, m.UserID)
			}
		}
	}
	return s.idsOf(tblUsers)
}

// findingBody is one manual finding; full fills every optional field.
func findingBody(asset, source, severity string, i int, full bool) M {
	b := M{"asset_id": asset, "source": source, kSeverity: severity, "tool_name": "seedfull-" + source,
		"message": fmt.Sprintf("Seedfull %s finding %d", source, i)}
	if !full {
		return b
	}
	b["message"] = EdgeText(i, 1900) + fmt.Sprintf(" #%d", i)
	if i%7 == 0 {
		b["message"] = MaxText(2000)
	}
	b["tool_version"] = fmt.Sprintf("1.%d.0", i)
	b["rule_id"] = fmt.Sprintf("SEEDFULL-%s-%03d", strings.ToUpper(source), i)
	b["file_path"] = fmt.Sprintf("src/seedfull/module_%d/handler.go", i)
	b["start_line"], b["end_line"], b["start_column"], b["end_column"] = 10+i, 12+i, 1, 80
	b["snippet"] = "func handler(w http.ResponseWriter, r *http.Request) {\n\tq := \"SELECT * FROM t WHERE id = '\" + r.URL.Query().Get(\"id\") + \"'\"\n\tw.Write([]byte(\"<script>alert(1)</script>\"))\n}"
	if source == "bug_bounty" {
		b["bounty_report"] = M{"intake": seedWord, "ref": fmt.Sprintf("SF-%d", i), "title": EdgeText(i, 200)}
	}
	return b
}

func stepFindings(ctx context.Context, s *Seeder) (int, error) {
	assets := s.assetIDs(ctx)
	if len(assets) == 0 {
		return 0, fmt.Errorf("no assets")
	}
	n, i := 0, 0
	for _, src := range findingSources {
		for _, full := range []bool{false, true} {
			for k := 0; k < 3; k++ {
				i++
				sev := severities[(i+k)%len(severities)]
				var out M
				if err := s.owner.Do(ctx, http.MethodPost, "/findings", findingBody(assets[i%len(assets)], src, sev, i, full), &out, false, nil); err == nil {
					n++
					s.remember(tblFindings, idOf(out))
				}
			}
		}
	}
	return n, nil
}

// defectDojoReport builds a Generic Findings JSON report of n findings.
func defectDojoReport(n, seed int) []byte {
	fs := make([]M, 0, n)
	for i := 0; i < n; i++ {
		f := M{
			"title":                  fmt.Sprintf("Seedfull imported finding %d: %s", seed+i, Truncate(EdgeText(i, 0), 60)),
			kSeverity:                []string{"Critical", "High", "Medium", "Low", "Info"}[i%5],
			kDescription:             EdgeText(i+1, 0) + "\n\n" + MaxText(300),
			"mitigation":             "Upgrade the component; see https://www.example.com/advisory",
			"impact":                 EdgeText(i+2, 200),
			"references":             "https://www.example.org/ref/" + fmt.Sprint(i),
			"cwe":                    79 + i%30,
			"file_path":              fmt.Sprintf("app/module%d/file.py", i%40),
			"line":                   i%400 + 1,
			"component_name":         fmt.Sprintf("seedfull-lib-%d", i%25),
			"component_version":      fmt.Sprintf("1.%d.%d", i%9, i%4),
			"unique_id_from_tool":    fmt.Sprintf("seedfull-%d-%d", seed, i),
			"vuln_id_from_tool":      fmt.Sprintf("SF-%d", i%50),
			"date":                   time.Now().UTC().AddDate(0, 0, -i%400).Format("2006-01-02"),
			"active":                 i%9 != 0,
			"verified":               i%3 == 0,
			"false_p":                i%17 == 0,
			"duplicate":              false,
			"endpoints":              []M{{"host": Host("imp", i%30), "protocol": "https", "port": 443, "path": "/api/v1/items"}},
			"static_finding":         i%2 == 0,
			"dynamic_finding":        i%2 == 1,
			"cvssv3":                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			"steps_to_reproduce":     "1. Open https://app.example.com\n2. Send <script>",
			"severity_justification": "Synthetic",
		}
		if i%4 == 0 {
			f["cve"] = fmt.Sprintf("CVE-2099-%05d", 20000+i%100)
		}
		fs = append(fs, f)
	}
	b, _ := json.Marshal(M{"findings": fs})
	return b
}

// Upload sends one multipart file.
func (c *Client) Upload(ctx context.Context, path, field, filename string, content []byte, out any) error {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile(field, filename)
	if err != nil {
		return err
	}
	if _, err := part.Write(content); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+path, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("User-Agent", "openctem-seedfull/1")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if c.Log != nil {
			c.Log.Record(c.Step, http.MethodPost, path, resp.StatusCode, string(data), M{"file": filename})
		}
		return &APIError{Method: http.MethodPost, Path: path, Status: resp.StatusCode, Body: string(data)}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func stepFindingImports(ctx context.Context, s *Seeder) (int, error) {
	n := 0
	var out M
	if err := s.owner.Upload(ctx, "/findings/imports", "file", "seedfull-defectdojo.json", defectDojoReport(300, 0), &out); err == nil {
		n++
	}
	// CycloneDX SBOM with components and vulnerabilities
	if err := s.owner.Upload(ctx, "/findings/imports", "file", "seedfull-sbom.cdx.json", cycloneDX(), nil); err == nil {
		n++
	}
	return n, nil
}

func cycloneDX() []byte {
	comps := make([]M, 0, 30)
	vulns := make([]M, 0, 30)
	for i := 0; i < 30; i++ {
		ref := fmt.Sprintf("pkg:npm/seedfull-lib-%d@1.%d.0", i, i%5)
		comps = append(comps, M{kType: "library", "bom-ref": ref, kName: fmt.Sprintf("seedfull-lib-%d", i), kVersion: fmt.Sprintf("1.%d.0", i%5), "purl": ref,
			"licenses": []M{{"license": M{"id": []string{"MIT", "Apache-2.0", "GPL-3.0-only"}[i%3]}}}})
		vulns = append(vulns, M{"id": fmt.Sprintf("CVE-2099-%05d", 30000+i), "source": M{kName: seedWord},
			"ratings":    []M{{kSeverity: []string{"critical", "high", "medium", "low"}[i%4], "score": 9.8 - float64(i%9), kMethod: "CVSSv31"}},
			kDescription: EdgeText(i, 300), "affects": []M{{"ref": ref}}})
	}
	b, _ := json.Marshal(M{"bomFormat": "CycloneDX", "specVersion": "1.5", kVersion: 1,
		"metadata":   M{"component": M{kType: "application", kName: "seedfull-app", kVersion: "2.0.0"}},
		"components": comps, "vulnerabilities": vulns})
	return b
}

// lifecyclePaths are status paths from new, each walked on its own finding.
var lifecyclePaths = [][]string{
	{modConfirmed},
	{modConfirmed, modInProgress},
	{modConfirmed, modInProgress, modFixApplied},
	{modConfirmed, modInProgress, modFixApplied, "resolved"},
	{modConfirmed, "resolved:mitigated"},
	{modConfirmed, modInProgress, modConfirmed, modInProgress, modFixApplied, modInProgress},
	{"in_review"},
	{"draft"},
}

func moveBody(step string, i int) M {
	st, reason, _ := strings.Cut(step, ":")
	note := fmt.Sprintf("Seedfull move %d: %s", i, EdgeText(i, 300))
	b := M{kStatus: st, "resolution": note}
	if st == "resolved" {
		b["closure_reason"] = "fixed"
		if reason != "" {
			b["closure_reason"] = reason
		}
	}
	return b
}

func stepFindingLifecycle(ctx context.Context, s *Seeder) (int, error) {
	fids := s.findingIDs(ctx)
	if len(fids) < 20 {
		return 0, fmt.Errorf("only %d findings", len(fids))
	}
	members := s.memberIDs(ctx)
	n := 0
	ok := func(method, path string, body any) {
		if err := s.owner.Do(ctx, method, path, body, nil, false, nil); err == nil {
			n++
		}
	}
	for i, path := range lifecyclePaths {
		for _, step := range path {
			ok(http.MethodPatch, "/findings/"+fids[i]+"/status", moveBody(step, i))
		}
	}
	if a, b := s.sameAssetPair(ctx); a != "" {
		ok(http.MethodPost, "/findings/"+a+"/duplicates", M{"finding_id": b})
	}
	for i := 0; i < 15 && i < len(fids); i++ {
		f := fids[i]
		ok(http.MethodPost, "/findings/"+f+"/comments", M{"content": EdgeText(i, 0)})
		if i%3 == 0 {
			ok(http.MethodPost, "/findings/"+f+"/comments", M{"content": MaxText(5000), "is_internal": true})
		}
		if len(members) > 0 {
			ok(http.MethodPost, "/findings/"+f+"/assign", M{"user_id": members[i%len(members)]})
		}
		ok(http.MethodPatch, "/findings/"+f+"/severity", M{kSeverity: severities[(i+2)%len(severities)], modReason: "Analyst review: " + EdgeText(i, 300)})
		ok(http.MethodPut, "/findings/"+f+"/tags", M{"tags": []string{seedWord, "pci", Truncate(EdgeText(i, 0), 30)}})
		if i%4 == 0 {
			ok(http.MethodPost, "/findings/"+f+"/retests", M{})
		}
	}
	ok(http.MethodPatch, "/findings/"+fids[14]+"/severity", M{"restore": true, modReason: "Back to the reported severity"})
	ok(http.MethodPost, "/findings/bulk-dismissals", M{"finding_ids": fids[15:18], kStatus: "accepted", "closure_reason": "risk_accepted",
		"expires_at": time.Now().UTC().AddDate(0, 3, 0).Format(time.RFC3339), modNote: "Bulk risk acceptance (seedfull)", "idempotency_key": "seedfull-bulk-1"})
	ok(http.MethodPost, "/findings/bulk-dismissals", M{"finding_ids": fids[18:20], kStatus: "false_positive", "closure_reason": "test_or_example_code",
		modNote: "Example code only (seedfull)", "idempotency_key": "seedfull-bulk-2"})
	return n, nil
}

// sameAssetPair returns two open findings on one asset.
func (s *Seeder) sameAssetPair(ctx context.Context) (string, string) {
	var out struct {
		Data []struct {
			ID      string `json:"id"`
			AssetID string `json:"asset_id"`
		} `json:"data"`
	}
	if err := s.owner.Do(ctx, http.MethodGet, "/findings?per_page=100&status=new", nil, &out, false, nil); err != nil {
		return "", ""
	}
	seen := map[string]string{}
	for _, f := range out.Data {
		if prev, ok := seen[f.AssetID]; ok {
			return prev, f.ID
		}
		seen[f.AssetID] = f.ID
	}
	return "", ""
}

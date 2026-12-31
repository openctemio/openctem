package handler

// The asset and scope tools of the assistant's view
// (docs/specs/in-product-assistant.md, R1 and R18). An asset is several reads
// in one answer; its findings are the assistant's own list_findings, with that
// tool's permission, defaults and paging.

import (
	"context"
	"encoding/json"
	"slices"

	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The asset tools' names, and the asset id in their arguments and answers.
const (
	toolNameGetAsset     = "get_asset"
	toolNameSearchAssets = "search_assets"
	assetIDField         = "asset_id"
)

// sessionAssetTools are get_asset, search_assets and check_scope as the
// assistant has them.
func (h *MCPHandler) sessionAssetTools(findings mcpTool) []mcpTool {
	out := []mcpTool{
		{
			Name: toolNameGetAsset,
			Description: "One asset you can see, by asset_id or exact name. sections (default all): overview, findings (open " +
				"ones, most urgent first), coverage (last scans and gaps), ports, lineage (how it was found), changes. A " +
				"section you may not read says so." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"asset_id":{"type":"string","format":"uuid"},` +
				`"name":{"type":"string","description":"exact asset name, when the id is not known"},` +
				`"sections":{"type":"array","items":{"type":"string","enum":["overview","findings","coverage","ports","lineage","changes"]}}}}`),
			RequiredPerm: string(permission.AssetsRead),
			call: func(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
				return h.sessionGetAsset(ctx, tenantID, raw, findings)
			},
		},
		{
			Name: toolNameSearchAssets,
			Description: "Search the assets you can see: name or description text, an IP or CIDR, type, exposure, " +
				"criticality, internet_facing, owner_id, technology, and filter in the search box syntax for other fields " +
				"(domain, port, tag, last_seen). Riskiest first, paged. For the assets with a CVE use list_findings with cve." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"filter":{"type":"string","description":"` + mcpFilterHint + `, e.g. type=subdomain domain=example.com last_seen<7d"},` +
				`"query":{"type":"string","description":"name or description text, an IP address, or a CIDR"},` +
				`"type":{"type":"string","description":"comma list, e.g. domain,subdomain,ip_address,service,repository"},` +
				`"exposure":{"type":"string","description":"comma list of public|private|restricted|isolated|unknown"},` +
				`"criticality":{"type":"string","description":"comma list of critical|high|medium|low|none"},` +
				`"internet_facing":{"type":"boolean"},` +
				`"scope_status":{"type":"string","description":"comma list of in_scope|not_covered|excluded|internal"},` +
				`"owner_id":{"type":"string","description":"a user or group UUID"},` +
				`"technology":{"type":"string","description":"comma list of technology names"},` +
				assistantPaging + `}}`),
			RequiredPerm: string(permission.AssetsRead),
			call: func(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
				var a assetSearchArgs
				if err := parseToolArgs(raw, &a); err != nil {
					return nil, err
				}
				a.CVE = "" // not a parameter of this tool
				b, err := json.Marshal(a)
				if err != nil {
					return nil, err
				}
				return h.toolSearchAssets(ctx, tenantID, b)
			},
		},
	}
	if h.scopeTargets != nil && h.scopeRoots != nil {
		t := h.buildScopeTool()
		t.Module = moduledom.ModuleScopeConfig
		out = append(out, t)
	}
	return out
}

func (h *MCPHandler) sessionGetAsset(ctx context.Context, tenantID string, raw json.RawMessage, findings mcpTool) (any, error) {
	var a getAssetArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(a.Sections) == 0 {
		a.Sections = assetSections
	}
	withFindings := slices.Contains(a.Sections, assetSecFindings)
	rest := slices.DeleteFunc(slices.Clone(a.Sections), func(s string) bool { return s == assetSecFindings })
	only := len(rest) == 0
	if only {
		rest = []string{assetSecOverview} // resolves the asset in the person's scope
	}
	b, err := json.Marshal(getAssetArgs{AssetID: a.AssetID, Name: a.Name, Sections: rest})
	if err != nil {
		return nil, err
	}
	res, err := h.toolGetAsset(ctx, tenantID, b)
	if err != nil {
		return nil, err
	}
	out, _ := res.(map[string]any)
	parts, _ := out["untrusted_data"].(map[string]any)
	id, _ := out[assetIDField].(string)
	if id == "" || parts == nil {
		return res, nil // several assets have that name: the candidates
	}
	if only {
		delete(parts, assetSecOverview)
	}
	if withFindings {
		parts[assetSecFindings] = h.sessionAssetFindings(ctx, tenantID, id, findings, out)
	}
	return out, nil
}

// sessionAssetFindings is the asset's part of the findings list, behind that
// list's own gate. What its default leaves out is named beside the parts.
func (h *MCPHandler) sessionAssetFindings(ctx context.Context, tenantID, id string, findings mcpTool, meta map[string]any) any {
	if terr := h.toolGate(ctx, tenantID, &findings); terr != nil {
		return mcpSectionError{Error: terr.Code}
	}
	args, err := json.Marshal(map[string]any{assetIDField: id, argState: vulnerability.FindingLensOpen, neighborhoodLimitParam: mcpAssetTopFindings})
	if err != nil {
		return sectionError(err)
	}
	res, err := findings.call(ctx, tenantID, args)
	if err != nil {
		return sectionError(err)
	}
	list, _ := res.(map[string]any)
	if left, ok := list["left_out"]; ok {
		meta["left_out"] = left
	}
	if capped, ok := list["left_out_capped"]; ok {
		meta["left_out_capped"] = capped
	}
	rows, _ := list["untrusted_data"].(map[string]any)
	out := map[string]any{vulnerability.FindingLensOpen: list["total"], "top": rows["findings"], "more": list["has_more"]}
	noteCappedTotal(out, list["total_capped"] == true)
	return out
}

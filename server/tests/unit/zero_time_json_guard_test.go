package unit

// A time that was never set must not reach a client as a date. A Go zero
// time.Time marshals as "0001-01-01T00:00:00Z" and a page then shows
// "2025 years ago". Two rules hold this:
//
//  1. `omitempty` has no effect on a struct, so a non-pointer time.Time tagged
//     `omitempty` is always sent, zero included. Such a field is tagged
//     `omitzero` (or is a *time.Time). No exceptions.
//  2. A non-pointer time.Time in an HTTP handler type whose JSON name says the
//     moment may not have happened (last_*, next_*, *_until, expires_at,
//     ended_at, completed_at, ...) is tagged `omitzero`, is a *time.Time, or is
//     listed below. The list only shrinks: a new field fails, and so does a
//     listed field that no longer matches (remove it from the list).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var optionalTimeJSONName = regexp.MustCompile(
	`^(last|next)_|(_until|expires_at|ended_at|completed_at|finished_at|revoked_at|deleted_at|` +
		`resolved_at|closed_at|verified_at|approved_at|acknowledged_at)$`)

// optionalTimeFieldsBaseline: handler fields named like an optional moment
// that were a plain time.Time when this guard was added. The ones checked are
// filled on every row (a NOT NULL column, a value over existing rows such as a
// run's time, or the clock at issue). Review a field when it is touched: tag it
// omitzero or make it *time.Time if it can be unset, or keep it here if it
// cannot. The list only shrinks.
var optionalTimeFieldsBaseline = map[string]bool{
	"internal/infra/http/handler/admin_approval_handler.go:AdminApprovalResponse.ExpiresAt":                     true,
	"internal/infra/http/handler/admin_console_handler.go:AdminElevateResponse.ElevatedUntil":                   true,
	"internal/infra/http/handler/admin_organization_handler.go:AdminOwnerInvitationResponse.ExpiresAt":          true,
	"internal/infra/http/handler/admin_platform_user_handler.go:AdminPlatformUserResetLinkResponse.ExpiresAt":   true,
	"internal/infra/http/handler/admin_platform_user_handler.go:AdminPlatformUserSession.ExpiresAt":             true,
	"internal/infra/http/handler/admin_platform_user_handler.go:AdminPlatformUserSession.LastActivity":          true,
	"internal/infra/http/handler/admin_session_handler.go:AdminSessionResponse.ExpiresAt":                       true,
	"internal/infra/http/handler/admin_session_handler.go:AdminSessionResponse.LastSeenAt":                      true,
	"internal/infra/http/handler/admin_shared_sensor_handler.go:InstanceEnrollmentTokenResponse.ExpiresAt":      true,
	"internal/infra/http/handler/admin_support_handler.go:AdminSupportGrantResponse.ExpiresAt":                  true,
	"internal/infra/http/handler/admin_support_handler.go:AdminSupportSessionResponse.ExpiresAt":                true,
	"internal/infra/http/handler/asset_attribution_handler.go:AssetAttributionEvidence.LastObservedAt":          true,
	"internal/infra/http/handler/asset_handler.go:AssetResponse.LastSeen":                                       true,
	"internal/infra/http/handler/asset_identifier_handler.go:AssetIdentifierResponse.LastSeen":                  true,
	"internal/infra/http/handler/asset_name_addresses_handler.go:NameAddressItem.LastSeen":                      true,
	"internal/infra/http/handler/asset_name_addresses_handler.go:NameAddressSourceItem.LastSeen":                true,
	"internal/infra/http/handler/asset_software_handler.go:AssetSoftwareResponse.LastSeen":                      true,
	"internal/infra/http/handler/asset_technology_handler.go:AssetTechnologyResponse.LastSeen":                  true,
	"internal/infra/http/handler/attachment_handler.go:AttachmentSignedURLResponse.ExpiresAt":                   true,
	"internal/infra/http/handler/certificate_handler.go:CertificateResponse.LastSeen":                           true,
	"internal/infra/http/handler/ci_admin_handler.go:CIGateOverrideResponse.ExpiresAt":                          true,
	"internal/infra/http/handler/ci_new_repositories_handler.go:CINewProject.LastSeen":                          true,
	"internal/infra/http/handler/ci_pipeline_handler.go:CIPipelineBranchResponse.LastRunAt":                     true,
	"internal/infra/http/handler/ci_refusal_handler.go:CIUnverifiedRefusalResponse.LastSeen":                    true,
	"internal/infra/http/handler/ci_runner_handler.go:CIExchangeResponse.ExpiresAt":                             true,
	"internal/infra/http/handler/compliance_check_handler.go:ComplianceCheckBenchmarkResponse.LastCheckedAt":    true,
	"internal/infra/http/handler/compliance_check_handler.go:ComplianceCheckControlAssetResponse.LastChangedAt": true,
	"internal/infra/http/handler/compliance_check_handler.go:ComplianceCheckControlAssetResponse.LastCheckedAt": true,
	"internal/infra/http/handler/compliance_check_handler.go:ComplianceCheckControlResponse.LastCheckedAt":      true,
	"internal/infra/http/handler/compliance_check_handler.go:ComplianceCheckHistoryControl.LastCheckedAt":       true,
	"internal/infra/http/handler/exploration_story_handler.go:StoryReport.LastSeenAt":                           true,
	"internal/infra/http/handler/exposure_handler.go:ExposureResponse.LastSeenAt":                               true,
	"internal/infra/http/handler/exposure_items_handler.go:ExposureAssetGroupResponse.LastSeenAt":               true,
	"internal/infra/http/handler/finding_closure_review_handler.go:AutoClosedFindingResponse.ResolvedAt":        true,
	"internal/infra/http/handler/finding_export_handler.go:FindingExportRow.LastSeenAt":                         true,
	"internal/infra/http/handler/finding_locations.go:FindingLocationResponse.LastSeen":                         true,
	"internal/infra/http/handler/finding_provenance.go:FindingBranchResponse.LastSeenAt":                        true,
	"internal/infra/http/handler/finding_sightings_handler.go:FindingSightingResponse.LastSeenAt":               true,
	"internal/infra/http/handler/finding_sources_handler.go:FindingSourceRecordResponse.LastSeenAt":             true,
	"internal/infra/http/handler/local_auth_stepup_handler.go:StepUpResponse.ValidUntil":                        true,
	"internal/infra/http/handler/mcp_confirmations_handler.go:MCPConfirmation.ExpiresAt":                        true,
	"internal/infra/http/handler/mcp_connections_handler.go:MCPConnection.ExpiresAt":                            true,
	"internal/infra/http/handler/mcp_oauth.go:consentRequestResponse.ExpiresAt":                                 true,
	"internal/infra/http/handler/owner_invitation_handler.go:OwnerInvitationOfferResponse.ExpiresAt":            true,
	"internal/infra/http/handler/scan_approval_handler.go:ScanApprovalRequestResponse.ExpiresAt":                true,
	"internal/infra/http/handler/scan_approval_handler.go:ScanApprovalResponse.ApprovedAt":                      true,
	"internal/infra/http/handler/scope_handler.go:ScopeApprovalResponse.ApprovedAt":                             true,
	"internal/infra/http/handler/scope_letter_handler.go:AuthorizationLetterResponse.ValidUntil":                true,
	"internal/infra/http/handler/support_access_handler.go:SupportActiveGrant.ExpiresAt":                        true,
	"internal/infra/http/handler/support_access_handler.go:SupportGrantResponse.ExpiresAt":                      true,
	"internal/infra/http/handler/technology_handler.go:TechnologyVersionResponse.LastSeen":                      true,
	"internal/infra/http/handler/tenant_asset_reconciliation_handler.go:AssetSourceSummaryDTO.LastSeen":         true,
	"internal/infra/http/handler/tenant_handler.go:InvitationListItem.ExpiresAt":                                true,
	"internal/infra/http/handler/tenant_handler.go:InvitationListItem.LastSentAt":                               true,
	"internal/infra/http/handler/tenant_handler.go:InvitationLookupInvitation.ExpiresAt":                        true,
	"internal/infra/http/handler/tenant_handler.go:InvitationResponse.ExpiresAt":                                true,
	"internal/infra/http/handler/tenant_handler.go:InvitationResponse.LastSentAt":                               true,
	"internal/infra/http/handler/web_endpoint_handler.go:WebEndpointParamResponse.LastSeenAt":                   true,
	"internal/infra/http/handler/web_endpoint_handler.go:WebEndpointResponse.LastSeenAt":                        true,
	"internal/infra/http/handler/web_surface_handler.go:WebOriginResponse.LastSeenAt":                           true,
	"internal/infra/http/handler/web_surface_handler.go:WebPathPatternResponse.LastSeenAt":                      true,
}

// timeFieldSite is one struct field of type time.Time with its JSON tag.
type timeFieldSite struct {
	key      string // file:Struct.Field
	jsonName string
	opts     string
}

func walkTimeFields(t *testing.T, root string, fn func(timeFieldSite)) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel("../..", path)
		rel = filepath.ToSlash(rel)
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, field := range st.Fields.List {
				sel, ok := field.Type.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Time" || field.Tag == nil {
					continue
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "time" {
					continue
				}
				tag := reflect.StructTag(strings.Trim(field.Tag.Value, "`")).Get("json")
				if tag == "" || tag == "-" {
					continue
				}
				name, opts, _ := strings.Cut(tag, ",")
				for _, id := range field.Names {
					fn(timeFieldSite{key: rel + ":" + ts.Name.Name + "." + id.Name, jsonName: name, opts: opts})
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}

func hasJSONOpt(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}

func TestTimeFieldsNeverUseOmitempty(t *testing.T) {
	var bad []string
	for _, root := range []string{"../../internal", "../../pkg"} {
		walkTimeFields(t, root, func(s timeFieldSite) {
			if hasJSONOpt(s.opts, "omitempty") {
				bad = append(bad, s.key)
			}
		})
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("time.Time tagged omitempty is always sent, a zero time as 0001-01-01; "+
			"tag it omitzero or make it *time.Time:\n  %s", strings.Join(bad, "\n  "))
	}
}

func TestOptionalHandlerTimesAreOmittedWhenZero(t *testing.T) {
	seen := map[string]bool{}
	var bad []string
	walkTimeFields(t, "../../internal/infra/http/handler", func(s timeFieldSite) {
		if !optionalTimeJSONName.MatchString(s.jsonName) || hasJSONOpt(s.opts, "omitzero") {
			return
		}
		seen[s.key] = true
		if !optionalTimeFieldsBaseline[s.key] {
			bad = append(bad, s.key+" (json "+s.jsonName+")")
		}
	})
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("a time that may not have happened is sent as 0001-01-01 when unset; "+
			"tag it omitzero or make it *time.Time:\n  %s", strings.Join(bad, "\n  "))
	}
	var stale []string
	for k := range optionalTimeFieldsBaseline {
		if !seen[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("listed fields no longer match, remove them from optionalTimeFieldsBaseline:\n  %s",
			strings.Join(stale, "\n  "))
	}
}

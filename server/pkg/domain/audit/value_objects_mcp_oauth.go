package audit

// OAuth for MCP clients (docs/rfcs/RFC-062-mcp-authorization.md).

const (
	// ActionMCPClientAuthorized records a person approving an MCP client on
	// the consent page (client, organization, granted scopes).
	ActionMCPClientAuthorized Action = "mcp_grant.authorized"
	// ActionMCPClientDenied records a person refusing an MCP client.
	ActionMCPClientDenied Action = "mcp_grant.denied"
	// ActionMCPTokenIssued records an authorization code redeemed for the
	// first tokens of a grant.
	ActionMCPTokenIssued Action = "mcp_grant.token_issued"
	// ActionMCPCodeReused records an authorization code presented a second
	// time; the grant the first redemption created is revoked.
	ActionMCPCodeReused Action = "mcp_grant.code_reused"
	// ActionMCPRefreshReused records a rotated refresh token presented
	// again: someone else holds a copy, and the grant is revoked.
	ActionMCPRefreshReused Action = "mcp_grant.refresh_reused"
	// ActionMCPGrantRevoked records a grant revoked by the client
	// (revocation endpoint), the person or an administrator.
	ActionMCPGrantRevoked Action = "mcp_grant.revoked"
	// ActionMCPProofRefused records a real authorization code or token
	// presented without the proof it needs (PKCE verifier, DPoP key).
	ActionMCPProofRefused Action = "mcp_grant.proof_refused"
	// ActionMCPFullDataAllowed records a person allowing a connection to read
	// all organization data (grant created with full_data).
	ActionMCPFullDataAllowed Action = "mcp_grant.full_data_allowed"
	// ActionMCPFullDataRemoved records a connection turned back to the
	// person's own data scope.
	ActionMCPFullDataRemoved Action = "mcp_grant.full_data_removed"
	// ActionMCPReachWidened records a person letting a connection made
	// before read what they may read.
	ActionMCPReachWidened Action = "mcp_grant.reach_widened"
	// ActionMCPDetailsAllowed records a person letting a connection read the
	// details of findings; ActionMCPDetailsRemoved its end.
	ActionMCPDetailsAllowed Action = "mcp_grant.details_allowed"
	ActionMCPDetailsRemoved Action = "mcp_grant.details_removed"
	// ActionMCPDetailsLimitReached records a person's connections reaching the
	// limit of findings read with details, once an hour.
	ActionMCPDetailsLimitReached Action = "mcp_grant.details_limit_reached"
	// ActionMCPDetailsSwitchedOn records the organization letting verified
	// AI applications read the details of findings; ActionMCPDetailsSwitchedOff
	// its end.
	ActionMCPDetailsSwitchedOn  Action = "mcp_settings.details_on"
	ActionMCPDetailsSwitchedOff Action = "mcp_settings.details_off"
	// ActionMCPAskFirstChanged records a person deciding whether their
	// application asks before each comment.
	ActionMCPAskFirstChanged Action = "mcp_grant.ask_first_changed"
	// ActionMCPSettingsUpdated records a change of the organization's MCP
	// policy (RFC-062 §8).
	ActionMCPSettingsUpdated Action = "mcp_settings.updated"
	// ActionMCPClientRegistered records an organization registering an MCP
	// client (name, redirect URIs).
	ActionMCPClientRegistered Action = "mcp_client.registered"
	// ActionMCPClientDeleted records an organization deleting its client;
	// the client's connections end.
	ActionMCPClientDeleted Action = "mcp_client.deleted"
	// ActionMCPActionRequested records an AI application asking to run a
	// write tool; nothing happens until the person confirms it.
	ActionMCPActionRequested Action = "mcp_action.requested"
	// ActionMCPActionConfirmed records the person approving the action in
	// the web UI.
	ActionMCPActionConfirmed Action = "mcp_action.confirmed"
	// ActionMCPActionRefused records the person refusing the action.
	ActionMCPActionRefused Action = "mcp_action.refused"
	// ActionMCPAccessRequested records a member asking the organization to
	// approve an application's publisher.
	ActionMCPAccessRequested Action = "mcp_access_request.created"
	// ActionMCPAccessApproved records an administrator approving a
	// publisher from a request; the policy change is audited too.
	ActionMCPAccessApproved Action = "mcp_access_request.approved"
	// ActionMCPAccessDenied records an administrator declining a request.
	ActionMCPAccessDenied Action = "mcp_access_request.denied"
)

// Resource types of the MCP OAuth actions.
const (
	ResourceTypeMCPGrant ResourceType = "mcp_grant"
	// ResourceTypeMCPAccessRequest is a request to approve a publisher.
	ResourceTypeMCPAccessRequest ResourceType = "mcp_access_request"
)

var _ = registerActions("mcp", map[Action]Severity{
	ActionMCPClientAuthorized: SeverityMedium,
	ActionMCPClientDenied:     SeverityLow,
	ActionMCPTokenIssued:      SeverityLow,
	ActionMCPCodeReused:       SeverityHigh,
	ActionMCPRefreshReused:    SeverityHigh,
	ActionMCPGrantRevoked:     SeverityMedium,
	ActionMCPProofRefused:     SeverityMedium,
	ActionMCPFullDataAllowed:  SeverityHigh,
	ActionMCPFullDataRemoved:  SeverityMedium,
	ActionMCPReachWidened:     SeverityHigh,
	ActionMCPAskFirstChanged:  SeverityMedium,
	ActionMCPSettingsUpdated:  SeverityHigh,
	ActionMCPDetailsAllowed:   SeverityHigh,
	ActionMCPDetailsRemoved:   SeverityMedium,

	ActionMCPDetailsLimitReached: SeverityMedium,

	ActionMCPDetailsSwitchedOn:  SeverityCritical,
	ActionMCPDetailsSwitchedOff: SeverityMedium,

	ActionMCPClientRegistered: SeverityMedium,
	ActionMCPClientDeleted:    SeverityMedium,
	ActionMCPActionRequested:  SeverityLow,
	ActionMCPActionConfirmed:  SeverityMedium,
	ActionMCPActionRefused:    SeverityLow,
	ActionMCPAccessRequested:  SeverityLow,
	ActionMCPAccessApproved:   SeverityHigh,
	ActionMCPAccessDenied:     SeverityLow,
})

func init() {
	configResourceTypes[ResourceTypeMCPGrant] = struct{}{}
	configResourceTypes[ResourceTypeMCPAccessRequest] = struct{}{}
}

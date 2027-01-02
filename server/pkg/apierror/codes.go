package apierror

import (
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"
)

// Spec describes a registered error code: the HTTP status it is sent with
// and the English message an API client sees when the call site gives none
// (or gives one that is not fit to show). The web shows its own words for
// the code (errors.<CODE> in web/src/lib/i18n/dictionaries/{en,vi}); a test
// there fails when a registered code has no entry.
type Spec struct {
	Status  int
	Message string
}

// registry lists the codes the API sends. A code that is not here still
// works (the message is the fallback), but the web can only translate a
// registered one. Messages follow the error wording rule: say what failed
// and what to do, no ids, no internal names.
var registry = map[Code]Spec{
	CodeBadRequest:                 {http.StatusBadRequest, "The request is not valid. Check the values and try again."},
	CodeUnauthorized:               {http.StatusUnauthorized, "Sign in to continue."},
	CodeForbidden:                  {http.StatusForbidden, "You do not have permission to do this."},
	CodeModuleNotEnabled:           {http.StatusForbidden, "This module is not enabled for your organization."},
	CodeNotFound:                   {http.StatusNotFound, "Not found. It may have been deleted, or you may not have access to it."},
	CodeConflict:                   {http.StatusConflict, "This conflicts with the current state. Reload and try again."},
	CodeUnprocessableEntity:        {http.StatusUnprocessableEntity, "Some values are not valid."},
	CodeInternalError:              {http.StatusInternalServerError, "Something failed on the server. Try again; if it keeps failing, contact support with the reference."},
	CodeServiceUnavailable:         {http.StatusServiceUnavailable, "The service is not available right now. Try again in a minute."},
	CodeViaLabelsUnavailable:       {http.StatusServiceUnavailable, "Could not load who made these changes, so they are not shown. Try again."},
	CodeQueryTimeout:               {http.StatusServiceUnavailable, "This took too long to answer. Narrow the filter or search and try again."},
	CodeValidationFailed:           {http.StatusUnprocessableEntity, "Some values are not valid."},
	CodeRateLimitExceeded:          {http.StatusTooManyRequests, "Too many requests. Wait a moment and try again."},
	CodeUpstreamError:              {http.StatusBadGateway, "A service this depends on did not answer correctly. Try again later."},
	CodeMFAEnrollmentRequired:      {http.StatusForbidden, "Your organization requires two-factor authentication. Set it up to continue."},
	CodeReauthRequired:             {http.StatusForbidden, "For your security, sign in again to set up two-factor authentication."},
	CodeTenantRequired:             {http.StatusUnauthorized, "This needs an organization. Accept an invitation or create one first."},
	CodeMFARequiredByPolicy:        {http.StatusConflict, "Two-factor authentication is required for your account, so it cannot be turned off. Replace your authenticator to move to a new device."},
	CodeSoleOwnerCannotLeave:       {http.StatusConflict, "You are the only owner, so you cannot leave. Make somebody else an owner first, or delete the organization."},
	CodeLeaveNeedsReassignment:     {http.StatusConflict, "You still own work in this organization. Ask an administrator to offboard you and reassign it."},
	CodeApprovalRequired:           {http.StatusForbidden, "This change needs an approver. Submit a request instead."},
	CodeInvalidFilter:              {http.StatusBadRequest, "The filter is not valid. Check the fields and values."},
	CodeInvalidInclude:             {http.StatusBadRequest, "The include parameter is not valid."},
	CodeInvalidQuery:               {http.StatusBadRequest, "The query is not valid."},
	CodeHeldResultStoredNotClosed:  {http.StatusConflict, "The report was stored, but the item could not be closed. Accept it again."},
	CodeAICheckNotAvailable:        {http.StatusConflict, "AI triage is not set up or is turned off for this organization, so a check could not ask anything."},
	CodeAICheckSettingsChanged:     {http.StatusConflict, "The AI settings have changed. The estimate is made again, look at it before you start."},
	CodeSelectionChanged:           {http.StatusConflict, "The selection changed since you confirmed it. Review the new count and confirm again."},
	CodeConfirmCriticalRequired:    {http.StatusConflict, "Critical or known-exploited findings would be archived. Review them and confirm them separately."},
	CodeFullDataAccessRequired:     {http.StatusForbidden, "This changes findings of the whole organization, so it needs a role with access to all data."},
	CodeSourceNotRestorable:        {http.StatusConflict, "This source is not retired any more. Reload to see its current state."},
	CodeLastSSOConnection:          {http.StatusConflict, "This is the last connection. Without it, members could not get in. Turn off \"Require single sign-on\" first. Nothing changed."},
	CodeSSOLocked:                  {http.StatusConflict, "The platform administrator locked the sign-in connections of this organization. Nothing changed."},
	CodeSetByPlatformAdministrator: {http.StatusForbidden, "Your platform administrator sets sign-in for this organization. Nothing changed."},
	CodeDraftExists:                {http.StatusConflict, "A setup for this provider is already being prepared. Open it instead. Nothing changed."},
	CodeDraftChanged:               {http.StatusConflict, "Someone just changed this setup. Reload and check it again. Nothing changed."},
	CodeTestNeeded:                 {http.StatusConflict, "Test this setup first: there is no passed test of what it says now. Nothing changed."},
	CodeClientSecretExpired:        {http.StatusConflict, "The client secret has expired. Make a new one at the provider, save it and test again. Nothing changed."},
	CodeOtherDirectory:             {http.StatusConflict, "This setup belongs to another directory than your connection. Disconnect the connection first to move. Nothing changed."},
	CodeSSOChangeWaiting:           {http.StatusConflict, "A change from your platform administrator for this provider waits for an owner. Decide on it first. Nothing changed."},
	CodeTwoFactorNeeded:            {http.StatusForbidden, "Set up an authenticator app to turn single sign-on on. Nothing changed."},
	CodeLastWayForOwners:           {http.StatusConflict, "This cannot be disconnected. No owner could get in any more."},
	CodeAssetGroupInUse:            {http.StatusConflict, "Scans use this asset group. Remove the group from those scans, or delete them, then delete the group."},
	CodeScanProfileInUse:           {http.StatusConflict, "Scans use this scan profile. Choose another profile on those scans, or delete them, then delete the profile."},
	CodeScanWorkflowInUse:          {http.StatusConflict, "Scans use this scan workflow. Choose another workflow on those scans, or delete them, then delete the workflow."},
	CodeBulkTooLarge:               {http.StatusBadRequest, "Too many items for one bulk change. Narrow the selection."},
	CodeTooManyIDs:                 {http.StatusBadRequest, "Too many items in one request. Narrow the selection."},
	CodeBulkNotAllowed:             {http.StatusBadRequest, "This change cannot be made in bulk. Change each item on its own."},
	CodeOperationRunning:           {http.StatusConflict, "You already have an operation running. Wait for it to finish."},
	CodeIdempotencyKeyReused:       {http.StatusUnprocessableEntity, "This idempotency key was already used for a different request."},
	// The saver of a stricter two-factor rule has no second factor.
	CodeTwoFactorSetUpYoursFirst: {http.StatusConflict, "You have no second factor yet. Set yours up first, then save this rule."},

	// Bulk dismiss of findings (details.count, details.max).
	CodeBulkReviewerTooLarge: {http.StatusBadRequest, "Changing the reviewer takes at most 1,000 chosen findings at a time. Select all that match a filter to change more."},
	CodeBulkDismissTooLarge:  {http.StatusBadRequest, "Dismiss takes at most 500 findings at a time. Narrow the selection, or create a rule for a repeating pattern."},

	// Integrations (test connection and calls to a connected service).
	CodeIntegrationNoCredentials:         {http.StatusUnprocessableEntity, "This connection has no credentials. Add them to use it."},
	CodeIntegrationCredentialsUnreadable: {http.StatusUnprocessableEntity, "The saved credentials of this connection cannot be read. Enter them again."},
	CodeIntegrationAuthFailed:            {http.StatusFailedDependency, "The service refused the credentials. Check them, or create a new token, and test again."},
	CodeIntegrationForbidden:             {http.StatusFailedDependency, "The credentials work but lack a permission this needs. Grant it on the service and test again."},
	CodeIntegrationNotFound:              {http.StatusFailedDependency, "The service did not find what this connection points at. Check the address and project."},
	CodeIntegrationUnreachable:           {http.StatusBadGateway, "The service could not be reached. Check the address and that it is online."},
	CodeIntegrationNetworkRefused:        {http.StatusBadGateway, "The platform's network did not allow this connection. Your token was not checked. Ask your platform administrator to look at Outbound connections."},
	CodeIntegrationURLBlocked:            {http.StatusUnprocessableEntity, "This address is not allowed by the outbound network policy."},
	CodeIntegrationRateLimited:           {http.StatusTooManyRequests, "The service is limiting requests. Wait a minute and test again."},
	CodeIntegrationUpstreamError:         {http.StatusBadGateway, "The service answered with an error. Try again later."},
	CodeIntegrationTestFailed:            {http.StatusFailedDependency, "The connection test failed. Check the settings and test again."},
	CodeIntegrationEmailRelayPolicy:      {http.StatusUnprocessableEntity, "This mail server does not meet the service rules: use port 465, 587 or 2525 with a username, a password and TLS. Sending is stopped until you edit it and test again."},
	CodeIntegrationEmailSignInMethod:     {http.StatusUnprocessableEntity, "The mail server offers no sign-in with a user name and password. Use port 587 with STARTTLS, allow it on the mail server, or use another one."},
	CodeIntegrationEmailSignInNoTLS:      {http.StatusUnprocessableEntity, "The user name and password were not sent, because the connection is not encrypted. Turn on TLS or STARTTLS and test again."},

	// Codes call sites already send (ad hoc before the registry).
	CodeContentSigningUnavailable: {http.StatusServiceUnavailable, "Content signing is not available right now."},
	CodeFileStorageUnavailable:    {http.StatusServiceUnavailable, "The file storage does not answer. Try again in a minute; if it keeps failing, tell your administrator."},
	CodeContentRefused:            {http.StatusUnprocessableEntity, "This content was refused."},
	CodeContentBundleRefused:      {http.StatusUnprocessableEntity, "This content bundle was refused."},
	CodeTicketEgressRefused:       {http.StatusForbidden, "The organization's data policy does not allow sending this to the ticketing service."},
	CodeTicketBelowThreshold:      {http.StatusConflict, "This finding is below the ticketing threshold."},
	CodeOwnerNothingToConfirm:     {http.StatusConflict, "There is nothing to confirm for this asset."},
	CodeRotationNotStalled:        {http.StatusConflict, "The rotation is not stalled."},
	CodeReleaseFeedTooLarge:       {http.StatusRequestEntityTooLarge, "The file is larger than the release feed limit."},

	// Step-up re-authentication and the team membership refusals.
	CodeStepUpRequired:             {http.StatusForbidden, "Confirm your identity to continue."},
	CodeStepUpUnavailable:          {http.StatusForbidden, "This action needs a signed-in user session that can re-authenticate."},
	CodeTeamPrivilegedOwnerOnly:    {http.StatusForbidden, "Only the organization owner can change the members of a team that carries a privileged role."},
	CodeRoleNameReserved:           {http.StatusBadRequest, "This is the name of a built-in role. Choose another name."},
	CodeRoleTemplateNotOffered:     {http.StatusBadRequest, "This template is no longer offered for a new role or team."},
	CodeTeamExternalFullData:       {http.StatusForbidden, "Someone outside your organization gets full data access only through a role given to them directly, never through a team."},
	CodeTeamNewPrivilegedOwnerOnly: {http.StatusForbidden, "Only the organization owner can give a new team this access."},
	CodeTeamSelfJoin:               {http.StatusForbidden, "You cannot add yourself to a team that carries roles. Ask the organization owner."},
	CodeTeamRulesUnfinished:        {http.StatusServiceUnavailable, "The rules are saved, but who can see which assets may not match them yet. Try again, or wait up to 30 minutes."},
	CodeDiscoveryFullDataRequired:  {http.StatusForbidden, "Discovery management needs access to all of the organization's assets."},
	CodeDiscoveryLoopOff:           {http.StatusConflict, "Automatic coverage does not run on this server. Ask the instance administrator."},
	CodeDiscoveryCoverageOff:       {http.StatusConflict, "Automatic coverage is off for your organization. Turn it on in the scope settings first."},
	CodeDiscoveryBudgetSpent:       {http.StatusConflict, "Today's coverage budget is used up. Try again tomorrow."},
	CodeDiscoveryRunTooSoon:        {http.StatusTooManyRequests, "This stage was run less than a minute ago. Try again shortly."},

	// One plain re-check of one finding, refused by a retest limit.
	CodeRecheckTooSoon:   {http.StatusTooManyRequests, "This finding was checked a few minutes ago. Try again after {time}."},
	CodeRecheckAssetBusy: {http.StatusTooManyRequests, "Checks of this asset are already running. Try again when one finishes."},

	// Scan trigger: the scan was found, something it uses was not.
	CodePipelineNotFound:      {http.StatusNotFound, "This scan's workflow was not found: it may have been deleted. Edit the scan and choose another workflow."},
	CodeScanDependencyMissing: {http.StatusNotFound, "Something this scan uses was not found, for example the tool of a workflow step. Check the scan and its workflow, then run it again."},
	CodeAIAgentNotConnected:   {http.StatusConflict, "This AI agent is not connected. Sign in from it again."},
	CodeAIAgentWorkOff:        {http.StatusForbidden, "Your organization gives no work to this AI application."},
	CodeKindNotAgreed:         {http.StatusForbidden, "You have not agreed to give this kind of work to this AI agent."},
	CodeAIAgentWorkLimit:      {http.StatusConflict, "This AI agent has too much open work. Stop some of it, or wait until it is done."},
	CodeScanApprovalRequired:  {http.StatusConflict, "This scan needs an approval before it runs. Submit the scan for approval from Scans, or start an emergency run."},

	// Retest of a finding (docs/architecture/finding-retest-strategy.md);
	// details.reason carries the retest reason code.
	CodeRetestNotAvailable:     {http.StatusUnprocessableEntity, "This finding cannot be retested automatically. The retest panel says why."},
	CodeRetestNoSensor:         {http.StatusUnprocessableEntity, "No online sensor of your organization can re-check this finding."},
	CodeRetestNoCheckSensor:    {http.StatusUnprocessableEntity, "No online sensor of your organization can run custom retest checks. Update a sensor, then retest."},
	CodeRetestNoTemplateSensor: {http.StatusUnprocessableEntity, "No online sensor has the template release this finding was found with. Update the sensor's templates, then retest."},

	// SAML identity provider metadata import (platform admin console);
	// details.reason says what is wrong with the document or the address.
	CodeSAMLMetadataInvalid:     {http.StatusUnprocessableEntity, "The identity provider metadata cannot be used. Check that it is the SAML federation metadata of the application, then try again."},
	CodeSAMLMetadataUnreachable: {http.StatusBadGateway, "The metadata address did not answer with a document. Check the address, or upload the metadata file instead."},
	CodeSAMLPublicURLUnset:      {http.StatusConflict, "The public address of the app is not set. Set APP_URL on the API to get the service provider metadata."},
}

// Bulk dismiss codes, registered above.
const (
	// CodeBulkDismissTooLarge: a bulk dismiss selects more than 500 findings
	// (details.count, details.max).
	CodeBulkDismissTooLarge Code = "BULK_DISMISS_TOO_LARGE"
	// CodeBulkReviewerTooLarge: a change of the reviewer names more findings
	// than one request takes (details.max).
	CodeBulkReviewerTooLarge Code = "BULK_REVIEWER_TOO_LARGE"
)

// SAML metadata import codes, registered above.
const (
	CodeSAMLMetadataInvalid     Code = "SAML_METADATA_INVALID"
	CodeSAMLMetadataUnreachable Code = "SAML_METADATA_UNREACHABLE"
	CodeSAMLPublicURLUnset      Code = "SAML_PUBLIC_URL_UNSET"
)

// Retest codes, registered above.
const (
	CodeRetestNotAvailable     Code = "RETEST_NOT_AVAILABLE"
	CodeRetestNoSensor         Code = "RETEST_NO_SENSOR"
	CodeRetestNoCheckSensor    Code = "RETEST_NO_CHECK_SENSOR"
	CodeRetestNoTemplateSensor Code = "RETEST_NO_TEMPLATE_SENSOR"
)

// Integration and ad hoc codes, registered above.
const (
	CodeIntegrationNoCredentials         Code = "INTEGRATION_NO_CREDENTIALS"
	CodeIntegrationCredentialsUnreadable Code = "INTEGRATION_CREDENTIALS_UNREADABLE"
	CodeIntegrationAuthFailed            Code = "INTEGRATION_AUTH_FAILED"
	CodeIntegrationForbidden             Code = "INTEGRATION_FORBIDDEN"
	CodeIntegrationNotFound              Code = "INTEGRATION_NOT_FOUND"
	CodeIntegrationUnreachable           Code = "INTEGRATION_UNREACHABLE"
	CodeIntegrationNetworkRefused        Code = "INTEGRATION_NETWORK_REFUSED"
	CodeIntegrationURLBlocked            Code = "INTEGRATION_URL_BLOCKED"
	CodeIntegrationRateLimited           Code = "INTEGRATION_RATE_LIMITED"
	CodeIntegrationUpstreamError         Code = "INTEGRATION_UPSTREAM_ERROR"
	CodeIntegrationTestFailed            Code = "INTEGRATION_TEST_FAILED"
	CodeIntegrationEmailRelayPolicy      Code = "INTEGRATION_EMAIL_RELAY_POLICY"
	CodeIntegrationEmailSignInMethod     Code = "INTEGRATION_EMAIL_SIGN_IN_METHOD"
	CodeIntegrationEmailSignInNoTLS      Code = "INTEGRATION_EMAIL_SIGN_IN_NO_TLS"

	CodeContentSigningUnavailable Code = "CONTENT_SIGNING_UNAVAILABLE"
	CodeFileStorageUnavailable    Code = "FILE_STORAGE_UNAVAILABLE"
	CodeContentRefused            Code = "CONTENT_REFUSED"
	CodeContentBundleRefused      Code = "CONTENT_BUNDLE_REFUSED"
	CodeTicketEgressRefused       Code = "TICKET_EGRESS_REFUSED"
	CodeTicketBelowThreshold      Code = "TICKET_BELOW_THRESHOLD"
	CodeOwnerNothingToConfirm     Code = "OWNER_NOTHING_TO_CONFIRM"
	CodeRotationNotStalled        Code = "ROTATION_NOT_STALLED"
	CodeReleaseFeedTooLarge       Code = "RELEASE_FEED_TOO_LARGE"

	// CodeStepUpRequired: the session has not authenticated within the
	// window; the web client opens its re-authentication dialog and retries.
	CodeStepUpRequired Code = "STEP_UP_REQUIRED"
	// CodeStepUpUnavailable: this credential cannot step up.
	CodeStepUpUnavailable Code = "STEP_UP_UNAVAILABLE"
	// CodeTeamPrivilegedOwnerOnly: a non-owner changed a team that carries a
	// privileged role.
	CodeTeamPrivilegedOwnerOnly Code = "TEAM_PRIVILEGED_OWNER_ONLY"
	// CodeRoleNameReserved: a custom role was given a built-in role's name.
	CodeRoleNameReserved Code = "ROLE_NAME_RESERVED"
	// CodeRoleTemplateNotOffered: a role template that only existing roles and
	// teams keep was used for something new.
	CodeRoleTemplateNotOffered Code = "ROLE_TEMPLATE_NOT_OFFERED"
	// CodeTeamNewPrivilegedOwnerOnly: a non-owner created a team with access
	// only the owner gives.
	CodeTeamNewPrivilegedOwnerOnly Code = "TEAM_NEW_PRIVILEGED_OWNER_ONLY"
	// CodeTeamExternalFullData: an outside member would get full data access
	// through a team.
	CodeTeamExternalFullData Code = "TEAM_EXTERNAL_FULL_DATA"
	// CodeTeamRulesUnfinished: a team's rules were changed or run by hand, and not all
	// of them could be applied.
	CodeTeamRulesUnfinished Code = "TEAM_RULES_UNFINISHED"
	// CodeTeamSelfJoin: someone added themselves to a team that carries roles.
	CodeTeamSelfJoin Code = "TEAM_SELF_JOIN"
	// Discovery management (attack surface): the caller is not unrestricted,
	// the coverage loop or the organization's automatic coverage is off, the
	// daily budget is spent, or the stage was run less than a minute ago.
	CodeDiscoveryFullDataRequired Code = "DISCOVERY_FULL_DATA_REQUIRED"
	CodeDiscoveryLoopOff          Code = "DISCOVERY_LOOP_OFF"
	CodeDiscoveryCoverageOff      Code = "DISCOVERY_COVERAGE_OFF"
	CodeDiscoveryBudgetSpent      Code = "DISCOVERY_BUDGET_SPENT"
	CodeDiscoveryRunTooSoon       Code = "DISCOVERY_RUN_TOO_SOON"
	CodeRecheckTooSoon            Code = "RECHECK_TOO_SOON"
	CodeRecheckAssetBusy          Code = "RECHECK_ASSET_BUSY"
	// CodePipelineNotFound: a workflow scan's workflow is gone, or is not
	// one the scan's organization may run.
	CodePipelineNotFound Code = "PIPELINE_NOT_FOUND"
	// CodeScanDependencyMissing: a reference of the scan (a workflow step's
	// tool, ...) was not found when it was triggered.
	CodeScanDependencyMissing Code = "SCAN_DEPENDENCY_MISSING"
	// CodeScanApprovalRequired: the organization's scan approval rules
	// cover what was asked, and no approval does.
	CodeScanApprovalRequired Code = "SCAN_APPROVAL_REQUIRED"
	// Work given to an AI agent (docs/specs/agent-work.md): the person has no
	// live connection to it, the organization switched work off for it, the
	// person did not agree to this kind, or it has 1,000 open already.
	CodeAIAgentNotConnected Code = "AGENT_NOT_CONNECTED"
	CodeAIAgentWorkOff      Code = "AGENT_WORK_OFF"
	CodeKindNotAgreed       Code = "KIND_NOT_AGREED"
	CodeAIAgentWorkLimit    Code = "AGENT_WORK_LIMIT"
)

// statusMessages is the fallback when a code is not registered.
var statusMessages = map[int]string{
	http.StatusBadRequest:          registry[CodeBadRequest].Message,
	http.StatusUnauthorized:        registry[CodeUnauthorized].Message,
	http.StatusForbidden:           registry[CodeForbidden].Message,
	http.StatusNotFound:            registry[CodeNotFound].Message,
	http.StatusConflict:            registry[CodeConflict].Message,
	http.StatusFailedDependency:    "A connected service refused the request.",
	http.StatusUnprocessableEntity: registry[CodeValidationFailed].Message,
	http.StatusTooManyRequests:     registry[CodeRateLimitExceeded].Message,
	http.StatusBadGateway:          registry[CodeUpstreamError].Message,
	http.StatusServiceUnavailable:  registry[CodeServiceUnavailable].Message,
}

// Lookup returns the spec of a registered code.
func Lookup(code Code) (Spec, bool) {
	s, ok := registry[code]
	return s, ok
}

// Codes returns every registered code, sorted.
func Codes() []Code {
	out := make([]Code, 0, len(registry))
	for c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// DefaultMessage is the message for a code (registered), else for the
// status, else the generic server message.
func DefaultMessage(code Code, status int) string {
	if s, ok := registry[code]; ok {
		return s.Message
	}
	if m, ok := statusMessages[status]; ok {
		return m
	}
	if status >= 400 && status < 500 {
		return registry[CodeBadRequest].Message
	}
	return registry[CodeInternalError].Message
}

// FromCode builds the error for a registered code with its status and
// default message. Prefer it to a free-text constructor: the client picks
// its own words from the code, and nothing the call site formats can reach
// the response. An unregistered code is sent as a 500 so the gap is seen.
func FromCode(code Code) *Error {
	s, ok := registry[code]
	if !ok {
		return &Error{Status: http.StatusInternalServerError, Code: CodeInternalError, Message: registry[CodeInternalError].Message}
	}
	return &Error{Status: s.Status, Code: code, Message: s.Message}
}

// Params are values the client may put in its message for a code, such as a
// name or a count (details.params). They are shown to a person, so a value
// that is an id or technical text is dropped, never sent.
type Params map[string]string

// maxParamRunes caps one parameter value.
const maxParamRunes = 200

// WithParams adds safe values for the client's message to details.params.
// Details that are not a map (or nil) are kept under details.data.
func (e *Error) WithParams(p Params) *Error {
	safe := map[string]string{}
	for k, v := range p {
		v = strings.TrimSpace(v)
		if v == "" || ContainsUUID(v) || IsTechnical(v) || utf8.RuneCountInString(v) > maxParamRunes {
			continue
		}
		safe[k] = v
	}
	if len(safe) == 0 {
		return e
	}
	switch d := e.Details.(type) {
	case nil:
		e.Details = map[string]any{"params": safe}
	case map[string]any:
		d["params"] = safe
	default:
		e.Details = map[string]any{"params": safe, "data": d}
	}
	return e
}

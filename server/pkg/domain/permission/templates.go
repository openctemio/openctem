package permission

import "github.com/openctemio/openctem/server/pkg/domain/rolekey"

// RoleTemplate is a starting point for a custom role, shaped after one kind of
// person who works in a CTEM program. Creating a role from a template goes
// through the normal custom-role path (POST /api/v1/roles): the creator may
// only include permissions they hold themselves, admin-only permissions are
// refused, and the role is theirs to edit afterwards. A template grants
// nothing by itself.
//
// Templates are composable: a person may hold several roles, and their
// permissions are the union. Data scope (which assets they see) never comes
// from a role, except for HasFullDataAccess: it comes from their teams.
type RoleTemplate struct {
	ID string
	// Version goes up by one whenever the template's permissions or full
	// data access change. A role created from a template records the version
	// and the permissions it took (roles.template_version,
	// roles.template_permissions), so a later change to the template never
	// changes that role: its editors see "update available" with the
	// difference and decide. TestRoleTemplates_VersionPinned fails when the
	// permissions change without a new version.
	Version     int
	Name        string
	Description string
	// Personas the template is meant for, in plain words.
	Personas []string
	// HasFullDataAccess: the role sees every asset. Whoever sees everything
	// themselves (owners and administrators) may create such a role and give it
	// to a person, with step-up; only an owner may give it to a team.
	HasFullDataAccess bool
	Permissions       []Permission
	// Group says where the template is offered.
	Group TemplateGroup
	// ReplacedBy is what to use instead of a template that is not offered: a
	// template id, or the slug of a built-in role. Empty for an offered one.
	ReplacedBy string
}

// readCore is what every template that works with the program reads.
var readCore = []Permission{
	DashboardRead, SettingsRead, TeamRead, MembersRead,
	AssetsRead, AssetGroupsRead, ComponentsRead,
	FindingsRead, ExposuresRead, VulnerabilitiesRead, RemediationRead,
}

// validationWork is what a tester does in a validation exercise: campaigns,
// findings, retests, simulations and control tests, and the targeted scans
// that prove a finding (a run needs scans:write and scans:execute together).
// No scope:write: a new target is active at once where scope approvals are
// off, and exclusions could be switched off; with scans:write that would widen
// scope and scan it.
var validationWork = []Permission{
	PentestRead, PentestWrite,
	PentestCampaignsRead, PentestCampaignsWrite, PentestFindingsRead, PentestFindingsWrite,
	PentestRetestsRead, PentestRetestsWrite, PentestTemplatesRead, PentestTemplatesWrite, PentestReportsWrite,
	FindingsWrite, FindingsComment, FindingsSeverity, FindingsVerify, FindingsRetestChecksWrite,
	ScansRead, ScansWrite, ScansExecute, ScanProfilesRead, ScopeRead, AttackPathsRead,
	AttackerProfilesRead, CompensatingControlsRead, VerificationChecklistsRead, ThreatIntelRead,
	PentestChecklistsManage, AttackerProfilesWrite, CTEMCyclesRead, ReportsRead,
}

func join(parts ...[]Permission) []Permission {
	seen := map[Permission]bool{}
	var out []Permission
	for _, p := range parts {
		for _, x := range p {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	return out
}

// analystWork is what a security analyst does. The security lead does all of
// it, so both templates take it from here. No scans:write or scans:execute:
// scanning is an addition the person who gives the access chooses.
var analystWork = []Permission{
	FindingsWrite, FindingsComment, FindingsSeverity,
	FindingsTriage, FindingsStatus, FindingsAssign, FindingsBulkUpdate, FindingsVerify, FindingsRetestChecksWrite,
	ExposuresWrite, ExposuresTriage, SuppressionsRead, SuppressionsWrite,
	CredentialsRead, AutomationsRead,
	ScansRead, ScanProfilesRead,
	ThreatIntelRead, AITriageRead, AITriageTrigger, AIWorkTake,
	CTEMCyclesRead, BusinessServicesRead, CompensatingControlsRead, VerificationChecklistsRead,
	VerificationChecklistsWrite, SLARead, ScopeRead, AttackPathsRead, CIRunsRead, ReportsRead,
	RemediationWrite, CredentialsWrite, ProgramsRead,
	ThreatIntelWrite, AttackerProfilesRead, AttackerProfilesWrite,
}

// roleTemplates, in display order: the ones shown first, the others, the
// addition, and at the end the ones kept only for the roles and teams made
// from them. Never remove one: a team that carries an unknown id can no longer
// save its access.
var roleTemplates = []RoleTemplate{
	{
		ID:      analystTemplate,
		Version: 8,
		Group:   TemplateFirst,
		Name:    "Security analyst",
		Description: "Triages findings and exposures, assigns them, plans remediation tasks and verifies fixes. " +
			"Keeps threat intelligence and leaked credentials current. May ask for a risk to be accepted " +
			"but never accepts one, and does not run scans.",
		Personas:    []string{"Security operations analyst", "Exposure triage analyst", "Threat intelligence or brand protection", "Bug-bounty program triager", "SOC or blue team analyst"},
		Permissions: join(readCore, analystWork),
	},
	{
		ID:      "vulnerability-manager",
		Version: 6,
		Group:   TemplateFirst,
		Name:    "Security lead",
		Description: "Runs the daily work: everything a security analyst does, and assignment rules, scans, " +
			"program cycles and SLA reports. Does not accept risk.",
		Personas: []string{"Vulnerability management lead", "Remediation coordinator"},
		Permissions: join(readCore, analystWork, []Permission{
			FindingsExport, FindingsViewsShare, AutomationsWrite, AssignmentRulesRead, AssignmentRulesWrite,
			ScansWrite, ScansExecute, ScanProfilesWrite, ScanWorkflowsRead, ScannerTemplatesRead, ToolsRead,
			PriorityRulesRead, ReportsWrite,
			AssetsWrite, CTEMCyclesWrite,
			// The assignment rules are a tab of the teams page.
			GroupsRead,
		}),
	},
	{
		ID:      "risk-approver",
		Version: 2,
		Group:   TemplateFirst,
		Name:    "Risk approver",
		Description: "Accepts or refuses what others ask for: risk acceptance, false positives and suppression " +
			"rules. Maintains compliance assessments. Cannot triage or fix a finding, so the person who " +
			"asks is never the person who decides.",
		Personas: []string{"GRC and risk manager", "Compliance manager"},
		Permissions: join(readCore, []Permission{
			FindingsApprove, FindingsComment, SuppressionsRead, SuppressionsApprove,
			// With findings:approve: accept or dismiss an exposure. Alone it
			// changes nothing (resolve and severity need other writes).
			ExposuresTriage,
			ComplianceFrameworksRead, ComplianceAssessmentsRead, ComplianceAssessmentsWrite,
			ComplianceMappingsRead, ComplianceMappingsWrite,
			SLARead, CTEMCyclesRead, BusinessServicesRead, CompensatingControlsRead, ReportsRead, ReportsWrite,
		}),
	},
	{
		ID:      "external-tester",
		Version: 1,
		Group:   TemplateFirst,
		Name:    "External tester",
		Description: "A tester from another company: reads and writes the findings and retests of the campaigns " +
			"they are a member of. Give the membership an end date and put the person in a team that " +
			"holds only the assets under test.",
		Personas: []string{"Penetration testing vendor", "Contracted red team"},
		Permissions: []Permission{
			DashboardRead, TeamRead,
			AssetsRead,
			PentestCampaignsRead, PentestFindingsRead, PentestFindingsWrite, PentestRetestsRead, PentestRetestsWrite,
			PentestTemplatesRead, ScopeRead,
		},
	},
	{
		ID:      "appsec-engineer",
		Version: 5,
		Group:   TemplateMore,
		Name:    "Application security engineer",
		Description: "Scans code and dependencies of their repositories, triages what is found, plans remediation " +
			"tasks and runs the CI gate: gate policies, expected scans and break-glass.",
		Personas: []string{"Application security engineer", "DevSecOps engineer"},
		Permissions: join(readCore, []Permission{
			ComponentsWrite, AssetsWrite,
			FindingsWrite, FindingsComment, FindingsSeverity, FindingsTriage, FindingsStatus, FindingsAssign, FindingsVerify, FindingsRetestChecksWrite,
			FindingsBulkUpdate, ExposuresTriage, RemediationWrite,
			SuppressionsRead, SuppressionsWrite,
			ScansRead, ScansWrite, ScansExecute, ScanProfilesRead, ScanProfilesWrite,
			ScanWorkflowsRead, ToolsRead, ScannerTemplatesRead,
			// Code host connections are listed under integrations: reading
			// them needs integrations:read as well.
			IntegrationsRead, SCMConnectionsRead, SLARead, ReportsRead, ScopeRead,
			AITriageRead, AITriageTrigger, AIWorkTake,
			// Runs the CI gate: gate policies and coverage expectations
			// (policy), and break-glass for one commit (override, with
			// step-up). Trust and code host connections issue upload
			// credentials and stay with administrators (scans:ci:write).
			CIRead, CIPolicy, CIOverride,
		}),
	},
	{
		ID:      "validation-engineer",
		Version: 5,
		Group:   TemplateMore,
		Name:    "Tester",
		Description: "Proves what can be exploited: pentest campaigns, attack simulations, control tests, targeted " +
			"scans and retests, with their checklists and attacker profiles. Cannot accept risk or change " +
			"scope.",
		Personas:    []string{"Red team or internal penetration tester", "Penetration testing or red team lead", "Breach and attack simulation engineer", "Purple team"},
		Permissions: join(readCore, validationWork),
	},
	{
		ID:      "researcher",
		Version: 2,
		Group:   TemplateMore,
		Name:    "Bug hunter",
		Description: "Tests the bug-bounty programs the organization follows: programs, scans and findings of the " +
			"programs whose team they belong to. Cannot re-score severity, change the organization's own " +
			"scope or approve anything.",
		Personas: []string{"Bug-bounty researcher", "Independent security researcher"},
		// The grants of the former built-in Researcher role (RFC-065 §7).
		Permissions: []Permission{
			DashboardRead, AssetsRead,
			FindingsRead, FindingsWrite, FindingsComment, FindingsStatus, FindingsTriage, FindingsExport,
			ScansRead, ScansWrite, ScansExecute,
			ScanProfilesRead, ScannerTemplatesRead, ScanWorkflowsRead,
			ProgramsRead, ProgramsWrite,
		},
	},
	{
		ID:      "executive",
		Version: 1,
		Group:   TemplateMore,
		Name:    "Executive",
		Description: "Reads dashboards, program cycles and reports of the assets their teams see. Changes nothing, " +
			"and sees no configuration, scans or member lists.",
		Personas: []string{"Executive or board member", "Business unit leader"},
		Permissions: []Permission{
			DashboardRead, TeamRead,
			AssetsRead, FindingsRead, ExposuresRead, RemediationRead,
			CTEMCyclesRead, BusinessServicesRead, SLARead, ReportsRead,
		},
	},
	{
		ID:      "program-lead",
		Version: 4,
		Group:   TemplateMore,
		Name:    "Program owner",
		Description: "Runs the program: cycles, priority rules and SLAs, and decides on risk, suppressions, scope " +
			"changes and scan runs that need approval. Sees everything. Does not administer members, " +
			"sensors or integrations.",
		Personas:          []string{"CISO or security leader", "CTEM program manager"},
		HasFullDataAccess: true,
		Permissions: join(readCore, []Permission{
			DashboardsOrgView, DashboardsOrgManage,
			CTEMCyclesRead, CTEMCyclesWrite, AttackerProfilesRead, AttackerProfilesWrite,
			BusinessServicesRead, BusinessServicesWrite, CompensatingControlsRead, CompensatingControlsWrite,
			PriorityRulesRead, PriorityRulesWrite, VerificationChecklistsRead,
			SLARead, SLAWrite,
			FindingsApprove, FindingsComment, SuppressionsRead, SuppressionsApprove,
			// Accepting the risk of an exposure, or dismissing it, needs the
			// approver permission and exposure triage together.
			ExposuresTriage, FindingsViewsShare,
			ScopeRead, ScopeApprove, ScopeExclusionsApprove, AttackPathsRead,
			CredentialsRead, ThreatIntelRead, ScansRead, ScansApprove,
			PentestCampaignsRead, PentestFindingsRead, ComplianceFrameworksRead, ComplianceAssessmentsRead,
			ReportsRead, ReportsWrite, FindingsExport,
		}),
	},
	{
		ID:      "auditor",
		Version: 2,
		Group:   TemplateMore,
		Name:    "Auditor",
		Description: "Reads everything, with the audit log and exports, and changes nothing. Give it to auditors " +
			"with an end date.",
		Personas:          []string{"Internal or external auditor"},
		HasFullDataAccess: true,
		Permissions: join(readCore, []Permission{
			AuditRead, FindingsExport, SuppressionsRead, CredentialsRead,
			ScansRead, ScopeRead, SLARead, PriorityRulesRead, CTEMCyclesRead,
			BusinessServicesRead, CompensatingControlsRead, VerificationChecklistsRead,
			ComplianceFrameworksRead, ComplianceAssessmentsRead, ComplianceMappingsRead,
			PentestRead, PentestCampaignsRead, PentestFindingsRead, PentestRetestsRead,
			AutomationsRead, RolesRead, GroupsRead, ReportsRead,
		}),
	},
	{
		ID:      "scan-operator",
		Version: 2,
		Group:   TemplateAddon,
		Name:    "Scan operator",
		Description: "Schedules and runs scans and scan workflows against approved scope and watches " +
			"their results. Cannot change scope, sensors, templates or findings.",
		Personas: []string{"Scanning operations engineer"},
		Permissions: join(readCore, []Permission{
			ScansRead, ScansWrite, ScansExecute, ScanProfilesRead, ScanProfilesWrite,
			ScanWorkflowsRead, ScanWorkflowsWrite, ScannerTemplatesRead, ContentSourcesRead,
			ToolsRead, TenantToolsRead, ContentPacksRead, ContentRead,
			SensorsRead, CommandsRead, ScanZonesRead, ScopeRead,
		}),
	},
	{
		ID:      "bounty-triager",
		Version: 1,
		Group:   TemplateRetired, ReplacedBy: analystTemplate,
		Name: "Bug-bounty triager",
		Description: "Triages what researchers report: validates, de-duplicates, sets severity and " +
			"status, assigns and comments. Never approves risk acceptance or suppressions and never " +
			"changes program scope.",
		Personas: []string{"Bug-bounty program triager", "Vulnerability disclosure coordinator"},
		Permissions: join(readCore, []Permission{
			FindingsWrite, FindingsComment, FindingsSeverity, FindingsTriage, FindingsStatus, FindingsAssign,
			ProgramsRead, ScopeRead, SuppressionsRead,
		}),
	},
	{
		ID:      "threat-intel-analyst",
		Version: 2,
		Group:   TemplateRetired, ReplacedBy: analystTemplate,
		Name: "Threat intelligence analyst",
		Description: "Maintains attacker profiles, threat actors and indicators, and records external " +
			"exposures such as leaked credentials and lookalike domains.",
		Personas: []string{"Threat intelligence analyst", "Digital risk and brand protection"},
		Permissions: join(readCore, []Permission{
			ThreatIntelRead, ThreatIntelWrite, AttackerProfilesRead, AttackerProfilesWrite,
			ExposuresWrite, ExposuresTriage, CredentialsRead, CredentialsWrite,
			FindingsWrite, FindingsComment, FindingsSeverity, FindingsTriage, ScopeRead, AttackPathsRead, ReportsRead,
		}),
	},
	{
		ID:      "detection-engineer",
		Version: 2,
		Group:   TemplateRetired, ReplacedBy: analystTemplate,
		Name: "Detection engineer",
		Description: "Turns validation results into defenses: reads simulations, control tests and the " +
			"campaigns they observe, and records compensating controls and their test results. Does not " +
			"run attacks or scans and does not change findings.",
		Personas: []string{"Detection engineer", "SOC or blue team analyst", "Purple team defender"},
		Permissions: join(readCore, []Permission{
			PentestRead, PentestCampaignsRead, PentestFindingsRead,
			CompensatingControlsRead, CompensatingControlsWrite,
			AttackerProfilesRead, ThreatIntelRead, FindingsComment, AttackPathsRead,
			CTEMCyclesRead, VerificationChecklistsRead, ReportsRead,
		}),
	},
	{
		ID:      "validation-lead",
		Version: 2,
		Group:   TemplateRetired, ReplacedBy: "validation-engineer",
		Name: "Validation lead",
		Description: "Leads the validation program on top of a validation engineer's work: maintains " +
			"methodology checklists and the attacker profiles exercises emulate. Never changes scope or " +
			"approves risk.",
		Personas:    []string{"Penetration testing or red team lead", "Offensive security manager"},
		Permissions: join(readCore, validationWork),
	},
	{
		ID:      "ci-integrator",
		Version: 2,
		Group:   TemplateRetired, ReplacedBy: viewerSlug,
		Name: "CI integrator",
		Description: "Keeps pipelines connected to the CI gate: reads CI runs, their gate results, " +
			"code host connections and scan profiles to troubleshoot an integration. Gate policies and " +
			"break-glass are AppSec's call; CI trust that issues upload credentials stays with administrators.",
		Personas: []string{"Platform or DevOps engineer", "Build and release engineer"},
		Permissions: []Permission{
			DashboardRead, TeamRead,
			AssetsRead, ComponentsRead, FindingsRead,
			ScansRead, ScanProfilesRead, ToolsRead,
			IntegrationsRead, SCMConnectionsRead, CIRead,
		},
	},
	{
		ID:      "sensor-operator",
		Version: 1,
		Group:   TemplateRetired, ReplacedBy: viewerSlug,
		Name: "Sensor operator",
		Description: "Watches the sensor fleet: sensor health, scan zones and the commands queued to sensors, and " +
			"may ask a sensor for a health check. Restarts, updates, pairing, keys and zones stay with " +
			"administrators.",
		Personas: []string{"Infrastructure or network engineer who hosts sensors"},
		Permissions: []Permission{
			DashboardRead, TeamRead,
			SensorsRead, CommandsRead, CommandsWrite, ScanZonesRead,
			ScansRead, ToolsRead, ScopeRead,
		},
	},
	{
		ID:      "remediation-owner",
		Version: 3,
		Group:   TemplateRetired, ReplacedBy: rolekey.Remediator,
		Name: "Remediation owner",
		Description: "Fixes what is assigned to their team: comments, remediation steps, tickets and " +
			"marking a fix applied. Requests risk acceptance with a justification. Follows the pentest " +
			"campaigns they are a client of. Cannot re-score severity, verify their own fix, approve, " +
			"delete or change scans.",
		Personas: []string{"Asset or system owner", "IT and infrastructure engineer", "Developer", "Engineering manager"},
		Permissions: join(readCore, []Permission{
			FindingsWrite, FindingsComment, FindingsStatus, FindingsFixApply,
			VerificationChecklistsRead, SLARead, ScansRead, CIRunsRead,
			// A campaign's client: published findings, comments and retest
			// requests of the campaigns they are a member of (membership
			// is checked on every campaign route).
			PentestCampaignsRead, PentestFindingsRead,
		}),
	},
	{
		ID:      "remediation-lead",
		Version: 1,
		Group:   TemplateRetired, ReplacedBy: rolekey.RemediationLead,
		Name: "Remediation lead",
		Description: "Plans the fixes of their team: remediation tasks in their scope (create, split, merge, " +
			"tracker issue, mark fixed), assignment within the team and bulk status, besides everything a " +
			"remediation owner does. Cannot re-score severity, verify a fix, approve or change scans.",
		Personas: []string{"Engineering manager or tech lead", "Security champion in a product team"},
		Permissions: join(readCore, []Permission{
			FindingsWrite, FindingsComment, FindingsStatus, FindingsFixApply,
			FindingsAssign, FindingsBulkUpdate, RemediationWrite,
			VerificationChecklistsRead, SLARead, ScansRead, CIRead, ReportsRead,
			PentestCampaignsRead, PentestFindingsRead,
		}),
	},
}

// RoleTemplates returns the custom-role templates (a fresh copy).
func RoleTemplates() []RoleTemplate {
	out := make([]RoleTemplate, len(roleTemplates))
	for i, t := range roleTemplates {
		t.Permissions = append([]Permission(nil), t.Permissions...)
		t.Personas = append([]string(nil), t.Personas...)
		out[i] = t
	}
	return out
}

// RoleTemplateByID returns one template.
func RoleTemplateByID(id string) (RoleTemplate, bool) {
	for _, t := range RoleTemplates() {
		if t.ID == id {
			return t, true
		}
	}
	return RoleTemplate{}, false
}

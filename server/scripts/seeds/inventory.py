#!/usr/bin/env python3
"""Builds the feature inventory (server/scripts/seeds/INVENTORY.md) from a
seed coverage report (coverage.json written by `seed -profile report`).

Every table of the public schema lands in exactly one module: the rules below
are ordered, the first match wins, and anything unmatched is listed under
"Other" so nothing is skipped silently.

    python3 server/scripts/seeds/inventory.py <coverage.json> [<filler-run coverage.json>] > server/scripts/seeds/INVENTORY.md

The optional second report supplies the filler's per-table reasons (a report-only
run has none).
"""
import json
import re
import sys

# (module, web feature folders, server app clusters, table regex)
MODULES = [
    ("Identity: users, sign-in, 2FA, sessions", "auth account", "auth platformmfa platformuser",
     r"^(users|user_identities|user_mfa.*|sessions|refresh_tokens|personal_organizations|account_deletions|signup_events|idempotency_keys)$"),
    ("Organizations, members, invitations, ownership", "organization tenant", "tenant orgdeletion suspension",
     r"^(tenants|tenant_members|tenant_invitations|organization_.*|tenant_ownership_transfers|tenant_idle_lifecycle|tenant_limits|tenant_feature_denies)$"),
    ("Roles, permissions, groups (teams), data scope", "access-control", "accesscontrol datascope",
     r"^(roles|role_permissions|permissions|user_roles|groups|group_.*|user_accessible_assets|asset_access_grants|access_requests)$"),
    ("SSO, SCIM, identity providers", "sso sso-approvals scim-tokens", "scim",
     r"^(saml_.*|scim_.*|tenant_identity_providers|sso_pending_changes|platform_identity_provider)$"),
    ("API keys, service accounts, MCP access", "api-keys service-accounts mcp-oauth", "apikey mcpoauth",
     r"^(api_keys|mcp_.*)$"),
    ("Platform console (admins, settings, announcements, support)", "platform support-access announcements", "adminconsole platformrole supportaccess",
     r"^(admin_.*|platform_(?!content).*|support_.*|version_check_state|settings|operations|controller_leases|failure_breakers)$"),
    ("Modules, editions, limits", "limits", "module entitlement",
     r"^(modules|tenant_modules|tenant_module_grace|licenses)$"),
    ("Assets: inventory, types, identity, ownership, lifecycle", "assets asset-types asset-changes asset-lifecycle crown-jewels", "asset assetcanon assetfreshness lifecycle reclassify",
     r"^(assets|asset_(?!services|technolog|software|group|web|port|ip|domain|wildcard).*|collector_assets|name_resolutions|target_asset_type_mappings)$"),
    ("Asset groups", "asset-groups", "",
     r"^asset_group.*$"),
    ("Services, ports, addresses", "web-surface", "",
     r"^(asset_services|asset_ports|asset_port_queue|asset_ip_addresses|provider_address_.*)$"),
    ("Technologies and software (SBOM)", "components", "assettech technology",
     r"^(asset_technolog.*|asset_software.*|software_.*|cve_feed_products|tenant_sensor_products)$"),
    ("Relationships, business services and units", "relationships business-services business-units", "",
     r"^(asset_relationships|relationship_suggestions|business_.*|edge_links)$"),
    ("Attack surface / EASM: domains, DNS, certificates, lookalikes, page monitoring", "attack-surface", "easm easmdns certmonitor pagemon",
     r"^(easm_.*|asset_domain_.*|asset_wildcard_dns|verified_domains|ct_monitor_state|web_watches|web_snapshots|web_changes|web_alert_fingerprints)$"),
    ("Web endpoints and web evidence", "web-surface", "webendpoint webevidence webverify",
     r"^(web_endpoint.*|web_path_discovery_runs|asset_web_evidence.*|api_spec.*)$"),
    ("Findings: core, sources, locations, evidence, sightings", "findings", "finding ingest",
     r"^(findings|finding_(?!comments|activities|status_approvals|suppressions|severity|decision|closure|bulk|retest|approval|group_assign|issue_links|verification).*|definition_.*|taxonomy_entries)$"),
    ("Finding lifecycle: status, approvals, FP/risk acceptance, suppressions, sign-offs, comments", "closure-review closure-settings exceptions", "findinglifecycle closuremode adminapproval",
     r"^(finding_(comments|activities|status_approvals|suppressions|severity_requests|decision_.*|closure_proposals|bulk_dismissals|approval_digest_sent|group_assignments|verification_checklists)|suppression_.*|approval_.*|comment_reactions|lifecycle_.*|work_item_subscriptions|attachments)$"),
    ("Retests and validation", "validation", "retest retestcheck validation",
     r"^(finding_retest.*|validation_evidence|pentest_retests)$"),
    ("Vulnerability catalog / threat intel (CVE, KEV, EPSS, advisories)", "vulnerabilities threat-intel emerging-threats vuln-matching", "vulnfeed vulnmatch vulnevent threat threatalert",
     r"^(vulnerabilit.*|cve_records|kev_catalog|epss_.*|vuln_.*|advisory_card.*|threat_.*|iocs|ioc_matches|feed_.*|vex_statements)$"),
    ("Exposures and attack paths", "exposures", "exposure exposurebridge",
     r"^(exposure.*)$"),
    ("Remediation: tasks, campaigns, suggestions, tickets", "remediation remediation-hub ticket-mapping", "remediation ticketing ticketbridge ticketmap jira",
     r"^(remediation_.*|ticket_.*|finding_issue_links)$"),
    ("Priority, risk scoring, SLA", "priority-rules sla", "sla posture",
     r"^(priority_.*|risk_snapshots|scoring_change.*|sla_policies|asset_risk_.*|finding_priority_queue)$"),
    ("Compensating controls, compliance", "controls compliance", "compliance compliancecheck",
     r"^(compensating_control.*|compliance_.*|control_tests)$"),
    ("Scans: profiles, workflows, runs, schedules, windows, approvals", "scans scan-profiles scan-workflows scan-windows scanner-templates", "scan scanrun scanpolicy scanwindow scangov",
     r"^(scan(?!_zone)_.*|scans|scanner_templates|code_scan_settings|tool_duration_stats)$"),
    ("Scan zones and proxies", "scan-zones proxy-pools", "scanzone proxypool",
     r"^(scan_zone.*|instance_scan_zone.*|proxy_.*)$"),
    ("Sensors: enrollment, keys, heartbeats, commands, ingest", "sensors", "sensor sensorgrant sensorpairing command ingestqueue",
     r"^(sensor_.*|instance_enrollment_tokens|command.*|ingest_.*|durable_jobs)$"),
    ("Tools, capabilities, content packs, wordlists", "tools tool-sources capabilities content-catalog content-rules wordlists", "tool toolsource capability contentpack contentsource contentrule wordlist",
     r"^(tools|tool_.*|capabilities|content_.*|platform_content.*|tenant_content_rules|tenant_tool_.*|tenant_wordlists)$"),
    ("Scope, authorization letters, scope targets", "scope scope-letters scoping", "scope scopeauth scopenames",
     r"^(scope_.*|authorization_letters)$"),
    ("CI: pipelines, runs, gates, trust configs, repositories", "ci-runners repositories branch-status scm-connections", "cirun codescan scmapp",
     r"^(ci_.*|repository_branches|asset_repositories|scm_.*|finding_branch_occurrences)$"),
    ("Integrations and notifications", "integrations notifications", "integration notification",
     r"^(integration.*|notification.*|event_types)$"),
    ("Pentest campaigns and reports", "pentest reports", "",
     r"^(pentest_.*|report_schedules)$"),
    ("Bug bounty programs", "programs", "bountyprogram programfeed programtarget",
     r"^(bounty_.*|public_programs|program_feed_.*|asset_program_links)$"),
    ("Attack simulation, threat models, CTEM cycles, attacker profiles", "simulation threat-model cycles ctem-maturity", "attack threatmodel",
     r"^(attack_.*|attacker_profiles|technique_applicability|threat_model.*|ctem_cycle.*)$"),
    ("Exploration (AI hunting) and AI triage", "exploration ai-triage", "exploration aitriage aiknowledge aipolicy tenantai",
     r"^(exploration.*|ai_.*|tenant_ai_settings)$"),
    ("Automation and workflows", "workflows", "automation",
     r"^(automation.*)$"),
    ("Dashboards, saved views, nav pins, reports", "dashboard dashboards saved-views nav-pins security-overview my-work", "dashboard securityoverview savedview navpin",
     r"^(dash_.*|dashboard_audience|user_dashboards|saved_views|nav_pins)$"),
    ("Audit log", "activity", "audit",
     r"^(audit_.*)$"),
    ("Credentials and secret store", "credentials secret-store", "tasksecret",
     r"^(credentials|storage_blob_deletions)$"),
    ("Import mappings and source retirement", "import-mappings", "importmapping findingimport sourceretire",
     r"^(import_mapping.*|source_retirement.*)$"),
    ("Runtime telemetry, edge sync, trust between organizations", "", "edgesync orgtrust orgrelay",
     r"^(runtime_telemetry_events|edge_sync_objects|tenant_trust.*)$"),
    ("Framework tables", "", "", r"^(schema_migrations.*)$"),
]


def main():
    rep = json.load(open(sys.argv[1]))
    tables = {t["table"]: t for t in rep["tables"]}
    filler = {f["table"]: f for f in rep.get("filler") or []}
    if len(sys.argv) > 2:
        for f in json.load(open(sys.argv[2])).get("filler") or []:
            filler.setdefault(f["table"], f)
    assigned = {}
    for name in sorted(tables):
        for i, (_, _, _, rx) in enumerate(MODULES):
            if re.match(rx, name):
                assigned.setdefault(i, []).append(name)
                break
        else:
            assigned.setdefault(-1, []).append(name)

    out = []
    w = out.append
    w("# Feature inventory and seed coverage")
    w("")
    w("Generated by `server/scripts/seeds/inventory.py` from the coverage report of")
    w("`seed -profile full` (see README.md). Each module lists its tables, the rows the")
    w("synthetic tenants hold, how many columns have at least one value, and where the rows")
    w("came from: `api` (the product API, validation ran), `filler` (schema-driven SQL, no")
    w("application validation), `api+filler`, or nothing. Platform-wide tables (no tenant")
    w("column and no tenant parent) show the row count of the whole database.")
    w("")
    w(f"Database size after the run: {rep.get('db_size', '?')}.")
    w("")
    w("## Summary")
    w("")
    w("| Module | Tables | With rows | Covered | Web features | Server clusters |")
    w("|---|---:|---:|---|---|---|")
    order = list(range(len(MODULES))) + [-1]
    for i in order:
        names = assigned.get(i, [])
        if not names:
            continue
        mod = MODULES[i] if i >= 0 else ("Other (unassigned)", "", "", "")
        with_rows = sum(1 for n in names if tables[n]["rows"] > 0)
        cov = "yes" if with_rows == len(names) else ("partly" if with_rows else "no")
        w(f"| {mod[0]} | {len(names)} | {with_rows} | {cov} | {mod[1]} | {mod[2]} |")
    w("")
    for i in order:
        names = assigned.get(i, [])
        if not names:
            continue
        mod = MODULES[i] if i >= 0 else ("Other (unassigned)", "", "", "")
        w(f"## {mod[0]}")
        w("")
        w("| Table | Scope | Rows | Columns filled | Source | Not seeded because |")
        w("|---|---|---:|---:|---|---|")
        for n in names:
            t = tables[n]
            f = filler.get(n, {})
            why = f.get("skipped", "") if t["rows"] == 0 else ""
            if t["rows"] == 0 and f.get("last_error"):
                why = "filler refused: " + f["last_error"].split("\n")[0][:140]
            why = why.replace("|", "/")
            filled = f'{t.get("columns_filled", 0)}/{t["columns"]}' if t["scope"] != "global" else ""
            w(f'| {n} | {t["scope"]} | {t["rows"]} | {filled} | {t.get("source", "")} | {why} |')
        w("")
    print("\n".join(out))


if __name__ == "__main__":
    main()

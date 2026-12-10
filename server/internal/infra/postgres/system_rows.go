package postgres

// Platform system rows.
//
// Starter scan profiles and starter scan workflows are platform rows that
// every organization can see and run. A row is a platform system row only
// when its system flag is set AND it is owned by the system tenant: the flag
// alone does not make a row shared. A tenant's own row that carries the flag
// is an ordinary row of that tenant, visible to and used by its owner only.
//
// Every query that shares system rows across tenants uses these predicates
// instead of the flag column. tools/lint/tenantsql fails on an
// `OR <flag>` branch spelled any other way.
//
// They are constants (not functions) so the tenantsql check can fold them
// into the SQL it inspects.

// sqlSystemTenantID is the system tenant (tenant.SystemTenantID) as a SQL
// literal. TestSystemRowPredicatesUseSystemTenant keeps the two equal.
const sqlSystemTenantID = "'00000000-0000-0000-0000-000000000000'::uuid"

// sqlSystemScanProfile is true for a platform system scan profile. Use it
// unqualified, in a scope where scan_profiles is the only table with
// is_system and tenant_id columns.
const sqlSystemScanProfile = "(is_system AND tenant_id = " + sqlSystemTenantID + ")"

// sqlSystemScanWorkflow is true for a platform system scan workflow
// (a starter template). Use it unqualified, in a scope where scan_workflows
// is the only table with is_system_template and tenant_id columns.
const sqlSystemScanWorkflow = "(is_system_template AND tenant_id = " + sqlSystemTenantID + ")"

-- lock-ok(dml): two rows by primary key, in a table with a handful of rows per organization
UPDATE roles r
SET name = n.name, description = n.description
FROM (VALUES
    ('00000000-0000-0000-0000-000000000011'::uuid, 'Remediator', 'Fixer',
     'Fixes the findings of their team and those assigned to them; never closes, verifies or re-scores'),
    ('00000000-0000-0000-0000-000000000012'::uuid, 'Remediation lead', 'Fix lead',
     'A fixer who also assigns findings and plans remediation tasks')
) AS n(id, old_name, name, description)
WHERE r.id = n.id AND r.tenant_id IS NULL AND r.name = n.old_name;

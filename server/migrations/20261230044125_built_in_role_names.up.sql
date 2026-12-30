-- The built-in roles `fixer` and `fix_lead` are called Remediator and
-- Remediation lead. Only the name and description people read change: the ids,
-- slugs, rights and holders stay, and so does every role of an organization,
-- also one with the same name.
--
-- lock-ok(dml): two rows by primary key, in a table with a handful of rows per organization
UPDATE roles r
SET name = n.name, description = n.description
FROM (VALUES
    ('00000000-0000-0000-0000-000000000011'::uuid, 'Fixer', 'Remediator',
     'Remediates the findings of their team and those assigned to them; never closes, verifies or re-scores'),
    ('00000000-0000-0000-0000-000000000012'::uuid, 'Fix lead', 'Remediation lead',
     'A remediator who also assigns findings and plans remediation tasks')
) AS n(id, old_name, name, description)
WHERE r.id = n.id AND r.tenant_id IS NULL AND r.name = n.old_name;

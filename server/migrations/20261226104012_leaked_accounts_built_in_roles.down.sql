-- lock-ok(dml): one row, by the primary key (id)
UPDATE permissions SET name = 'View Credentials', description = 'View leaked credentials'
 WHERE id = 'findings:credentials:read';
-- lock-ok(dml): one row, by the primary key (id)
UPDATE permissions SET name = 'Manage Credentials', description = 'Update credential records'
 WHERE id = 'findings:credentials:write';
-- lock-ok(dml): one row, by the primary key (id)
UPDATE permissions SET name = 'Reveal Credential Secrets', description = 'Reveal the plaintext secret of a leaked credential (audited)'
 WHERE id = 'findings:credentials:reveal';

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('00000000-0000-0000-0000-000000000003', 'findings:credentials:read'),
       ('00000000-0000-0000-0000-000000000004', 'findings:credentials:read')
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- Leaked accounts name people, so they are no longer open to everybody in an
-- organization: the built-in Member and Viewer roles lose
-- findings:credentials:read. Owners and administrators keep it. Roles an
-- organization made itself are not changed; one with this permission gives
-- the access back.
-- lock-ok(dml): at most two rows, by the unique key (role_id, permission_id)
DELETE FROM role_permissions
 WHERE role_id IN ('00000000-0000-0000-0000-000000000003', '00000000-0000-0000-0000-000000000004')
   AND permission_id = 'findings:credentials:read';

-- The words the roles page shows.
-- lock-ok(dml): one row, by the primary key (id)
UPDATE permissions SET name = 'See leaked accounts',
       description = 'See which accounts were leaked, where and when. Passwords stay hidden.'
 WHERE id = 'findings:credentials:read';
-- lock-ok(dml): one row, by the primary key (id)
UPDATE permissions SET name = 'Handle leaked accounts',
       description = 'Import leaked accounts, close them, reopen them.'
 WHERE id = 'findings:credentials:write';
-- lock-ok(dml): one row, by the primary key (id)
UPDATE permissions SET name = 'Show leaked passwords',
       description = 'Open the stored password of a leaked account, one at a time. Each time is written to the audit log.'
 WHERE id = 'findings:credentials:reveal';

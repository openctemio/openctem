-- Members lose the right again; only notices of this migration that nobody has read go.
-- lock-ok(dml): one role row and the rows of this one notice.
DELETE FROM role_permissions
WHERE role_id = '00000000-0000-0000-0000-000000000003' AND permission_id = 'ai_knowledge:read';

DELETE FROM notifications n
WHERE n.message_code = 'ai_knowledge.members_read'
  AND NOT EXISTS (SELECT 1 FROM notification_reads r WHERE r.notification_id = n.id)
  AND NOT EXISTS (SELECT 1 FROM notification_state s
                  WHERE s.tenant_id = n.tenant_id AND s.user_id = n.audience_id AND s.last_read_all_at >= n.created_at);

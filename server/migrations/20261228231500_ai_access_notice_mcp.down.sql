-- Takes back only the notices of this migration that nobody has read.
-- lock-ok(dml): a few rows of this one notice.
DELETE FROM notifications n
WHERE n.message_code = 'ai_access.choose' AND n.message_params ->> 'over' = 'mcp'
  AND NOT EXISTS (SELECT 1 FROM notification_reads r WHERE r.notification_id = n.id)
  AND NOT EXISTS (SELECT 1 FROM notification_state s
                  WHERE s.tenant_id = n.tenant_id AND s.user_id = n.audience_id AND s.last_read_all_at >= n.created_at);

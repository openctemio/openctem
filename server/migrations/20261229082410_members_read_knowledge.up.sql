-- Members read the AI knowledge that is approved, in use and open to them
-- (docs/architecture/ai-knowledge.md). Drafts, waiting, refused and disabled texts
-- stay with ai_knowledge:manage, and so do restricted folders that name no team.
-- Custom roles do not change.
-- This widens who reads: the owners and administrators of the organizations where a
-- folder really became readable are told once, with where to look.
-- lock-ok(dml): one role row, one notice for each owner and administrator.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, 'ai_knowledge:read' FROM roles r
WHERE r.id = '00000000-0000-0000-0000-000000000003' AND r.is_system
ON CONFLICT DO NOTHING;

INSERT INTO notifications (tenant_id, audience, audience_id, notification_type, title, body, severity,
                           resource_type, url, message_code, message_params)
SELECT k.tenant_id, 'user', m.user_id, 'member_lifecycle', 'Members can read AI knowledge now',
       'Folders every member can read now: ' || k.folders || '. Check them, or limit a folder to teams. Restricted folders are not among them.',
       'medium', 'membership', '/settings/ai/knowledge', 'ai_knowledge.members_read',
       jsonb_build_object('folders', k.folders)
FROM (
    SELECT s.tenant_id, count(*) AS folders
    FROM ai_knowledge_sources s
    WHERE s.status = 'approved' AND s.visibility = 'organization' AND s.data_class = 'internal'
      AND EXISTS (SELECT 1 FROM ai_knowledge_documents d
                  WHERE d.tenant_id = s.tenant_id AND d.source_id = s.id AND d.status = 'approved')
    GROUP BY s.tenant_id
) k
JOIN tenant_members m ON m.tenant_id = k.tenant_id AND m.status = 'active'
JOIN users u ON u.id = m.user_id AND u.status = 'active'
JOIN v_user_effective_role ver ON ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id AND ver.role IN ('owner', 'admin')
WHERE NOT EXISTS (SELECT 1 FROM notifications n
                  WHERE n.tenant_id = k.tenant_id AND n.audience = 'user' AND n.audience_id = m.user_id
                    AND n.message_code = 'ai_knowledge.members_read');

-- Before these permissions only owners and administrators could manage AI, and
-- they still can. A custom role that was given one of them since loses it.
DELETE FROM role_permissions
WHERE permission_id IN ('ai_settings:read', 'ai_settings:limit', 'ai_access:manage', 'ai_connections:manage');
DELETE FROM permissions
WHERE id IN ('ai_settings:read', 'ai_settings:limit', 'ai_access:manage', 'ai_connections:manage');

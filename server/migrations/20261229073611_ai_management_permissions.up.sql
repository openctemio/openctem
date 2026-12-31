-- Managing AI gets permissions of its own (docs/specs/ai-rights.md). Until now
-- only the owner and administrator roles could, and could not hand it on.
--
-- Only the built-in owner and administrator roles get them. No custom role
-- changes, also none that was copied from the administrator: who edits it
-- decides. That an AI application, an AI agent, an API key or a service account
-- never holds one is a rule of the server, not of these rows.
--
-- Live impact: four rows in permissions, eight in role_permissions.
INSERT INTO permissions (id, module_id, name, description, is_active, created_at)
VALUES
    ('ai_settings:read', 'ai_triage', 'See AI settings',
        'See how AI is set up: provider, limits, queue and the rules for outside AI applications. Never the key of the provider', true, now()),
    ('ai_settings:limit', 'ai_triage', 'Pause AI and lower its limits',
        'Pause AI, turn parts of it off and lower its limits. Turning on and raising stay with owners and administrators', true, now()),
    ('ai_access:manage', 'ai_triage', 'Choose who can use AI',
        'Put people and groups on the list of who can use AI, or take them off. Gives at most the level the person has on that list', true, now()),
    ('ai_connections:manage', 'ai_triage', 'See and end people''s AI connections',
        'See the AI applications that members connected, end a connection or let it do less', true, now())
ON CONFLICT (id) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
CROSS JOIN (VALUES ('ai_settings:read'), ('ai_settings:limit'), ('ai_access:manage'), ('ai_connections:manage')) AS p (id)
WHERE r.id IN ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000002')
ON CONFLICT (role_id, permission_id) DO NOTHING;

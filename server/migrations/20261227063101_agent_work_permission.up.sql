-- The last of these files: nobody can give work before it.
-- Taking work: for everybody who may ask AI about a finding today. A role gets
-- nothing done with it before its person agrees on the page of a connection.
INSERT INTO permissions (id, module_id, name, description, is_active, created_at)
VALUES
    ('ai_work:take', 'ai_triage', 'Give work to own AI agents',
        'Let an AI agent the person connected themselves take the work they give it', true, now())
ON CONFLICT (id) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT role_id, 'ai_work:take' FROM role_permissions WHERE permission_id = 'ai_triage:trigger'
ON CONFLICT (role_id, permission_id) DO NOTHING;

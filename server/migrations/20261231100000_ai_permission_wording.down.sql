-- The names and descriptions as they were before.

-- lock-ok(dml): nine rows of a small table with no tenant data.
UPDATE permissions p SET name = v.name, description = v.description
FROM (VALUES
    ('ai_triage:trigger', 'ai:work:assign', 'Trigger AI Triage',
     'Run AI triage on findings'),
    ('ai_work:take', 'ai:work:assign_own', 'Give work to own AI agents',
     'Let an AI agent the person connected themselves take the work they give it'),
    ('ai_triage:read', 'ai:runs:read', 'View AI Triage',
     'View AI triage results'),
    ('ai_knowledge:read', 'ai:knowledge:read', 'View AI Knowledge',
     'View the knowledge sources AI agents may retrieve and preview what an AI agent would retrieve'),
    ('ai_knowledge:manage', 'ai:knowledge:manage', 'Manage AI Knowledge',
     'Add, approve, reject, disable and delete knowledge sources and documents for AI agents'),
    ('ai_settings:read', 'ai:settings:read', 'See AI settings',
     'See how AI is set up: provider, limits, queue and the rules for outside AI applications. Never the key of the provider'),
    ('ai_settings:limit', 'ai:settings:limit', 'Pause AI and lower its limits',
     'Pause AI, turn parts of it off and lower its limits. Turning on and raising stay with owners and administrators'),
    ('ai_access:manage', 'ai:access:manage', 'Choose who can use AI',
     'Put people and groups on the list of who can use AI, or take them off. Gives at most the level the person has on that list'),
    ('ai_connections:manage', 'ai:connections:manage', 'See and end people''s AI connections',
     'See the AI applications that members connected, end a connection or let it do less')
) AS v (old_id, new_id, name, description)
WHERE p.id IN (v.old_id, v.new_id);

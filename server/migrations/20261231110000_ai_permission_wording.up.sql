-- The names and descriptions people read for the nine AI permissions. The
-- stored permission names are not changed here, and nobody gains or loses a
-- right. Running it again changes nothing.

-- lock-ok(dml): nine rows of a small table with no tenant data.
UPDATE permissions p SET name = v.name, description = v.description
FROM (VALUES
    ('ai_triage:trigger', 'ai:work:assign', 'Give findings to AI',
     'Ask the organization''s AI to check findings. Counts against the shared limit'),
    ('ai_work:take', 'ai:work:assign_own', 'Give work to their own AI app',
     'Give findings to the AI application the person connected. Also needs Give findings to AI'),
    ('ai_triage:read', 'ai:runs:read', 'See what AI read and what it cost',
     'Open one AI run: the data sent, the model and the cost'),
    ('ai_knowledge:read', 'ai:knowledge:read', 'Read AI knowledge',
     'Read the documents in use for AI that are open to the person'),
    ('ai_knowledge:manage', 'ai:knowledge:manage', 'Add and approve AI knowledge',
     'Add, approve, turn off and delete the documents AI answers from'),
    ('ai_settings:read', 'ai:settings:read', 'See AI settings',
     'See how AI is set up and what waits in the queue. Never the provider''s key'),
    ('ai_settings:limit', 'ai:settings:limit', 'Pause AI and lower its limits',
     'Only tightens. Turning on and raising stay with owners and administrators'),
    ('ai_access:manage', 'ai:access:manage', 'Choose who can use AI',
     'Add people to the list of who can use AI or take them off. Not for yourself, and not above your own level'),
    ('ai_connections:manage', 'ai:connections:manage', 'See and end people''s AI connections',
     'See, end or narrow the AI applications other people connected')
) AS v (old_id, new_id, name, description)
WHERE p.id IN (v.old_id, v.new_id);

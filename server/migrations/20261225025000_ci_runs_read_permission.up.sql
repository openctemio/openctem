-- scans:ci:runs:read: reading the CI runs of the repositories in the holder's
-- data scope and their verdict, without the CI trust rules, connections and
-- gate policies that scans:ci:read also opens.
--
-- Only the catalog entry. No role, API key or AI connection gets it here:
-- everyone who reads runs today does so with scans:ci:read and keeps that.
INSERT INTO permissions (id, module_id, name, description, is_active, created_at)
VALUES
    ('scans:ci:runs:read', 'scans', 'View CI Runs Only',
     'See the CI runs of repositories in their data scope and why a run failed, without CI connections, trust rules and gate policies', true, now())
ON CONFLICT (id) DO NOTHING;

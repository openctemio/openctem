-- A stored day of the open-finding history records the counting rule it was
-- written with (docs/specs/figures-agree.md).
--
-- NULL = the first rule: held findings, compliance findings and findings on
-- private program assets were counted as open. 2 = they are left out, as in every
-- current figure. A stored day is history: it keeps its count, and a trend marks
-- the first day of the new rule.
--
-- Live impact: one nullable column on risk_snapshots (no rewrite).
ALTER TABLE risk_snapshots ADD COLUMN IF NOT EXISTS open_rule smallint;

COMMENT ON COLUMN risk_snapshots.open_rule IS
    'Counting rule of the open counts: NULL = held, compliance and private program findings counted; 2 = left out.';

-- expand-contract-ok: the column only marks a day on a chart; no figure is lost
ALTER TABLE risk_snapshots DROP COLUMN IF EXISTS open_rule;

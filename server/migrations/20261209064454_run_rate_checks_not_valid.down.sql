ALTER TABLE automations DROP CONSTRAINT IF EXISTS chk_automations_run_counters;
ALTER TABLE attack_simulations DROP CONSTRAINT IF EXISTS chk_attack_simulations_rates;
COMMENT ON COLUMN attack_simulations.detection_rate IS NULL;
COMMENT ON COLUMN attack_simulations.prevention_rate IS NULL;

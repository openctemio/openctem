-- Run statistics stay within their range.
--   attack_simulations.detection_rate / prevention_rate are fractions in 0..1
--   (the mean over the simulation's runs), never percentages.
--   automations: no counter is negative and successes + failures never exceed
--   the total, so a success rate derived from them stays within 0..100 %.
-- Added NOT VALID: new and updated rows are checked at once, existing rows
-- are not scanned here (the next migration validates). No row is rewritten.
ALTER TABLE attack_simulations DROP CONSTRAINT IF EXISTS chk_attack_simulations_rates;
ALTER TABLE attack_simulations
    ADD CONSTRAINT chk_attack_simulations_rates
    CHECK (detection_rate >= 0 AND detection_rate <= 1
       AND prevention_rate >= 0 AND prevention_rate <= 1) NOT VALID;

ALTER TABLE automations DROP CONSTRAINT IF EXISTS chk_automations_run_counters;
ALTER TABLE automations
    ADD CONSTRAINT chk_automations_run_counters
    CHECK (total_runs >= 0 AND successful_runs >= 0 AND failed_runs >= 0
       AND successful_runs + failed_runs <= total_runs) NOT VALID;

COMMENT ON COLUMN attack_simulations.detection_rate IS
    'Share of runs a control detected: a fraction in 0..1 (mean over all runs), not a percentage';
COMMENT ON COLUMN attack_simulations.prevention_rate IS
    'Share of runs a control prevented: a fraction in 0..1 (mean over all runs), not a percentage';

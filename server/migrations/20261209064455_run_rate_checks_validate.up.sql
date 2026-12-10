-- Validate the run statistic checks added NOT VALID by run_rate_checks_not_valid.
-- VALIDATE scans under SHARE UPDATE EXCLUSIVE in its own migration (its own
-- transaction): reads and writes go on meanwhile.
--
-- Rows written by the API are always in range. A database that holds rows
-- outside the range (written by hand or by a synthetic data tool) keeps the
-- check NOT VALID, with a notice, instead of failing the upgrade: this
-- migration changes no data. The API clamps such values when it reads them
-- and writes them back in range on the next run; a separate, approved data
-- change repairs the rest and validates.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM attack_simulations
        WHERE NOT (detection_rate >= 0 AND detection_rate <= 1
               AND prevention_rate >= 0 AND prevention_rate <= 1)
    ) THEN
        ALTER TABLE attack_simulations VALIDATE CONSTRAINT chk_attack_simulations_rates;
    ELSE
        RAISE NOTICE 'attack_simulations has rates outside 0..1: chk_attack_simulations_rates stays NOT VALID';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM automations
        WHERE NOT (total_runs >= 0 AND successful_runs >= 0 AND failed_runs >= 0
               AND successful_runs + failed_runs <= total_runs)
    ) THEN
        ALTER TABLE automations VALIDATE CONSTRAINT chk_automations_run_counters;
    ELSE
        RAISE NOTICE 'automations has inconsistent run counters: chk_automations_run_counters stays NOT VALID';
    END IF;
END
$$;

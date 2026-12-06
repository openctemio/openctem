-- Dashboard facts: plan the per-asset recompute once.
--
-- dash_process_dirty calls dash_recompute_asset and
-- compliance_posture_recompute once per dirty asset. Under the default
-- plan_cache_mode the plpgsql plan cache kept choosing custom plans for their
-- one large statement, so every call planned it again: at 500k findings and
-- 50k assets, planning was about 85 % of a claim (200 assets: 2.9 s with
-- custom plans, 0.45 s with the generic plan; same facts written). Both
-- statements were written for a generic plan (each arm of the base CTE is
-- its own index condition on tenant_id and asset_id), so the functions pin
-- it. The setting applies only while these functions run.
--
-- A later CREATE OR REPLACE of either function drops this setting unless it
-- repeats it; TestDashboardRecomputeGenericPlan_DB checks it is there.
ALTER FUNCTION dash_recompute_asset(uuid, uuid) SET plan_cache_mode = force_generic_plan;
ALTER FUNCTION compliance_posture_recompute(uuid, uuid) SET plan_cache_mode = force_generic_plan;

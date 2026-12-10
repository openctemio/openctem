DO $$
BEGIN
    CREATE UNIQUE INDEX uq_assets_ext ON public.assets (tenant_id, external_id);
EXCEPTION WHEN duplicate_table THEN NULL;
END $$;

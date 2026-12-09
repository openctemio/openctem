ALTER TABLE public."assets" ADD CONSTRAINT chk_assets_kind CHECK (kind IN ('host', 'web; app'));

-- lock-ok(type): varchar(64) to text is binary compatible, no table rewrite
ALTER TABLE tenant_feature_denies ALTER COLUMN feature TYPE text;

-- Asset technologies tied to the software they name (docs/architecture/asset-technologies.md,
-- "Software and findings"). A version-match finding is built on an asset_software link; the
-- technology that names the same product now records it, so the Technologies tab and the
-- Findings tab of an asset agree.
--
-- product_id: the software product (software_products.id) a current, established, non-package
--   asset_software link of the asset names; NULL when no link backs the technology. No foreign
--   key: a product that is gone only means no link backs the row any more.
-- in_set: true when the asset's reconciled technologies set shows the technology (what set
--   reconciliation writes); false when only a current software link keeps it (a technology the
--   probe no longer reports, or software a service banner named), so set reconciliation never
--   reads it as part of the set it resolves.
--
-- asset_software.gone_at: when the source that made a link looked again and no longer saw the
--   software (an HTTP probe's full reading of the asset without the technology the link came
--   from). A gone link is not current: the version matcher creates no finding from it, and the
--   findings built on it lose their basis (observation stale) until a sighting brings it back
--   (a sighting clears gone_at).
--
-- Adding a nullable column and a boolean with a constant default is a catalog-only change: no
-- table rewrite, only a brief ACCESS EXCLUSIVE lock.
ALTER TABLE asset_technologies
    ADD COLUMN product_id UUID,
    ADD COLUMN in_set     BOOLEAN NOT NULL DEFAULT true;

COMMENT ON COLUMN asset_technologies.product_id IS
    'Software product of the current asset_software link that names this technology; NULL when none. Findings reach it through findings.component_id (the link''s version).';
COMMENT ON COLUMN asset_technologies.in_set IS
    'true: the reconciled technologies set shows it; false: kept only because a current software link names it.';

ALTER TABLE asset_software ADD COLUMN gone_at TIMESTAMPTZ;
COMMENT ON COLUMN asset_software.gone_at IS
    'When the source that made the link observed the asset again without the software; NULL while observed. A gone link is not current for the version matcher.';

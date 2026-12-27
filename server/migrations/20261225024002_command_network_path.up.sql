-- The network path of a claimed scan, retest or validate job
-- (docs/specs/proxy-pool-destination.md): direct, public:<pool id> or
-- all:<pool id>. It counts only for the claim it was written for, that is while
-- network_path_epoch = lease_epoch; otherwise, and for jobs claimed before this
-- migration, the path is not known.
--
-- Live impact: two nullable columns without a default (catalog only).
ALTER TABLE commands
    ADD COLUMN network_path text,
    ADD COLUMN network_path_epoch integer;

COMMENT ON COLUMN commands.network_path IS
    'How the claiming sensor reaches the targets: direct, public:<pool id> or all:<pool id>. Valid only while network_path_epoch = lease_epoch; NULL: not known.';
COMMENT ON COLUMN commands.network_path_epoch IS
    'The lease epoch network_path was written for.';

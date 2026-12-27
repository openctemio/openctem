-- When people were told that sensors use this pool and nobody said where it
-- leads (docs/specs/proxy-pool-destination.md, R15). NULL: not yet.
-- Nullable, no default: adding it rewrites nothing and takes no long lock.
ALTER TABLE proxy_pools ADD COLUMN IF NOT EXISTS reach_notice_at timestamptz;

COMMENT ON COLUMN proxy_pools.reach_notice_at IS
    'When people were told that nobody said where this pool leads; NULL: not yet.';

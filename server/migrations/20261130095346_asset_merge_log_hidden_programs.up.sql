-- The private programs that hid a merged asset at the time of the merge
-- (RFC-065 §15.3): the asset was program-only and linked only to private
-- programs. The merge log names the merged asset only to readers who may see
-- one of these programs (a member, an organization owner); empty = the asset
-- was hidden from no one. The merged asset is deleted by the merge, so this
-- is recorded when the merge runs. Adding a column with a constant default
-- rewrites nothing.
ALTER TABLE asset_merge_log
    ADD COLUMN IF NOT EXISTS merged_hidden_programs uuid[] NOT NULL DEFAULT '{}';

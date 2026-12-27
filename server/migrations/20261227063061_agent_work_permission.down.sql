-- Going back starts here, so it is refused here, before anything is taken away.
-- Work that is still open would be left without anybody who can end it, and two
-- agents on one finding do not fit the index that comes back next.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM ai_run_handoffs WHERE open) THEN
        RAISE EXCEPTION 'work given to connected agents is still open: stop it first';
    END IF;
END;
$$;
DELETE FROM role_permissions WHERE permission_id = 'ai_work:take';
DELETE FROM permissions WHERE id = 'ai_work:take';

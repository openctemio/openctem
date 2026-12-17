-- retest_auto_resolve_never_chosen (down)
--
-- Nothing to undo: the removed key held the old creation default, which
-- nobody chose; writing false back would read as a choice. An organization
-- that wants confirmed retests to wait for a person saves auto_resolve false.
SELECT 1;

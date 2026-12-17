-- vuln_matching_never_chosen (down)
--
-- Nothing to undo: the false it replaced was nobody's choice, and writing it
-- back would read as one. An organization that wants matching off saves
-- enabled=false in Settings > Vulnerability matching.
SELECT 1;

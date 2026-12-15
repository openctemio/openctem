-- Nothing to undo: bigint holds every integer value and narrowing could fail
-- on a counter above 2147483647. The counters stay bigint.
SELECT 1;

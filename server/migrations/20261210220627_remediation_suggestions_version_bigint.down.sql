-- Nothing to undo: bigint holds every integer value and narrowing could fail
-- on a version above 2147483647. The version stays bigint.
SELECT 1;

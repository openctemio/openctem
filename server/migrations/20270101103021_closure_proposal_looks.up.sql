-- How many clean looks in a row stand behind a waiting close. A proposal that
-- was waiting before this column keeps NULL: the number was never counted, so
-- the page leaves it out instead of making one up.
ALTER TABLE finding_closure_proposals ADD COLUMN IF NOT EXISTS looks integer;

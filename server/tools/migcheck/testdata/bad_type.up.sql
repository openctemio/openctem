ALTER TABLE findings ALTER COLUMN score TYPE numeric(5,2) USING score::numeric(5,2);

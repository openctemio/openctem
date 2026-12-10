WITH moved AS (SELECT id FROM assets WHERE kind = 'x')
UPDATE assets a SET kind = 'y' FROM moved WHERE a.id = moved.id;

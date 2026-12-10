-- lock-ok(dml):
UPDATE modules SET is_active = false WHERE id = 'retired';

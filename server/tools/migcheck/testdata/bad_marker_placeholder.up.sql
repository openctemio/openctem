-- lock-ok(dml): <reason>
UPDATE modules SET is_active = false WHERE id = 'retired';

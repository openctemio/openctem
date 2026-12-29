-- The choices of restricted stay; the connection they are for is forgotten.
SET LOCAL lock_timeout = '2s';

UPDATE tenant_ai_settings SET assistant = assistant - 'restricted_for' WHERE assistant ? 'restricted_for';

UPDATE tenant_ai_settings s
   SET use_cases = (SELECT jsonb_object_agg(u.key, CASE WHEN jsonb_typeof(u.value) = 'object' THEN u.value - 'restricted_for' ELSE u.value END)
                      FROM jsonb_each(s.use_cases) u)
 WHERE jsonb_typeof(s.use_cases) = 'object'
   AND EXISTS (SELECT 1 FROM jsonb_each(s.use_cases) u WHERE jsonb_typeof(u.value) = 'object' AND u.value ? 'restricted_for');

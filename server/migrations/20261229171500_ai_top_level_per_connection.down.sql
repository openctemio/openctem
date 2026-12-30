-- The connection a choice of restricted is for is forgotten. The class is left as it was
-- chosen, except for an own provider where the choice has ended (another provider,
-- address or model since): there it is lowered to internal, which is what is sent, so
-- that neither the version before nor another upgrade takes it for a choice.
SET LOCAL lock_timeout = '2s';

UPDATE tenant_ai_settings
   SET assistant = (assistant || CASE
           WHEN source = 'own' AND assistant->>'ceiling' = 'restricted'
                AND (assistant#>>'{restricted_for,connection}', COALESCE(assistant#>>'{restricted_for,provider}', ''),
                     COALESCE(assistant#>>'{restricted_for,base_url}', ''), COALESCE(assistant#>>'{restricted_for,model}', ''))
                    IS DISTINCT FROM ('own', provider, base_url, model)
           THEN '{"ceiling": "internal"}'::jsonb ELSE '{}'::jsonb END) - 'restricted_for'
 WHERE assistant ? 'restricted_for' OR (source = 'own' AND assistant->>'ceiling' = 'restricted');

UPDATE tenant_ai_settings s
   SET use_cases = (
           SELECT jsonb_object_agg(u.key, CASE
                      WHEN jsonb_typeof(u.value) <> 'object' THEN u.value
                      WHEN s.source = 'own' AND u.value->>'ceiling' = 'restricted'
                           AND (u.value#>>'{restricted_for,connection}', COALESCE(u.value#>>'{restricted_for,provider}', ''),
                                COALESCE(u.value#>>'{restricted_for,base_url}', ''), COALESCE(u.value#>>'{restricted_for,model}', ''))
                               IS DISTINCT FROM ('own', s.provider, s.base_url, s.model)
                      THEN (u.value || '{"ceiling": "internal"}') - 'restricted_for'
                      ELSE u.value - 'restricted_for' END)
             FROM jsonb_each(s.use_cases) u)
 WHERE jsonb_typeof(s.use_cases) = 'object'
   AND EXISTS (SELECT 1 FROM jsonb_each(s.use_cases) u
                WHERE jsonb_typeof(u.value) = 'object'
                  AND (u.value ? 'restricted_for' OR (s.source = 'own' AND u.value->>'ceiling' = 'restricted')));

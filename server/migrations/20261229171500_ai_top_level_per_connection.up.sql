-- Data class restricted counts only for the AI connection it was chosen for
-- (docs/architecture/ai-use-cases.md). The choices that exist name theirs here:
--   own provider        the provider, address and model of today, for the assistant
--                       and every use case;
--   platform's model    use cases only (the assistant never sent it restricted
--                       data): kept until that model changes. The server adds the
--                       model's name at its next start.
-- No other setting is changed.
--
-- Live impact: at most one row for each organization, only those with restricted.
SET LOCAL lock_timeout = '2s';

UPDATE tenant_ai_settings
   SET assistant = assistant || jsonb_build_object('restricted_for',
           jsonb_build_object('connection', 'own', 'provider', provider, 'base_url', base_url, 'model', model))
 WHERE source = 'own' AND assistant->>'ceiling' = 'restricted';

UPDATE tenant_ai_settings s
   SET use_cases = (
           SELECT jsonb_object_agg(u.key, CASE WHEN u.value->>'ceiling' = 'restricted'
                      THEN u.value || jsonb_build_object('restricted_for', CASE s.source
                               WHEN 'own' THEN jsonb_build_object('connection', 'own', 'provider', s.provider, 'base_url', s.base_url, 'model', s.model)
                               ELSE '{"connection": "platform", "kept": true}'::jsonb END)
                      ELSE u.value END)
             FROM jsonb_each(s.use_cases) u)
 WHERE s.source IN ('own', 'platform')
   AND jsonb_typeof(s.use_cases) = 'object'
   AND EXISTS (SELECT 1 FROM jsonb_each(s.use_cases) u WHERE u.value->>'ceiling' = 'restricted');

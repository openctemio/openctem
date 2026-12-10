UPDATE findings SET sla_status = 'not_applicable' WHERE status = 'closed';
DELETE FROM asset_software WHERE product_id IS NULL;

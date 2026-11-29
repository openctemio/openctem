### Security: the sensor delete names the tenant in its statement

- Deleting a sensor checked the sensor's tenant in an earlier lookup, but the delete statement itself matched the
  id only. The statement now carries `tenant_id` too, so it can never remove another organization's sensor or a
  shared sensor, whatever the caller checked before. No behaviour change for a correct caller.
- Docs: none (defence in depth inside the repository; the API is unchanged)
